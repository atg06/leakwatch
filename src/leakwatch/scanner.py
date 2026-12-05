"""Core scanning logic."""

from __future__ import annotations

import fnmatch
import math
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

# (rule id, description, compiled regex)
RULES = [
    ("aws-access-key", "AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", "GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b")),
    ("github-pat", "GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{50,}\b")),
    ("slack-token", "Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("private-key", "Private key block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")),
    ("google-api-key", "Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("stripe-key", "Stripe live key", re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b")),
]

# key = "value" style assignments for names that suggest secrets
ASSIGNMENT = re.compile(
    r"""(?ix)
    \b([A-Za-z0-9_.-]*(?:password|passwd|secret|api[_-]?key|token|private[_-]?key)[A-Za-z0-9_.-]*)
    ["']?\s*[:=]\s*
    ["']([^"'\s]{12,})["']
    """
)

PLACEHOLDER = re.compile(r"(?i)(example|changeme|your[_-]|<.*>|xxx+|dummy|sample|test|placeholder|\$\{|\{\{)")

DEFAULT_IGNORE_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox"}
MAX_FILE_BYTES = 1_000_000


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    rule: str
    description: str
    preview: str  # redacted

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "line": self.line,
            "rule": self.rule,
            "description": self.description,
            "preview": self.preview,
        }


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in freq.values())


def redact(value: str) -> str:
    """Show only the first 4 characters of a secret."""
    if len(value) <= 8:
        return "****"
    return value[:4] + "*" * min(len(value) - 4, 12)


def scan_text(text: str, path: str = "<text>") -> list[Finding]:
    findings: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if "leakwatch:ignore" in line:
            continue
        spans = []
        for rule_id, desc, rx in RULES:
            for m in rx.finditer(line):
                spans.append(m.span())
                findings.append(Finding(path, lineno, rule_id, desc, redact(m.group(0))))
        for m in ASSIGNMENT.finditer(line):
            value = m.group(2)
            start, end = m.span(2)
            # Already reported by a specific rule above: don't report it twice.
            if any(s < end and start < e for s, e in spans):
                continue
            if not PLACEHOLDER.search(value) and _entropy(value) >= 3.0:
                findings.append(
                    Finding(path, lineno, "generic-secret", f"Possible hardcoded secret in '{m.group(1)}'", redact(value))
                )
    return findings


def _is_binary(chunk: bytes) -> bool:
    return b"\x00" in chunk


def _load_ignore(root: Path) -> list[str]:
    f = root / ".leakwatchignore"
    if not f.is_file():
        return []
    return [ln.strip() for ln in f.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip() and not ln.startswith("#")]


def _iter_files(root: Path, patterns: list[str]) -> Iterator[Path]:
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in DEFAULT_IGNORE_DIRS]
        for name in filenames:
            p = Path(dirpath) / name
            rel = p.relative_to(root).as_posix()
            if any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(name, pat) for pat in patterns):
                continue
            yield p


def scan_path(path: str | os.PathLike, exclude: list[str] | None = None) -> list[Finding]:
    """Scan a file or directory. ``exclude`` adds glob patterns to .leakwatchignore."""
    root = Path(path)
    patterns = _load_ignore(root if root.is_dir() else root.parent) + list(exclude or [])
    findings: list[Finding] = []
    for p in _iter_files(root, patterns):
        try:
            if p.stat().st_size > MAX_FILE_BYTES:
                continue
            data = p.read_bytes()
        except OSError:
            continue
        if _is_binary(data[:2048]):
            continue
        findings.extend(scan_text(data.decode("utf-8", errors="ignore"), str(p)))
    return findings
