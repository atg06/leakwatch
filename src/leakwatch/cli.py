"""Command line interface."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .scanner import scan_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="leakwatch", description="Scan files for hardcoded secrets.")
    parser.add_argument("paths", nargs="*", default=["."], help="files or directories to scan (default: .)")
    parser.add_argument("--json", action="store_true", help="output findings as JSON")
    parser.add_argument("--version", action="version", version=f"leakwatch {__version__}")
    args = parser.parse_args(argv)

    findings = []
    for p in args.paths:
        findings.extend(scan_path(p))

    if args.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        for f in findings:
            print(f"{f.path}:{f.line}: [{f.rule}] {f.description} ({f.preview})")
        print(f"{len(findings)} finding(s)", file=sys.stderr)

    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
