"""leakwatch: a small, dependency-free secret scanner."""

from .scanner import Finding, scan_path, scan_text

__all__ = ["Finding", "scan_path", "scan_text"]
__version__ = "0.1.0"
