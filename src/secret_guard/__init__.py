"""Catch secrets before they are committed."""

__version__ = "1.0.0"

from .scanner import Config, Finding, parse_diff, scan_files, scan_line, scan_text  # noqa: E402

__all__ = ["Config", "Finding", "parse_diff", "scan_files", "scan_line", "scan_text"]
