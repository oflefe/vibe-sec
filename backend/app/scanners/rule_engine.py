from __future__ import annotations

import time
from pathlib import Path

from app.scanners.base import Finding
from app.scanners.file_utils import iter_repository_files, read_text, should_scan_file
from app.scanners.static_rules import scan_file


def scan_repository(root: Path, timeout_seconds: int = 60) -> list[Finding]:
    started_at = time.monotonic()
    findings: list[Finding] = []
    for path in iter_repository_files(root):
        if time.monotonic() - started_at > timeout_seconds:
            raise TimeoutError("Static scan exceeded time limit")
        should_scan, _ = should_scan_file(path)
        if not should_scan:
            continue
        relative_path = path.relative_to(root).as_posix()
        findings.extend(scan_file(path, relative_path, read_text(path)))
    return findings
