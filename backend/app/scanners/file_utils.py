from __future__ import annotations

import fnmatch
import hashlib
from pathlib import Path


SKIPPED_DIRECTORIES = {
    ".git",
    "node_modules",
    "dist",
    "build",
    ".next",
    ".nuxt",
    "coverage",
    "vendor",
    "venv",
    ".venv",
    "__pycache__",
}
CONFIG_SUFFIXES = {".env", ".json", ".yaml", ".yml", ".toml", ".ini", ".sql", ".rules"}


def should_skip_directory(path: Path) -> bool:
    return path.name in SKIPPED_DIRECTORIES


def is_config_file(path: Path) -> bool:
    return path.name.startswith(".env") or path.suffix.lower() in CONFIG_SUFFIXES


def should_scan_file(path: Path, max_regular_size: int = 1_000_000) -> tuple[bool, str | None]:
    if path.is_symlink():
        return False, "symlink skipped"
    size = path.stat().st_size
    if size > max_regular_size and not is_config_file(path):
        return False, "file larger than 1 MB"
    return True, None


def iter_repository_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for path in root.rglob("*"):
        if any(part in SKIPPED_DIRECTORIES for part in path.relative_to(root).parts):
            continue
        if path.is_file():
            files.append(path)
    return files


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="ignore")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def path_matches(path: str, globs: list[str]) -> bool:
    return not globs or any(fnmatch.fnmatch(path, glob) for glob in globs)


def line_number_for_index(content: str, index: int) -> int:
    return content.count("\n", 0, index) + 1
