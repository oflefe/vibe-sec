from __future__ import annotations

import ipaddress
import shutil
import socket
import subprocess
import tempfile
import zipfile
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO, Iterator
from urllib.parse import urlparse

from app.config import settings


def validate_github_repo_url(url: str) -> tuple[str, str]:
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.netloc != "github.com" or parsed.username or parsed.password:
        raise ValueError("Only public HTTPS GitHub repository URLs are supported")
    parts = [part for part in parsed.path.strip("/").split("/") if part]
    if len(parts) != 2:
        raise ValueError("GitHub URL must use https://github.com/{owner}/{repo}")
    return parts[0], parts[1].removesuffix(".git")


def is_private_or_internal_host(hostname: str) -> bool:
    if hostname.lower() in {"localhost", "metadata.google.internal"}:
        return True
    try:
        addresses = socket.getaddrinfo(hostname, None)
    except socket.gaierror as error:
        raise ValueError("Host could not be resolved") from error
    for address in addresses:
        ip = ipaddress.ip_address(address[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or str(ip) == "169.254.169.254":
            return True
    return False


def validate_deployed_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Deployed URL must be a public http or https URL without credentials")
    if "." not in parsed.hostname and not _is_ip(parsed.hostname):
        raise ValueError("Internal hostnames are not allowed")
    if is_private_or_internal_host(parsed.hostname):
        raise ValueError("Private, localhost, link-local, and metadata URLs are blocked")
    return url


def _is_ip(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def directory_size_bytes(root: Path) -> int:
    return sum(path.stat().st_size for path in root.rglob("*") if path.is_file() and not path.is_symlink())


@contextmanager
def clone_public_github_repo(github_url: str) -> Iterator[Path]:
    validate_github_repo_url(github_url)
    temp_dir = Path(tempfile.mkdtemp(prefix="vibe-github-"))
    try:
        subprocess.run(["git", "clone", "--depth", "1", github_url, str(temp_dir)], check=True, timeout=30, capture_output=True)
        if directory_size_bytes(temp_dir) > settings.max_repo_mb * 1024 * 1024:
            raise ValueError("Repository exceeds the 100 MB MVP limit")
        yield temp_dir
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


@contextmanager
def extract_zip_file(file: BinaryIO, filename: str, max_zip_mb: int | None = None) -> Iterator[Path]:
    if not filename.lower().endswith(".zip"):
        raise ValueError("Only .zip uploads are supported")
    max_bytes = (max_zip_mb or settings.max_zip_mb) * 1024 * 1024
    temp_dir = Path(tempfile.mkdtemp(prefix="vibe-zip-"))
    zip_path = temp_dir / "upload.zip"
    try:
        with zip_path.open("wb") as output:
            shutil.copyfileobj(file, output, length=1024 * 1024)
        if zip_path.stat().st_size > max_bytes:
            raise ValueError("ZIP file exceeds size limit")
        extract_root = temp_dir / "repo"
        extract_root.mkdir()
        with zipfile.ZipFile(zip_path) as archive:
            for info in archive.infolist():
                target = (extract_root / info.filename).resolve()
                if not str(target).startswith(str(extract_root.resolve())):
                    raise ValueError("ZIP path traversal is blocked")
                if _is_zip_symlink(info):
                    raise ValueError("ZIP symlinks are blocked")
                if info.file_size > 5 * 1024 * 1024:
                    raise ValueError("ZIP contains a file larger than 5 MB")
                archive.extract(info, extract_root)
        yield extract_root
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def _is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    return ((info.external_attr >> 16) & 0o170000) == 0o120000
