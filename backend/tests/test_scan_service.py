from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest

from app.scanners.rule_engine import scan_repository
from app.services.repo_loader import extract_zip_file, validate_deployed_url, validate_github_repo_url
from app.services.score import calculate_score, risk_level_for_score


def test_score_drops_below_seventy_for_bad_fixtures(fixture_root: Path) -> None:
    """
    GIVEN many high severity fixture findings
    WHEN the score is calculated
    THEN the safe-to-ship score is below seventy
    """
    findings = scan_repository(fixture_root / "env_leaks") + scan_repository(fixture_root / "supabase_bad")
    score = calculate_score(findings)

    assert score < 70
    assert risk_level_for_score(score, findings) in {"high", "critical"}


def test_deployed_url_blocks_ssrf_targets() -> None:
    """
    GIVEN localhost and private IP URLs
    WHEN deployed URL validation runs
    THEN the URLs are rejected
    """
    for url in ["http://localhost:3000", "http://127.0.0.1", "http://10.0.0.1", "https://internal"]:
        with pytest.raises(ValueError):
            validate_deployed_url(url)


def test_github_url_accepts_only_public_https_repo_urls() -> None:
    """
    GIVEN GitHub and non-GitHub URLs
    WHEN GitHub URL validation runs
    THEN only the public HTTPS owner repo form is accepted
    """
    assert validate_github_repo_url("https://github.com/example/app") == ("example", "app")
    for url in ["git@github.com:example/app.git", "https://evil.com/example/app", "https://user:pass@github.com/example/app"]:
        with pytest.raises(ValueError):
            validate_github_repo_url(url)


def test_zip_traversal_is_blocked() -> None:
    """
    GIVEN a ZIP with path traversal
    WHEN safe extraction runs
    THEN extraction is rejected
    """
    payload = io.BytesIO()
    with zipfile.ZipFile(payload, "w") as archive:
        archive.writestr("../evil.txt", "bad")
    payload.seek(0)

    with pytest.raises(ValueError):
        with extract_zip_file(payload, "repo.zip"):
            pass
