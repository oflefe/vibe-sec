from __future__ import annotations

from pathlib import Path

from app.scanners.rule_engine import scan_repository
from app.scanners.static_rules import mask_secret, scan_file


def test_fixture_repository_finds_at_least_twenty_violations(fixture_root: Path) -> None:
    """
    GIVEN fixture repositories with intentionally unsafe code
    WHEN the deterministic static scanner runs over them
    THEN it finds at least twenty concrete rule violations
    """
    findings = []
    for repo in ["supabase_bad", "firebase_bad", "env_leaks", "cors_bad", "storage_bad"]:
        findings.extend(scan_repository(fixture_root / repo))

    rule_ids = {finding.rule_id for finding in findings}

    assert len(findings) >= 20
    assert "supabase.service_role_exposed" in rule_ids
    assert "firebase.rules_allow_true" in rule_ids
    assert "cors.credentials_with_wildcard" in rule_ids
    assert "storage.s3_public_acl" in rule_ids


def test_secret_masking_hides_full_secret_value() -> None:
    """
    GIVEN a long secret value
    WHEN the value is masked
    THEN the full secret is not returned
    """
    secret = "abcdefghijklmnopqrstuvwxyz"

    assert mask_secret(secret) == "abcd...wxyz"
    assert secret not in mask_secret(secret)


def test_dotenv_example_placeholders_are_ignored() -> None:
    """
    GIVEN an env example file with placeholder values
    WHEN the file is scanned
    THEN generic secret assignment findings are not emitted
    """
    findings = scan_file(Path(".env.example"), ".env.example", "API_KEY=changeme\n")

    assert "env.generic_secret_assignment" not in {finding.rule_id for finding in findings}
