from __future__ import annotations

from app.models import FindingModel, Scan, ScanStatus, SourceType
from app.services.report_service import render_markdown_report


def test_markdown_report_includes_disclaimer_exact_fix_and_masks_secret() -> None:
    """
    GIVEN a completed scan with a masked finding
    WHEN the Markdown report is rendered
    THEN it includes the disclaimer, exact fix, and no full secret
    """
    scan = Scan(id="scan-1", source_type=SourceType.zip, status=ScanStatus.completed, safe_to_ship_score=42, risk_level="high", summary="High-risk security issues found.", zip_original_filename="repo.zip")
    scan.findings = [
        FindingModel(
            id="finding-1",
            scan_id="scan-1",
            rule_id="env.generic_secret_assignment",
            category="secrets",
            severity="high",
            title="Hardcoded secret-like assignment",
            file_path="src/app.ts",
            line_number=1,
            evidence="API_KEY=abcd...wxyz",
            why_it_matters="Secrets leak.",
            exact_fix="Move to server-only env.",
            confidence="high",
        )
    ]

    report = render_markdown_report(scan)

    assert "first-pass automated scan" in report
    assert "Move to server-only env." in report
    assert "abcdefghijklmnopqrstuvwxyz" not in report
