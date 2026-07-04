from __future__ import annotations

from datetime import datetime, timezone

from jinja2 import Environment, FileSystemLoader, select_autoescape

from app.models import Scan
from app.services.score import finding_counts, verdict_for_score


DISCLAIMER = "This is a first-pass automated scan. It finds common obvious risks but does not replace a professional security review or penetration test."


def render_markdown_report(scan: Scan) -> str:
    environment = Environment(loader=FileSystemLoader("app/templates"), autoescape=select_autoescape())
    template = environment.get_template("markdown_report.md.j2")
    findings = sorted(scan.findings, key=lambda finding: ["critical", "high", "medium", "low", "info"].index(_enum_value(finding.severity)))
    return template.render(
        scan=scan,
        findings=findings,
        counts=finding_counts(findings),
        verdict=verdict_for_score(scan.safe_to_ship_score or 100),
        disclaimer=DISCLAIMER,
        date=datetime.now(timezone.utc).isoformat(),
        enum_value=_enum_value,
    )


def _enum_value(value: object) -> str:
    return getattr(value, "value", str(value))
