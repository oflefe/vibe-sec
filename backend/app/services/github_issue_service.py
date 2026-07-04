from __future__ import annotations

import httpx

from app.config import settings
from app.models import FindingModel
from app.services.repo_loader import validate_github_repo_url
from app.services.report_service import DISCLAIMER


def create_github_issues(github_repo_url: str, findings: list[FindingModel]) -> dict[str, list[str]]:
    if not settings.github_token:
        raise ValueError("GITHUB_TOKEN is not configured")
    owner, repo = validate_github_repo_url(github_repo_url)
    created_urls: list[str] = []
    with httpx.Client(timeout=10, headers={"Authorization": f"Bearer {settings.github_token}", "Accept": "application/vnd.github+json"}) as client:
        for finding in findings:
            response = client.post(
                f"https://api.github.com/repos/{owner}/{repo}/issues",
                json={"title": f"[Security Scanner][{finding.severity.value.upper()}] {finding.title}", "body": issue_body(finding)},
            )
            response.raise_for_status()
            created_urls.append(response.json()["html_url"])
    return {"created_issue_urls": created_urls}


def issue_body(finding: FindingModel) -> str:
    location = finding.file_path or "web"
    if finding.line_number:
        location = f"{location}:{finding.line_number}"
    return f"""Severity: {finding.severity.value}
Location: {location}

Evidence:
```text
{finding.evidence}
```

Why it matters:
{finding.why_it_matters}

Exact fix:
{finding.exact_fix}

> {DISCLAIMER}
"""
