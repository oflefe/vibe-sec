from __future__ import annotations

from pydantic import BaseModel


class ScanCreate(BaseModel):
    github_repo_url: str | None = None
    deployed_url: str | None = None


class FindingOut(BaseModel):
    id: str
    rule_id: str
    severity: str
    category: str
    title: str
    file_path: str | None
    line_number: int | None
    evidence: str
    why_it_matters: str
    exact_fix: str
    confidence: str

    class Config:
        from_attributes = True


class ScanOut(BaseModel):
    id: str
    status: str
    safe_to_ship_score: int | None
    risk_level: str | None
    summary: str | None
    finding_counts: dict[str, int]
    findings: list[FindingOut]


class GitHubIssuesRequest(BaseModel):
    github_repo_url: str
    finding_ids: list[str]
