from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_session
from app.models import FindingModel, Scan
from app.schemas import GitHubIssuesRequest
from app.services.github_issue_service import create_github_issues


router = APIRouter()


@router.post("/scans/{scan_id}/github-issues")
def create_issues(scan_id: str, payload: GitHubIssuesRequest, session: Session = Depends(get_session)) -> dict[str, list[str]]:
    scan = session.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    findings = session.query(FindingModel).filter(FindingModel.scan_id == scan_id, FindingModel.id.in_(payload.finding_ids)).all()
    try:
        return create_github_issues(payload.github_repo_url, findings)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
