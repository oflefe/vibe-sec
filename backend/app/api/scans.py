from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.database import get_session
from app.models import Scan
from app.schemas import ScanOut
from app.services.scan_service import create_scan_record, run_scan
from app.services.score import finding_counts


router = APIRouter()


@router.post("/scans", response_model=ScanOut)
async def create_scan(request: Request, session: Session = Depends(get_session)) -> ScanOut:
    try:
        github_url: str | None = None
        app_url: str | None = None
        zip_file = None
        content_type = request.headers.get("content-type", "")
        if content_type.startswith("multipart/form-data"):
            form = await request.form()
            github_url = _blank_to_none(form.get("github_repo_url"))
            app_url = _blank_to_none(form.get("deployed_url"))
            uploaded = form.get("zip_file")
            zip_file = uploaded if hasattr(uploaded, "filename") and hasattr(uploaded, "file") else None
        else:
            payload = await request.json()
            github_url = _blank_to_none(payload.get("github_repo_url"))
            app_url = _blank_to_none(payload.get("deployed_url"))
        scan = create_scan_record(session, github_url, app_url, zip_file.filename if zip_file else None)
        scan = run_scan(session, scan, zip_file)
        return scan_response(scan)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@router.get("/scans/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: str, session: Session = Depends(get_session)) -> ScanOut:
    scan = session.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan_response(scan)


def scan_response(scan: Scan) -> ScanOut:
    return ScanOut(
        id=scan.id,
        status=scan.status.value,
        safe_to_ship_score=scan.safe_to_ship_score,
        risk_level=scan.risk_level.value if scan.risk_level else None,
        summary=scan.summary,
        finding_counts=finding_counts(scan.findings),
        findings=scan.findings,
    )


def _blank_to_none(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped or None
