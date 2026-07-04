from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy.orm import Session

from app.database import get_session
from app.models import Scan
from app.services.report_service import render_markdown_report


router = APIRouter()


@router.get("/scans/{scan_id}/report")
def get_report(scan_id: str, session: Session = Depends(get_session)) -> Response:
    scan = session.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return Response(render_markdown_report(scan), media_type="text/markdown")
