from __future__ import annotations

from pathlib import Path

from sqlalchemy.orm import Session

from app.models import FindingModel, Repository, Scan, ScanStatus, SourceType, utc_now
from app.scanners.base import Finding
from app.scanners.file_utils import iter_repository_files, sha256_file, should_scan_file
from app.scanners.rule_engine import scan_repository
from app.services.repo_loader import clone_public_github_repo, extract_zip_file, validate_deployed_url, validate_github_repo_url
from app.services.score import calculate_score, risk_level_for_score, verdict_for_score
from app.services.web_scan_service import scan_url


def create_scan_record(session: Session, github_repo_url: str | None, deployed_url: str | None, zip_filename: str | None) -> Scan:
    if not any([github_repo_url, deployed_url, zip_filename]):
        raise ValueError("Provide github_repo_url, deployed_url, or zip_file")
    if github_repo_url:
        validate_github_repo_url(github_repo_url)
    if deployed_url:
        validate_deployed_url(deployed_url)
    source_type = _source_type(github_repo_url, deployed_url, zip_filename)
    repository = Repository(source_type=source_type if source_type != SourceType.mixed else SourceType.github if github_repo_url else SourceType.zip if zip_filename else SourceType.url, github_url=github_repo_url, deployed_url=deployed_url)
    scan = Scan(source_type=source_type, submitted_github_url=github_repo_url, submitted_deployed_url=deployed_url, zip_original_filename=zip_filename, status=ScanStatus.queued, repository_id=repository.id)
    session.add(repository)
    session.add(scan)
    session.commit()
    session.refresh(scan)
    return scan


def run_scan(session: Session, scan: Scan, zip_file=None) -> Scan:
    scan.status = ScanStatus.running
    scan.started_at = utc_now()
    session.commit()
    findings: list[Finding] = []
    try:
        if scan.submitted_github_url:
            with clone_public_github_repo(scan.submitted_github_url) as root:
                findings.extend(_scan_static_root(session, scan, root))
        if zip_file:
            with extract_zip_file(zip_file.file, scan.zip_original_filename or "upload.zip") as root:
                findings.extend(_scan_static_root(session, scan, root))
        if scan.submitted_deployed_url:
            findings.extend(scan_url(scan.submitted_deployed_url))
        _persist_findings(session, scan, findings)
        scan.safe_to_ship_score = calculate_score(findings)
        scan.risk_level = risk_level_for_score(scan.safe_to_ship_score, findings)
        scan.summary = verdict_for_score(scan.safe_to_ship_score)
        scan.status = ScanStatus.completed
        scan.completed_at = utc_now()
    except Exception as error:
        scan.status = ScanStatus.failed
        scan.error_message = str(error)
    session.commit()
    session.refresh(scan)
    return scan


def _source_type(github_repo_url: str | None, deployed_url: str | None, zip_filename: str | None) -> SourceType:
    provided = sum(value is not None for value in [github_repo_url, deployed_url, zip_filename])
    if provided > 1:
        return SourceType.mixed
    if github_repo_url:
        return SourceType.github
    if zip_filename:
        return SourceType.zip
    return SourceType.url


def _scan_static_root(session: Session, scan: Scan, root: Path) -> list[Finding]:
    for path in iter_repository_files(root):
        scanned, skipped_reason = should_scan_file(path)
        session.add(
            __import__("app.models", fromlist=["ScanFile"]).ScanFile(
                scan_id=scan.id,
                path=path.relative_to(root).as_posix(),
                language=path.suffix.removeprefix(".") or None,
                size_bytes=path.stat().st_size,
                sha256=sha256_file(path),
                scanned=scanned,
                skipped_reason=skipped_reason,
            )
        )
    return scan_repository(root)


def _persist_findings(session: Session, scan: Scan, findings: list[Finding]) -> None:
    for finding in findings:
        session.add(
            FindingModel(
                scan_id=scan.id,
                rule_id=finding.rule_id,
                category=finding.category,
                severity=finding.severity,
                title=finding.title,
                file_path=finding.file_path,
                line_number=finding.line_number,
                evidence=finding.evidence,
                why_it_matters=finding.why_it_matters,
                exact_fix=finding.exact_fix,
                confidence=finding.confidence,
            )
        )
