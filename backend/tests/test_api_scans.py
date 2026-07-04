from __future__ import annotations

import io
import zipfile
from pathlib import Path


def test_post_get_and_report_for_zip_scan(client, fixture_root: Path) -> None:
    """
    GIVEN a ZIP repo upload
    WHEN the scan API creates, reads, and exports a report
    THEN findings and Markdown are returned
    """
    payload = io.BytesIO()
    repo = fixture_root / "supabase_bad"
    with zipfile.ZipFile(payload, "w") as archive:
        for path in repo.rglob("*"):
            if path.is_file():
                archive.write(path, path.relative_to(repo).as_posix())
    payload.seek(0)

    response = client.post("/scans", files={"zip_file": ("repo.zip", payload, "application/zip")})
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "completed"
    assert body["findings"]

    read_response = client.get(f"/scans/{body['id']}")
    assert read_response.status_code == 200
    assert read_response.json()["id"] == body["id"]

    report_response = client.get(f"/scans/{body['id']}/report")
    assert report_response.status_code == 200
    assert "Exact fix" in report_response.text
