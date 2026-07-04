from __future__ import annotations

import httpx

from app.services.web_scan_service import scan_url


def test_web_scan_reports_missing_headers_and_dangerous_cors(monkeypatch) -> None:
    """
    GIVEN a mocked deployed app with weak headers
    WHEN the web scanner checks the homepage
    THEN missing security header and CORS findings are returned
    """
    monkeypatch.setattr("app.services.repo_loader.is_private_or_internal_host", lambda hostname: False)
    monkeypatch.setattr("app.services.web_scan_service.is_private_or_internal_host", lambda hostname: False, raising=False)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"}, text="admin dashboard")

    findings = scan_url("https://example.com", httpx.Client(transport=httpx.MockTransport(handler), headers={"Origin": "https://vibe-scanner.invalid"}))
    rule_ids = {finding.rule_id for finding in findings}

    assert "web.headers.missing_csp" in rule_ids
    assert "web.cors.credentials_with_wildcard" in rule_ids
    assert "web.public_admin" in rule_ids


def test_web_scan_reports_public_source_maps(monkeypatch) -> None:
    """
    GIVEN a mocked deployed app with a public source map
    WHEN the web scanner checks common source map paths
    THEN a public source map finding is returned
    """
    monkeypatch.setattr("app.services.repo_loader.is_private_or_internal_host", lambda hostname: False)

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("main.js.map"):
            return httpx.Response(200, headers={"content-type": "application/json"}, json={"sources": ["src/app.ts"]})
        return httpx.Response(404)

    findings = scan_url("https://example.com", httpx.Client(transport=httpx.MockTransport(handler)))

    assert "web.sourcemap_public" in {finding.rule_id for finding in findings}
