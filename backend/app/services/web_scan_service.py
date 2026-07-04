from __future__ import annotations

import time
from urllib.parse import urljoin

import httpx

from app.scanners.base import Finding
from app.scanners.static_rules import make_finding, sanitize_evidence
from app.services.repo_loader import validate_deployed_url


USER_AGENT = "VibeSecurityScanner/1.0 first-pass-safe-scan"
SOURCE_MAP_PATHS = ["/_next/static/chunks/main.js.map", "/_next/static/chunks/app/layout.js.map", "/assets/index.js.map", "/static/js/main.js.map", "/main.js.map", "/app.js.map"]
EXPOSED_PATHS = ["/.env", "/.env.local", "/.env.production", "/config.json", "/firebase.json", "/supabase/config.toml", "/.git/config", "/debug", "/api/debug", "/admin"]


class LimitedRedirectClient:
    def __init__(self, client: httpx.Client, max_redirects: int = 3) -> None:
        self.client = client
        self.max_redirects = max_redirects

    def get(self, url: str) -> httpx.Response:
        response = self.client.get(url, follow_redirects=False)
        redirects = 0
        while response.is_redirect and redirects < self.max_redirects:
            location = response.headers.get("location")
            if not location:
                break
            url = urljoin(str(response.url), location)
            validate_deployed_url(url)
            response = self.client.get(url, follow_redirects=False)
            redirects += 1
        return response


def scan_url(url: str, client: httpx.Client | None = None, total_timeout_seconds: int = 30) -> list[Finding]:
    validate_deployed_url(url)
    started_at = time.monotonic()
    owns_client = client is None
    http_client = client or httpx.Client(timeout=10, headers={"User-Agent": USER_AGENT, "Origin": "https://vibe-scanner.invalid"})
    redirect_client = LimitedRedirectClient(http_client)
    findings: list[Finding] = []
    try:
        homepage = _safe_get(redirect_client, url, started_at, total_timeout_seconds)
        findings.extend(_header_findings(url, homepage))
        for path in SOURCE_MAP_PATHS:
            findings.extend(_source_map_findings(urljoin(url, path), redirect_client, started_at, total_timeout_seconds))
        for path in EXPOSED_PATHS:
            findings.extend(_exposed_path_findings(urljoin(url, path), path, redirect_client, started_at, total_timeout_seconds))
        return findings
    finally:
        if owns_client:
            http_client.close()


def _safe_get(client: LimitedRedirectClient, url: str, started_at: float, total_timeout_seconds: int) -> httpx.Response:
    if time.monotonic() - started_at > total_timeout_seconds:
        raise TimeoutError("Web scan exceeded total timeout")
    response = client.get(url)
    response.read()
    if len(response.content) > 1_000_000:
        response._content = response.content[:1_000_000]
    return response


def _web_finding(rule_id: str, severity: str, title: str, url: str, evidence: str, why: str, fix: str, confidence: str = "high") -> Finding:
    return make_finding(rule_id, severity, "web", title, url, None, evidence, why, fix, confidence)


def _header_findings(url: str, response: httpx.Response) -> list[Finding]:
    headers = {key.lower(): value for key, value in response.headers.items()}
    findings: list[Finding] = []
    csp = headers.get("content-security-policy", "")
    if not csp:
        findings.append(_web_finding("web.headers.missing_csp", "medium", "Content-Security-Policy header is missing", url, "Missing Content-Security-Policy", "CSP reduces the impact of XSS and injection flaws.", "Add a restrictive Content-Security-Policy for scripts, styles, frames, and connections."))
    if "x-frame-options" not in headers and "frame-ancestors" not in csp.lower():
        findings.append(_web_finding("web.headers.missing_frame_protection", "medium", "Frame protection header is missing", url, "Missing X-Frame-Options or frame-ancestors", "Missing frame protection can allow clickjacking.", "Add `frame-ancestors` to CSP or set X-Frame-Options."))
    if headers.get("x-content-type-options", "").lower() != "nosniff":
        findings.append(_web_finding("web.headers.missing_nosniff", "low", "X-Content-Type-Options nosniff is missing", url, "Missing X-Content-Type-Options: nosniff", "Browsers may MIME-sniff content in unsafe ways.", "Set `X-Content-Type-Options: nosniff`."))
    if "referrer-policy" not in headers:
        findings.append(_web_finding("web.headers.missing_referrer_policy", "low", "Referrer-Policy header is missing", url, "Missing Referrer-Policy", "URLs can leak through Referer headers to third parties.", "Set a Referrer-Policy such as `strict-origin-when-cross-origin`."))
    if "permissions-policy" not in headers:
        findings.append(_web_finding("web.headers.missing_permissions_policy", "low", "Permissions-Policy header is missing", url, "Missing Permissions-Policy", "Browser features may be available more broadly than intended.", "Set a Permissions-Policy limiting camera, microphone, geolocation, and other features."))
    if str(response.url).startswith("https://") and "strict-transport-security" not in headers:
        findings.append(_web_finding("web.headers.missing_hsts", "medium", "Strict-Transport-Security header is missing", url, "Missing Strict-Transport-Security", "Without HSTS, users may be downgraded to insecure HTTP.", "Set Strict-Transport-Security on HTTPS responses."))
    allow_origin = headers.get("access-control-allow-origin", "")
    allow_credentials = headers.get("access-control-allow-credentials", "").lower() == "true"
    if allow_origin == "*" and allow_credentials:
        findings.append(_web_finding("web.cors.credentials_with_wildcard", "critical", "CORS wildcard is paired with credentials", url, "Access-Control-Allow-Origin: * and credentials true", "Credentialed wildcard CORS can expose authenticated APIs to hostile sites.", "Use explicit allowed origins and avoid credentials with wildcard origins."))
    elif allow_origin == "*" or allow_origin == "https://vibe-scanner.invalid":
        findings.append(_web_finding("web.cors.dangerous", "high", "Dangerous CORS response detected", url, f"Access-Control-Allow-Origin: {allow_origin}", "Broad or reflected CORS can expose APIs to unintended websites.", "Return CORS only for configured trusted frontend origins."))
    return findings


def _source_map_findings(url: str, client: LimitedRedirectClient, started_at: float, total_timeout_seconds: int) -> list[Finding]:
    response = _safe_get(client, url, started_at, total_timeout_seconds)
    body = response.text[:500]
    if response.status_code == 200 and ("sourceMappingURL" in body or '"sources"' in body or response.headers.get("content-type", "").endswith("json")):
        return [_web_finding("web.sourcemap_public", "medium", "Public source map is accessible", url, "URL returned 200 with source map-like content", "Public source maps can reveal source code and internal implementation details.", "Remove public source maps or protect them behind restricted access.")]
    return []


def _exposed_path_findings(url: str, path: str, client: LimitedRedirectClient, started_at: float, total_timeout_seconds: int) -> list[Finding]:
    response = _safe_get(client, url, started_at, total_timeout_seconds)
    body = response.text[:1000]
    if response.status_code != 200:
        return []
    if path.startswith("/.env") and any(token in body for token in ["SECRET", "TOKEN", "API_KEY", "PASSWORD"]):
        return [_web_finding("web.exposed_env", "critical", "Environment file is publicly accessible", url, sanitize_evidence(body), "Public env files expose credentials and app internals.", "Remove public access immediately and rotate exposed credentials.")]
    if path == "/.git/config":
        return [_web_finding("web.exposed_git_config", "critical", ".git/config is publicly accessible", url, ".git/config returned 200", "Exposed Git metadata can reveal repository history and source code.", "Block access to .git paths at the web server and remove deployed Git metadata.")]
    if path in {"/debug", "/api/debug"} and any(token in body.lower() for token in ["traceback", "stack", "environment", "secret", "config"]):
        return [_web_finding("web.debug_endpoint", "high", "Debug endpoint appears public", url, sanitize_evidence(body), "Debug endpoints can expose environment, stack traces, and configuration.", "Disable debug endpoints in production or require strong admin authentication.")]
    if path == "/admin":
        confidence = "medium" if any(token in body.lower() for token in ["admin", "dashboard", "users"]) else "low"
        return [_web_finding("web.public_admin", "medium" if confidence == "medium" else "low", "Admin path appears publicly reachable", url, "Admin path returned 200", "Public admin surfaces increase attack exposure.", "Require authentication and authorization for admin paths.", confidence)]
    return []
