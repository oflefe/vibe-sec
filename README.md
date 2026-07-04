# Vibe App Security Scanner

Vibe App Security Scanner is a first-pass scanner for AI-generated or fast-built web apps. It checks ZIP repos, public GitHub repos, and deployed URLs for obvious risks such as exposed secrets, Supabase/Firebase rule mistakes, unsafe CORS, public buckets, source maps, weak cookies, disabled CSRF, and missing security headers.

It is not a penetration test, compliance product, or guarantee of safety.

> This is a first-pass automated scan. It finds common obvious risks but does not replace a professional security review or penetration test.

## Local setup

```bash
cd vibe-security-scanner/backend
python -m venv .venv
.venv\Scripts\activate
pip install -e ".[test]"
uvicorn app.main:app --reload
```

```bash
cd vibe-security-scanner/frontend
npm install
npm run dev
```

Frontend: http://localhost:3000  
Backend: http://localhost:8000

## Docker setup

```bash
cd vibe-security-scanner
docker compose up --build
```

The backend creates tables automatically for local MVP use. Alembic is included for migration workflow expansion.

## Environment variables

Copy `.env.example` to `.env` for local changes. Important values:

- `DATABASE_URL`
- `BACKEND_CORS_ORIGINS`
- `GITHUB_TOKEN`
- `MAX_ZIP_MB`
- `MAX_REPO_MB`
- `WEB_SCAN_TIMEOUT_SECONDS`
- `NEXT_PUBLIC_API_BASE_URL`

## Running tests

```bash
cd vibe-security-scanner/backend
pytest
```

Coverage is configured with a 100% threshold for the focused scanner/report service code.

## Scan a ZIP

Use the home page ZIP input or call:

```bash
curl -F "zip_file=@repo.zip" http://localhost:8000/scans
```

ZIP extraction blocks path traversal, symlinks, non-ZIP files, oversized archives, and oversized files.

## Scan a GitHub repo URL

Use the GitHub repo URL input or call:

```bash
curl -X POST http://localhost:8000/scans \
  -H "Content-Type: application/json" \
  -d "{\"github_repo_url\":\"https://github.com/example/app\"}"
```

Only public `https://github.com/{owner}/{repo}` URLs are supported. SSH URLs, credentials, local paths, private IP URLs, and non-GitHub URLs are rejected.

## Scan a deployed URL

Use the deployed URL input or call:

```bash
curl -X POST http://localhost:8000/scans \
  -H "Content-Type: application/json" \
  -d "{\"deployed_url\":\"https://example.com\"}"
```

The web scanner uses safe GET requests only, follows at most three redirects, blocks SSRF targets, caps response size, and checks headers, source maps, and a small list of common exposed paths.

## Markdown reports

```bash
curl http://localhost:8000/scans/{scan_id}/report
```

Reports include severity, file path, line number when available, evidence, why it matters, exact fix, score, risk level, and the scanner disclaimer.

## GitHub issue creation

Set `GITHUB_TOKEN` with permission to create issues, then call:

```bash
curl -X POST http://localhost:8000/scans/{scan_id}/github-issues \
  -H "Content-Type: application/json" \
  -d "{\"github_repo_url\":\"https://github.com/example/app\",\"finding_ids\":[\"finding-id\"]}"
```

The MVP does not implement GitHub OAuth. It creates one issue per selected finding.

## Known limitations

- No LLM analysis.
- No dependency installation from scanned repos.
- No repo code execution.
- Public GitHub clone only.
- No full auth, billing, compliance mapping, or penetration testing workflow.
- Web scanning is intentionally shallow and non-aggressive.

## Demo script

1. Start the app with Docker Compose.
2. Open http://localhost:3000.
3. Upload the `supabase_bad` fixture repo as ZIP.
4. Show critical findings:
   - exposed Supabase service role key
   - missing RLS
   - permissive policy
5. Open the Markdown report.
6. Show exact fixes.
7. Run a deployed URL scan against a test app with missing headers.
8. Show the safe-to-ship score.
9. Explain that this is a first-pass scanner, not a pentest.
