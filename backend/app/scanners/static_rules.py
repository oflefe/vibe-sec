from __future__ import annotations

import re
from pathlib import Path

from app.scanners.base import Finding
from app.scanners.file_utils import line_number_for_index


SERVER_PATH_PARTS = ("server/", "backend/", "api/", "app/api/", "pages/api/")
PLACEHOLDERS = {"", "changeme", "change_me", "your_key_here", "your-token", "placeholder", "example", "test"}


def mask_secret(value: str) -> str:
    cleaned = value.strip().strip("'\"`")
    if len(cleaned) <= 8:
        return "***"
    return f"{cleaned[:4]}...{cleaned[-4:]}"


def sanitize_evidence(evidence: str) -> str:
    clipped = evidence.strip().replace("\n", " ")[:200]
    quoted_pattern = re.compile(r"(['\"])([A-Za-z0-9_\-./+=]{12,})(['\"])")
    clipped = quoted_pattern.sub(lambda match: f"{match.group(1)}{mask_secret(match.group(2))}{match.group(3)}", clipped)
    assignments = re.compile(r"(=|:)\s*([A-Za-z0-9_\-./+=]{16,})")
    return assignments.sub(lambda match: f"{match.group(1)} {mask_secret(match.group(2))}", clipped)


def is_server_path(relative_path: str) -> bool:
    normalized = relative_path.replace("\\", "/").lower()
    return any(part in normalized or normalized.startswith(part) for part in SERVER_PATH_PARTS)


def make_finding(
    rule_id: str,
    severity: str,
    category: str,
    title: str,
    relative_path: str,
    line_number: int | None,
    evidence: str,
    why_it_matters: str,
    exact_fix: str,
    confidence: str = "high",
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        category=category,
        title=title,
        file_path=relative_path,
        line_number=line_number,
        evidence=sanitize_evidence(evidence),
        why_it_matters=why_it_matters,
        exact_fix=exact_fix,
        confidence=confidence,
    )


def find_regex(
    content: str,
    pattern: str,
    rule_id: str,
    severity: str,
    category: str,
    title: str,
    relative_path: str,
    why_it_matters: str,
    exact_fix: str,
    flags: int = re.IGNORECASE,
    confidence: str = "high",
) -> list[Finding]:
    findings: list[Finding] = []
    for match in re.finditer(pattern, content, flags):
        findings.append(
            make_finding(
                rule_id,
                severity,
                category,
                title,
                relative_path,
                line_number_for_index(content, match.start()),
                match.group(0),
                why_it_matters,
                exact_fix,
                confidence,
            )
        )
    return findings


def scan_file(path: Path, relative_path: str, content: str) -> list[Finding]:
    findings: list[Finding] = []
    lower_path = relative_path.replace("\\", "/").lower()
    file_name = Path(lower_path).name

    if file_name in {".env", ".env.local", ".env.production", ".env.development"}:
        findings.append(make_finding("env.dotenv_committed", "critical", "secrets", "Environment file appears committed", relative_path, 1, file_name, "Committed environment files commonly contain live credentials.", "Remove the file from the repo, rotate exposed secrets, and keep only .env.example."))

    secret_assignment = re.compile(r"([A-Z0-9_]*(SECRET|TOKEN|API_KEY|PRIVATE_KEY|PASSWORD)[A-Z0-9_]*)\s*[:=]\s*['\"]?([^'\"\n#]+)", re.IGNORECASE)
    for match in secret_assignment.finditer(content):
        value = match.group(3).strip()
        if value.lower() not in PLACEHOLDERS and not lower_path.endswith(".env.example"):
            findings.append(make_finding("env.generic_secret_assignment", "high", "secrets", "Hardcoded secret-like assignment", relative_path, line_number_for_index(content, match.start()), match.group(0), "Hardcoded credentials can leak through source control, bundles, logs, or support artifacts.", "Move the value to a server-only secret store or environment variable and rotate it if it was committed."))

    findings += find_regex(content, r"-----BEGIN (RSA |OPENSSH )?PRIVATE KEY-----", "env.private_key_block", "critical", "secrets", "Private key block appears committed", relative_path, "Private keys grant direct access to systems or signing identities.", "Remove the key, rotate it, and load private keys only from protected secret storage.")
    findings += find_regex(content, r"(JWT_SECRET|jwtSecret|secretOrKey)\s*[:=]\s*['\"][^'\"]{8,}['\"]", "env.jwt_secret_hardcoded", "high", "secrets", "JWT secret appears hardcoded", relative_path, "Hardcoded JWT secrets let attackers forge tokens if source or bundles leak.", "Move the JWT secret to a server-only environment variable and rotate existing signing keys.")
    token_pattern = r"(vercel_[A-Za-z0-9]{16,}|nfp_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|sk_live_fake_[A-Za-z0-9]{16,}|sk_live_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9]{20,}|sk-ant-[A-Za-z0-9\-_]{20,}|re_[A-Za-z0-9]{16,}|clerk_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z\-_]{20,}|sbp_[A-Za-z0-9]{16,})"
    findings += find_regex(content, token_pattern, "env.vercel_or_netlify_token", "high", "secrets", "Provider token pattern appears exposed", relative_path, "Provider tokens can allow account, deployment, payment, model, email, auth, or database access.", "Remove the token from source, rotate it in the provider dashboard, and load it only server-side.")

    if "SUPABASE_SERVICE_ROLE_KEY" in content and not is_server_path(relative_path):
        findings.append(make_finding("supabase.service_role_exposed", "critical", "supabase", "Supabase service role key appears exposed", relative_path, line_number_for_index(content, content.index("SUPABASE_SERVICE_ROLE_KEY")), "SUPABASE_SERVICE_ROLE_KEY used in frontend code", "The service role key bypasses Row Level Security and can read or modify all data.", "Move this key to a server-only environment variable and never expose it to client-side code."))
    if "SUPABASE_ANON_KEY" in content and not is_server_path(relative_path):
        findings.append(make_finding("supabase.anon_key_client_ok_but_warn", "info", "supabase", "Supabase anon key found in frontend", relative_path, line_number_for_index(content, content.index("SUPABASE_ANON_KEY")), "SUPABASE_ANON_KEY used client-side", "The anon key is expected in clients only when Row Level Security policies correctly protect all data.", "Confirm RLS is enabled on every exposed table and policies enforce user ownership."))
    if re.search(r"createClient\([^)]*service[_-]?role", content, re.IGNORECASE | re.DOTALL):
        severity = "critical" if not is_server_path(relative_path) else "high"
        findings.append(make_finding("supabase.create_client_with_service_role", severity, "supabase", "Supabase client uses service role key", relative_path, line_number_for_index(content, re.search(r"createClient", content, re.IGNORECASE).start()), "createClient called with service role material", "A service-role client bypasses RLS and is dangerous outside tightly controlled server code.", "Use anon keys in client code and isolate service-role operations in authenticated server endpoints."))
    if lower_path.endswith(".sql"):
        for match in re.finditer(r"create\s+table\s+([a-zA-Z0-9_.\"]+)", content, re.IGNORECASE):
            table = match.group(1).strip('"')
            nearby = content[match.start() : match.start() + 1200]
            if not re.search(rf"alter\s+table\s+{re.escape(table)}\s+enable\s+row\s+level\s+security", nearby, re.IGNORECASE):
                findings.append(make_finding("supabase.missing_rls_enable", "high", "supabase", "Table created without nearby RLS enablement", relative_path, line_number_for_index(content, match.start()), match.group(0), "Supabase tables exposed through client APIs need RLS enabled to prevent cross-tenant reads or writes.", "Add `alter table ... enable row level security;` and policies before exposing the table."))
        findings += find_regex(content, r"(using|with\s+check)\s*\(\s*true\s*\)", "supabase.permissive_policy_using_true", "high", "supabase", "Supabase policy allows all rows", relative_path, "Policies using true allow broad access that may expose or alter other users' data.", "Replace permissive policies with predicates tied to `auth.uid()` and ownership columns.")
        if re.search(r"(user_id|owner_id|profile_id)", content, re.IGNORECASE) and "auth.uid()" not in content.lower():
            findings.append(make_finding("supabase.auth_uid_missing", "medium", "supabase", "User-owned policy does not reference auth.uid()", relative_path, 1, "user-owned columns without auth.uid()", "Policies for user-owned data usually need to compare ownership columns to the authenticated user.", "Update policies to check `auth.uid()` against the owner column."))
        findings += find_regex(content, r"(storage\.buckets|create\s+policy)[\s\S]{0,300}(public\s*=\s*true|public)", "supabase.public_bucket_policy", "high", "supabase", "Supabase bucket may be public", relative_path, "Public buckets can expose uploaded files if object names are guessable or contain sensitive content.", "Make buckets private unless files are intentionally public and enforce signed URL access.")

    if lower_path.endswith(".rules") or "firestore.rules" in lower_path:
        findings += find_regex(content, r"allow\s+read\s*,\s*write\s*:\s*if\s+true", "firebase.rules_allow_true", "critical", "firebase", "Firebase rules allow public read/write", relative_path, "Public read/write rules allow anyone to read or modify data.", "Require authentication and ownership checks in every Firebase rule.")
        findings += find_regex(content, r"allow\s+read\s*,\s*write\s*:\s*if\s+request\.auth\s*!=\s*null\s*;", "firebase.rules_allow_all_authenticated", "high", "firebase", "Firebase rules allow all authenticated users", relative_path, "Any signed-in user can access other users' data without ownership checks.", "Add ownership checks such as `request.auth.uid == resource.data.userId`.")
        findings += find_regex(content, r"allow\s+(read|write|read\s*,\s*write)\s*:\s*if\s+(true|request\.auth\s*==\s*null)", "firebase.storage_public", "high", "firebase", "Firebase storage rules allow public access", relative_path, "Public storage rules can expose or overwrite user uploads.", "Require authenticated ownership checks for storage reads and writes.")
    findings += find_regex(content, r"AIza[0-9A-Za-z\-_]{20,}", "firebase.api_key_exposed_without_restrictions_warning", "info", "firebase", "Firebase API key appears in frontend code", relative_path, "Firebase API keys are not secret by themselves, but weak Firebase rules make exposure dangerous.", "Restrict API key usage by domain and confirm Firestore, Realtime Database, and Storage rules enforce authorization.")

    findings += find_regex(content, r"(Access-Control-Allow-Origin['\"]?\s*[:=]\s*['\"]\*|allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]|cors\(\s*\{[^}]*origin\s*:\s*['\"]\*)", "cors.allow_all_origins", "medium", "cors", "CORS allows all origins", relative_path, "Wildcard CORS can expose APIs to unintended websites, especially when paired with credentials.", "Replace wildcard origins with the exact frontend origins that should call the API.")
    findings += find_regex(content, r"(allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\][\s\S]{0,160}allow_credentials\s*=\s*True|origin\s*:\s*['\"]\*['\"][\s\S]{0,160}credentials\s*:\s*true)", "cors.credentials_with_wildcard", "critical", "cors", "CORS wildcard is paired with credentials", relative_path, "Credentialed wildcard CORS can allow attacker-controlled origins to make authenticated API calls.", "Disable credentials for wildcard origins or, preferably, allow only explicit trusted origins.")
    findings += find_regex(content, r"(NODE_ENV\s*===\s*['\"]development['\"][\s\S]{0,80}return\s+next\(\)|skipAuth|disableAuth|auth\s*:\s*false|TODO\s+auth)", "auth.middleware_bypass", "high", "auth", "Authentication bypass marker found", relative_path, "Bypass flags and TODO auth paths often survive into production and create unauthenticated access.", "Remove bypass branches and require explicit authentication and authorization checks.")
    findings += find_regex(content, r"(admin|allowed).{0,40}['\"][A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}['\"]", "auth.admin_email_hardcoded", "medium", "auth", "Admin authorization uses a hardcoded email", relative_path, "Hardcoded admin lists are brittle and can accidentally grant privileged access.", "Store admin roles server-side in the database or identity provider and audit changes.")
    findings += find_regex(content, r"(req\.body\.(role|isAdmin)|request\.json\(\)\.(role|isAdmin)|searchParams\.get\(['\"](role|isAdmin)['\"]\))", "auth.role_from_client_body", "high", "auth", "Role or admin claim is read from client input", relative_path, "Client-provided role fields can be forged to escalate privileges.", "Derive roles from trusted server-side session claims or database records.")

    findings += find_regex(content, r"(public-read|publicReadAccess\s*:\s*true|Principal\s*['\"]?\s*:\s*['\"]?\*)", "storage.s3_public_acl", "high", "storage", "Cloud storage appears public", relative_path, "Public bucket ACLs or policies can expose uploaded private files.", "Make buckets private and grant access through signed URLs or narrowly scoped policies.")
    findings += find_regex(content, r"https://[A-Za-z0-9.\-]+\.r2\.(cloudflarestorage|dev)/[A-Za-z0-9_\-./]+", "storage.r2_public_url", "medium", "storage", "Cloudflare R2 public URL found", relative_path, "Public object URLs can expose files when used for sensitive uploads or exports.", "Keep sensitive R2 objects private and serve them through signed URLs.")
    findings += find_regex(content, r"https?://[^\s'\"`]+(\.env|backup|dump|database|invoice|export|customers?)[^\s'\"`]*(\.sql|\.csv|\.zip|\.bak|\.env)?", "storage.sensitive_public_file_reference", "high", "storage", "Public URL references sensitive file", relative_path, "Public references to backups, dumps, exports, or env files can leak sensitive data.", "Remove public access, rotate exposed data if needed, and store exports in private buckets.")

    findings += find_regex(content, r"(productionBrowserSourceMaps\s*:\s*true|GENERATE_SOURCEMAP\s*=\s*true)", "build.public_source_maps", "medium", "build", "Production browser source maps are enabled", relative_path, "Public source maps reveal source code structure and sometimes secrets or internal endpoints.", "Disable production source maps or restrict access to them.")
    if lower_path.endswith(".map"):
        findings.append(make_finding("build.sourcemap_files_committed", "low", "build", "Source map file is committed", relative_path, 1, relative_path, "Committed source maps can expose original source code.", "Do not publish source maps publicly unless intentionally hosted behind restricted access."))
    findings += find_regex(content, r"(DEBUG\s*=\s*true|debug\s*:\s*true|FLASK_DEBUG\s*=\s*1)", "debug.stack_traces_enabled", "medium", "debug", "Debug mode appears enabled", relative_path, "Debug mode can expose stack traces, environment details, and internal paths.", "Disable debug mode in production configuration.")
    findings += find_regex(content, r"(ssl\s*:\s*false|sslmode\s*=\s*disable|rejectUnauthorized\s*:\s*false)", "database.ssl_disabled", "medium", "database", "Database SSL verification appears disabled", relative_path, "Disabled database SSL can expose credentials or data to network interception.", "Require SSL and certificate verification for production database connections.")
    findings += find_regex(content, r"(session|auth).{0,80}cookie.{0,160}(httpOnly\s*:\s*false|secure\s*:\s*false|sameSite\s*:\s*['\"]none['\"])", "cookies.insecure_session_cookie", "high", "cookies", "Session cookie security flags are weak", relative_path, "Weak session cookie flags increase the impact of XSS, network interception, and CSRF.", "Set session cookies to httpOnly, secure, and an appropriate sameSite value.")
    findings += find_regex(content, r"(csrf\s*:\s*false|csrfProtection\s*:\s*false|ignore_csrf|CSRF_TRUSTED_ORIGINS\s*=\s*\[\s*['\"]\*['\"])", "csrf.disabled", "medium", "csrf", "CSRF protection appears disabled", relative_path, "Disabling CSRF protection can let other sites trigger authenticated state-changing requests.", "Re-enable CSRF protection or prove every state-changing endpoint uses another strong anti-CSRF control.")

    return findings
