from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    database_url: str = os.getenv("DATABASE_URL", "sqlite:///./vibe_scanner.db")
    backend_cors_origins: str = os.getenv("BACKEND_CORS_ORIGINS", "http://localhost:3000")
    github_token: str = os.getenv("GITHUB_TOKEN", "")
    max_zip_mb: int = int(os.getenv("MAX_ZIP_MB", "25"))
    max_repo_mb: int = int(os.getenv("MAX_REPO_MB", "100"))
    web_scan_timeout_seconds: int = int(os.getenv("WEB_SCAN_TIMEOUT_SECONDS", "30"))

    @property
    def cors_origins(self) -> list[str]:
        return [origin.strip() for origin in self.backend_cors_origins.split(",") if origin.strip()]


settings = Settings()
