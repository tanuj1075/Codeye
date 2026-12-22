from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parents[3]  # CODEEYE/
BACKEND_DIR = Path(__file__).resolve().parents[2]  # CODEEYE/backend/
STORAGE_DIR = BASE_DIR / "storage"
UPLOADS_DIR = STORAGE_DIR / "uploads"
REPORTS_DIR = STORAGE_DIR / "reports"
EVIDENCE_DIR = STORAGE_DIR / "evidence"
SAMPLE_DATA_DIR = BASE_DIR / "sample_data"


def ensure_storage_dirs() -> None:
    for d in (STORAGE_DIR, UPLOADS_DIR, REPORTS_DIR, EVIDENCE_DIR, SAMPLE_DATA_DIR):
        d.mkdir(parents=True, exist_ok=True)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=[str(BASE_DIR / ".env"), str(BACKEND_DIR / ".env")],
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "CODEEYE"
    APP_ENV: str = "development"
    APP_VERSION: str = "2.4.0"

    BACKEND_HOST: str = "127.0.0.1"
    BACKEND_PORT: int = 8000
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173"

    DATABASE_URL: str = ""

    SECRET_KEY: str = ""
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 720
    LOGIN_RATE_LIMIT_MAX_ATTEMPTS: int = 10
    LOGIN_RATE_LIMIT_WINDOW_SECONDS: int = 300

    MAX_UPLOAD_SIZE_MB: int = 50
    MAX_EVENT_IMPORT_SIZE_MB: int = 25

    DEFAULT_ADMIN_EMAIL: str = "admin@codeeye.local"
    DEFAULT_ADMIN_PASSWORD: str = "CodeEye@123"
    SEED_DEMO_DATA: bool = True

    def get_database_url(self) -> str:
        if self.DATABASE_URL and self.DATABASE_URL.strip():
            return self.DATABASE_URL.strip()
        ensure_storage_dirs()
        db_path = STORAGE_DIR / "codeeye.db"
        # SQLite URL requires forward slashes even on Windows
        return f"sqlite:///{db_path.as_posix()}"

    def get_secret_key(self) -> str:
        if self.SECRET_KEY and len(self.SECRET_KEY.strip()) >= 16:
            return self.SECRET_KEY.strip()
        # Persist a generated local dev secret in storage so tokens survive reloads
        ensure_storage_dirs()
        key_file = STORAGE_DIR / ".jwt_secret"
        if key_file.exists():
            stored = key_file.read_text(encoding="utf-8").strip()
            if len(stored) >= 32:
                return stored
        generated = secrets.token_urlsafe(48)
        try:
            key_file.write_text(generated, encoding="utf-8")
            try:
                os.chmod(key_file, 0o600)
            except OSError:
                pass
        except OSError:
            pass
        return generated

    def get_cors_origins(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]


settings = Settings()
ensure_storage_dirs()
