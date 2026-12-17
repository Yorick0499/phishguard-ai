"""Application configuration loaded exclusively from environment variables."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_env: str = "development"
    log_level: str = "INFO"

    database_url: str = "sqlite+aiosqlite:///./.logs/phishguard_dev.db"
    redis_url: str = "redis://localhost:6379/0"

    jwt_secret_key: str = "dev-only-override-in-env-with-64-hex-chars-00000000000000000000"
    jwt_algorithm: str = "HS256"
    jwt_access_token_expire_minutes: int = 60
    api_key_pepper: str = "dev-only-override-in-env-pepper"

    sandbox_url: str = "http://localhost:8090"
    sandbox_internal_token: str = "dev-only-sandbox-token"
    sandbox_timeout_seconds: float = 6.0

    model_artifacts_dir: Path = Path("ml/artifacts/prod")
    feeds_dir: Path = Path("ml/data/feeds")
    reports_dir: Path = Path("ml/reports")
    default_sensitivity_profile: str = "balanced"

    rate_limit_scan_rpm: int = 60
    rate_limit_batch_rpm: int = 10
    cors_origins: str = "http://localhost:3000,http://localhost:8080"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
