"""Application configuration loaded exclusively from environment variables."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_PLACEHOLDER_MARKERS: tuple[str, ...] = (
    "change_me",
    "dev-only",
    "replace_me",
    "example",
    "0000000000000000",
)


def is_weak_or_placeholder_secret(value: str, min_length: int = 32) -> bool:
    """Return True if a secret is empty, too short, or matches known insecure placeholders."""
    v = value.strip()
    if len(v) < min_length:
        return True
    low = v.lower()
    return any(marker in low for marker in _PLACEHOLDER_MARKERS)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_env: str = "development"
    log_level: str = "INFO"

    database_url: str = "sqlite+aiosqlite:///./.logs/phishguard_dev.db"
    redis_url: str = "redis://localhost:6379/0"

    jwt_secret_key: str = "dev-only-override-in-env-with-64-hex-chars-00000000000000000000"
    jwt_algorithm: str = "HS256"
    jwt_access_token_expire_minutes: int = 60
    jwt_issuer: str = "phishguard-ai"
    jwt_audience: str = "phishguard-api"
    api_key_pepper: str = "dev-only-override-in-env-pepper"

    sandbox_url: str = "http://localhost:8090"
    sandbox_internal_token: str = "dev-only-sandbox-token"
    sandbox_timeout_seconds: float = 6.0

    model_artifacts_dir: Path = Path("ml/artifacts/prod")
    feeds_dir: Path = Path("ml/data/feeds")
    reports_dir: Path = Path("ml/reports")
    default_sensitivity_profile: str = "balanced"
    allow_heuristic_fallback: bool = False
    allow_anonymous_sandbox: bool = False

    rate_limit_scan_rpm: int = 60
    rate_limit_anon_scan_rpm: int = 20
    rate_limit_batch_rpm: int = 10
    rate_limit_auth_rpm: int = 10
    rate_limit_feedback_rpm: int = 30
    api_workers: int = 2
    cors_origins: str = "http://localhost:3000,http://localhost:8080"
    trusted_proxy_ips: str = "127.0.0.1,::1,172.16.0.0/12,10.0.0.0/8"

    @property
    def is_production(self) -> bool:
        return self.app_env.strip().lower() in ("production", "prod", "staging")

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @model_validator(mode="after")
    def _validate_production_secrets(self) -> Settings:
        if not self.is_production:
            return self
        problems: list[str] = []
        if is_weak_or_placeholder_secret(self.jwt_secret_key, min_length=32):
            problems.append("JWT_SECRET_KEY")
        if is_weak_or_placeholder_secret(self.api_key_pepper, min_length=32):
            problems.append("API_KEY_PEPPER")
        if is_weak_or_placeholder_secret(self.sandbox_internal_token, min_length=24):
            problems.append("SANDBOX_INTERNAL_TOKEN")
        if any(m in self.database_url.lower() for m in _PLACEHOLDER_MARKERS):
            problems.append("DATABASE_URL")
        if any(m in self.redis_url.lower() for m in _PLACEHOLDER_MARKERS):
            problems.append("REDIS_URL")
        if self.jwt_algorithm != "HS256":
            problems.append("JWT_ALGORITHM (must be HS256)")
        if problems:
            raise ValueError(
                f"Refusing to start in {self.app_env!r} with insecure/placeholder secrets: "
                + ", ".join(problems)
            )
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
