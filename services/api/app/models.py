"""SQLAlchemy async ORM models for PhishGuard AI."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _uuid_str() -> str:
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(default=True, nullable=False)
    token_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )


class ApiKey(Base):
    __tablename__ = "api_keys"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    key_prefix: Mapped[str] = mapped_column(String(16), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ScanRecord(Base):
    __tablename__ = "scan_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    url_sha256: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    defanged_url: Mapped[str] = mapped_column(Text, nullable=False)
    registered_domain: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    sensitivity_profile: Mapped[str] = mapped_column(String(32), default="balanced", nullable=False)
    tier1_score: Mapped[float] = mapped_column(Float, nullable=False)
    tier1_verdict: Mapped[str] = mapped_column(String(16), nullable=False)
    tier2_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    tier2_verdict: Mapped[str | None] = mapped_column(String(16), nullable=True)
    final_verdict: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    tier1_latency_ms: Mapped[float] = mapped_column(Float, nullable=False)
    tier2_latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    reasons_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    shap_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    anatomy_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    enrichment_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    breakdown_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, index=True, nullable=False
    )


class BatchJob(Base):
    __tablename__ = "batch_jobs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    sensitivity_profile: Mapped[str] = mapped_column(String(32), default="balanced", nullable=False)
    urls_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    total_urls: Mapped[int] = mapped_column(Integer, nullable=False)
    completed_urls: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)
    error_message: Mapped[str | None] = mapped_column(String(255), nullable=True)
    results_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class FeedbackRecord(Base):
    __tablename__ = "feedback_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scan_records.id", ondelete="CASCADE"), index=True
    )
    user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    reported_label: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # false_positive | false_negative | confirmed
    comment: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )
