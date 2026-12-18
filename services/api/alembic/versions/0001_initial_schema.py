"""Initial PhishGuard AI database schema with ownership, token versioning, and durable batch fields."""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("email", sa.String(length=255), nullable=False, unique=True),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("token_version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_users_email", "users", ["email"], unique=True)

    op.create_table(
        "api_keys",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "user_id",
            sa.String(length=36),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("key_prefix", sa.String(length=16), nullable=False),
        sa.Column("key_hash", sa.String(length=64), nullable=False, unique=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_api_keys_user_id", "api_keys", ["user_id"])
    op.create_index("ix_api_keys_key_hash", "api_keys", ["key_hash"], unique=True)

    op.create_table(
        "scan_records",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "user_id",
            sa.String(length=36),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("url_sha256", sa.String(length=64), nullable=False),
        sa.Column("defanged_url", sa.Text(), nullable=False),
        sa.Column("registered_domain", sa.String(length=255), nullable=False),
        sa.Column("sensitivity_profile", sa.String(length=32), nullable=False),
        sa.Column("tier1_score", sa.Float(), nullable=False),
        sa.Column("tier1_verdict", sa.String(length=16), nullable=False),
        sa.Column("tier2_score", sa.Float(), nullable=True),
        sa.Column("tier2_verdict", sa.String(length=16), nullable=True),
        sa.Column("final_verdict", sa.String(length=16), nullable=False),
        sa.Column("tier1_latency_ms", sa.Float(), nullable=False),
        sa.Column("tier2_latency_ms", sa.Float(), nullable=True),
        sa.Column("reasons_json", sa.Text(), nullable=False),
        sa.Column("shap_json", sa.Text(), nullable=False),
        sa.Column("anatomy_json", sa.Text(), nullable=False),
        sa.Column("enrichment_json", sa.Text(), nullable=False),
        sa.Column("breakdown_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_scan_records_user_id", "scan_records", ["user_id"])
    op.create_index("ix_scan_records_url_sha256", "scan_records", ["url_sha256"])
    op.create_index("ix_scan_records_registered_domain", "scan_records", ["registered_domain"])
    op.create_index("ix_scan_records_final_verdict", "scan_records", ["final_verdict"])
    op.create_index("ix_scan_records_created_at", "scan_records", ["created_at"])

    op.create_table(
        "batch_jobs",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "user_id",
            sa.String(length=36),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("filename", sa.String(length=255), nullable=False),
        sa.Column("sensitivity_profile", sa.String(length=32), nullable=False),
        sa.Column("urls_json", sa.Text(), nullable=False),
        sa.Column("total_urls", sa.Integer(), nullable=False),
        sa.Column("completed_urls", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("error_message", sa.String(length=255), nullable=True),
        sa.Column("results_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_batch_jobs_user_id", "batch_jobs", ["user_id"])

    op.create_table(
        "feedback_records",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "scan_id",
            sa.String(length=36),
            sa.ForeignKey("scan_records.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "user_id",
            sa.String(length=36),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("reported_label", sa.String(length=32), nullable=False),
        sa.Column("comment", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_feedback_records_scan_id", "feedback_records", ["scan_id"])


def downgrade() -> None:
    op.drop_table("feedback_records")
    op.drop_table("batch_jobs")
    op.drop_table("scan_records")
    op.drop_table("api_keys")
    op.drop_table("users")
