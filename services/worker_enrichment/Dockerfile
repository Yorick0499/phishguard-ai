# syntax=docker/dockerfile:1.7
# Multi-stage hardened Dockerfile for ARQ Enrichment Worker
FROM python:3.12-slim AS builder

WORKDIR /build
COPY packages/phishguard_core /build/packages/phishguard_core

ENV PIP_DEFAULT_TIMEOUT=120 \
    PIP_RETRIES=10 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN --mount=type=cache,target=/root/.cache/pip \
    python -m venv /opt/venv \
    && /opt/venv/bin/pip install -q --upgrade pip \
    && /opt/venv/bin/pip install -q /build/packages/phishguard_core \
    && /opt/venv/bin/pip install -q arq redis httpx dnspython pydantic-settings sqlalchemy asyncpg aiosqlite

FROM python:3.12-slim AS runtime

RUN groupadd -g 10001 phishguard \
    && useradd -u 10001 -g 10001 -m -s /usr/sbin/nologin phishguard

WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
COPY services /app/services

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH="/app" \
    HOME="/tmp" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER 10001:10001

CMD ["arq", "services.worker_enrichment.worker.tasks.WorkerSettings"]
