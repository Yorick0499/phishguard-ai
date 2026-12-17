# Multi-stage hardened Dockerfile for ARQ Enrichment Worker
FROM python:3.12-slim AS builder

WORKDIR /build
COPY packages/phishguard_core /build/packages/phishguard_core
COPY services/api/requirements.txt /build/requirements.txt

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir -q --upgrade pip \
    && /opt/venv/bin/pip install --no-cache-dir -q /build/packages/phishguard_core \
    && /opt/venv/bin/pip install --no-cache-dir -q arq redis httpx dnspython pydantic-settings sqlalchemy asyncpg aiosqlite

FROM python:3.12-slim AS runtime

RUN groupadd -g 10001 phishguard \
    && useradd -u 10001 -g 10001 -m -s /usr/sbin/nologin phishguard

WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
COPY services /app/services

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH="/app" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER 10001:10001

CMD ["arq", "services.worker_enrichment.worker.tasks.WorkerSettings"]
