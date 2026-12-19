# syntax=docker/dockerfile:1.7
# Multi-stage hardened Dockerfile for ARQ Enrichment & Durable Batch Worker
FROM python:3.12-slim AS builder

WORKDIR /build
RUN printf 'Acquire::Retries "8";\nAcquire::http::Timeout "60";\nAcquire::ForceIPv4 "true";\n' > /etc/apt/apt.conf.d/80-retries \
    && apt-get update && apt-get install -y --no-install-recommends gcc libgomp1 \
    && rm -rf /var/lib/apt/lists/*

COPY packages/phishguard_core /build/packages/phishguard_core
COPY services/worker_enrichment/requirements.txt /build/requirements.txt

ENV PIP_DEFAULT_TIMEOUT=120 \
    PIP_RETRIES=10 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN --mount=type=cache,target=/root/.cache/pip \
    python -m venv /opt/venv \
    && /opt/venv/bin/pip install -q --upgrade pip \
    && /opt/venv/bin/pip install -q /build/packages/phishguard_core \
    && /opt/venv/bin/pip install -q -r /build/requirements.txt

FROM python:3.12-slim AS runtime

RUN printf 'Acquire::Retries "8";\nAcquire::http::Timeout "60";\nAcquire::ForceIPv4 "true";\n' > /etc/apt/apt.conf.d/80-retries \
    && apt-get update && apt-get install -y --no-install-recommends libgomp1 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 phishguard \
    && useradd -u 10001 -g 10001 -m -s /usr/sbin/nologin phishguard

WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
COPY services /app/services
RUN mkdir -p /app/artifacts /app/feeds && chown -R 10001:10001 /app/artifacts /app/feeds

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH="/app" \
    HOME="/tmp" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER 10001:10001

CMD ["arq", "services.worker_enrichment.worker.tasks.WorkerSettings"]
