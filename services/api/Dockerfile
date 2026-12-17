# Multi-stage hardened Dockerfile for PhishGuard API (non-root, slim, zero-pickle)
FROM python:3.12-slim AS builder

WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libgomp1 \
    && rm -rf /var/lib/apt/lists/*

COPY packages/phishguard_core /build/packages/phishguard_core
COPY services/api/requirements.txt /build/requirements.txt

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir -q --upgrade pip \
    && /opt/venv/bin/pip install --no-cache-dir -q /build/packages/phishguard_core \
    && /opt/venv/bin/pip install --no-cache-dir -q -r /build/requirements.txt

FROM python:3.12-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 phishguard \
    && useradd -u 10001 -g 10001 -m -s /usr/sbin/nologin phishguard

WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
COPY services/api /app/services/api
COPY services/__init__.py /app/services/__init__.py

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH="/app" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER 10001:10001
EXPOSE 8000

HEALTHCHECK --interval=20s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8000/api/v1/health || exit 1

CMD ["uvicorn", "services.api.app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2"]
