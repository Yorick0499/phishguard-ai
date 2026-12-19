# syntax=docker/dockerfile:1.7
# Multi-stage hardened Dockerfile for PhishGuard API (non-root, slim, zero-pickle)
FROM python:3.12-slim AS builder

WORKDIR /build
RUN printf 'Acquire::Retries "8";\nAcquire::http::Timeout "60";\nAcquire::ForceIPv4 "true";\n' > /etc/apt/apt.conf.d/80-retries \
    && apt-get update && apt-get install -y --no-install-recommends gcc libgomp1 \
    && rm -rf /var/lib/apt/lists/*

ENV PIP_DEFAULT_TIMEOUT=120 \
    PIP_RETRIES=10 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

COPY services/api/requirements.txt /build/requirements.txt
RUN --mount=type=cache,target=/root/.cache/pip \
    python -m venv /opt/venv \
    && /opt/venv/bin/pip install -q --upgrade pip \
    && /opt/venv/bin/pip install -q -r /build/requirements.txt tldextract idna \
    && rm -rf /opt/venv/lib/python3.12/site-packages/nvidia \
              /opt/venv/lib/python3.12/site-packages/plotly \
              /opt/venv/lib/python3.12/site-packages/matplotlib \
              /opt/venv/lib/python3.12/site-packages/mpl_toolkits \
    && find /opt/venv -type d -name "__pycache__" -exec rm -rf {} +

FROM python:3.12-slim AS runtime

RUN printf 'Acquire::Retries "8";\nAcquire::http::Timeout "60";\nAcquire::ForceIPv4 "true";\n' > /etc/apt/apt.conf.d/80-retries \
    && apt-get update && apt-get install -y --no-install-recommends libgomp1 curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 phishguard \
    && useradd -u 10001 -g 10001 -m -s /usr/sbin/nologin phishguard

WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
COPY packages/phishguard_core/src/phishguard_core /app/phishguard_core
COPY services/api /app/services/api
COPY services/worker_enrichment /app/services/worker_enrichment
COPY services/__init__.py /app/services/__init__.py
COPY ml/reports /app/reports
RUN mkdir -p /app/artifacts /app/feeds && chown -R 10001:10001 /app/artifacts /app/feeds

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH="/app" \
    HOME="/tmp" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER 10001:10001
EXPOSE 8000

HEALTHCHECK --interval=20s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8000/api/v1/health || exit 1

CMD ["uvicorn", "services.api.app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2", "--proxy-headers", "--forwarded-allow-ips", "127.0.0.1,172.16.0.0/12,10.0.0.0/8"]
