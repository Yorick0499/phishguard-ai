# syntax=docker/dockerfile:1.7
# Minimal hardened isolated Playwright Chromium Sandbox (headless-shell, Debian Bookworm slim)
FROM python:3.12-slim-bookworm AS runtime

ENV PIP_DEFAULT_TIMEOUT=120 \
    PIP_RETRIES=10 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    PYTHONPATH="/app" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME="/tmp"

RUN printf 'Acquire::Retries "8";\nAcquire::http::Timeout "60";\nAcquire::ForceIPv4 "true";\n' > /etc/apt/apt.conf.d/80-retries \
    && apt-get update && apt-get install -y --no-install-recommends libatomic1 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10002 sandbox \
    && useradd -u 10002 -g 10002 -m -s /usr/sbin/nologin sandbox

WORKDIR /app
COPY packages/phishguard_core /app/packages/phishguard_core
COPY services/sandbox/requirements.txt .wheelhouse* /tmp/wheels/

RUN --mount=type=cache,target=/root/.cache/pip \
    (pip install --root-user-action=ignore -q --no-index --find-links=/tmp/wheels /app/packages/phishguard_core -r /tmp/wheels/requirements.txt \
     || pip install --root-user-action=ignore -q --find-links=/tmp/wheels /app/packages/phishguard_core -r /tmp/wheels/requirements.txt) \
    && rm -rf /tmp/wheels

RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    playwright install --with-deps --only-shell chromium \
    && rm -rf /var/lib/apt/lists/* \
    && chown -R 10002:10002 /ms-playwright

COPY services/__init__.py /app/services/__init__.py
COPY services/sandbox /app/services/sandbox
RUN chown -R 10002:10002 /app

USER 10002:10002
EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/health', timeout=3)" || exit 1

CMD ["uvicorn", "services.sandbox.app.main:app", "--host", "0.0.0.0", "--port", "8090", "--workers", "1"]
