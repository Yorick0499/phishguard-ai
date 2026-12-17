# Hardened isolated Playwright Chromium Sandbox container (non-root, minimal perms)
FROM mcr.microsoft.com/playwright/python:v1.49.0-noble AS runtime

RUN groupadd -g 10002 sandbox \
    && useradd -u 10002 -g 10002 -m -s /usr/sbin/nologin sandbox

WORKDIR /app
COPY packages/phishguard_core /app/packages/phishguard_core
COPY services/sandbox/requirements.txt /app/requirements.txt
COPY services/sandbox /app/services/sandbox

RUN pip install --no-cache-dir -q /app/packages/phishguard_core \
    && pip install --no-cache-dir -q -r /app/requirements.txt \
    && chown -R 10002:10002 /app /ms-playwright

ENV PYTHONPATH="/app" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME="/tmp"

USER 10002:10002
EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/health', timeout=3)" || exit 1

CMD ["uvicorn", "services.sandbox.app.main:app", "--host", "0.0.0.0", "--port", "8090", "--workers", "1"]
