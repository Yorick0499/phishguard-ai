# syntax=docker/dockerfile:1.7
# Minimal Zero-Trust SSRF-Enforcing Egress Proxy (pure asyncio, non-root, no browser/DB/Redis)
FROM python:3.15-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH="/app" \
    HOME="/tmp"

RUN groupadd -g 10003 egress \
    && useradd -u 10003 -g 10003 -m -s /usr/sbin/nologin egress

WORKDIR /app
RUN pip install --no-cache-dir --root-user-action=ignore -q tldextract idna pydantic

COPY packages/phishguard_core/src/phishguard_core /app/phishguard_core
COPY services/__init__.py /app/services/__init__.py
COPY services/egress_proxy /app/services/egress_proxy
RUN chown -R 10003:10003 /app

USER 10003:10003
EXPOSE 3128

HEALTHCHECK --interval=20s --timeout=3s --start-period=5s --retries=3 \
    CMD python3 -c "import socket; s=socket.create_connection(('127.0.0.1', 3128), timeout=2); s.close()" || exit 1

CMD ["python3", "-m", "services.egress_proxy.app.proxy"]
