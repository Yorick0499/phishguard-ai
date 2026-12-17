# AGENTS.md — PhishGuard AI

Concise engineering guide for AI agents and developers working on this repository.

## 1. Repository Map
- `packages/phishguard_core/` — **Single Source of Truth** (installable package):
  - URL canonicalization (RFC 3986, IDNA/Punycode, homoglyph normalization)
  - Layer A lexical/structural/brand features (offline, <2 ms)
  - `ssrf_guard.py` (IP resolution, private/reserved/metadata CIDR blocking, redirect hop pinning)
  - Shared Pydantic schemas, `ReasonCodeMapper`, SHA-256 artifact verifier
- `ml/` — Data pipelines (`pipelines/`), deep/tabular models (`models/`), evaluation reports (`reports/`). Raw data (`ml/data/`) and binary models (`ml/artifacts/`) are gitignored.
- `services/api/` — FastAPI async backend (REST + SSE live scan stream, JWT + SHA-256 API keys, SQLAlchemy async + Alembic, Redis rate limiting, Tier 1 + Tier 2 inference).
- `services/worker_enrichment/` — ARQ async worker (DNS/SPF/DMARC, RDAP, TLS handshake, Tranco/IOC lookup, Sandbox orchestration, Redis cache).
- `services/sandbox/` — Hardened Playwright Chromium container (redirect expansion, DOM inspection, safe screenshot, private-IP route blocking, 5s timeout).
- `web/` — Next.js App Router + TypeScript (`strict: true`) + Tailwind CSS + Recharts (Live SSE Scanner, defanged URL Anatomy + SHAP, Batch CSV, History, API Keys, Feedback, Model Health).
- `infra/` — Hardened multi-network `docker-compose.yml` (`frontend_net`, `backend_net` internal, `sandbox_egress_net`) and Nginx reverse proxy with OWASP headers.
- `tests/` — Unit (`tests/unit/`), security (`tests/security/`), integration (`tests/integration/`).

## 2. Core Commands
- `make setup` — Create `.venv`, install `phishguard_core` editable + dev dependencies.
- `make lint` — Run `ruff check` & `ruff format --check`.
- `make typecheck` — Run `mypy` on core and services.
- `make test` — Run full `pytest` suite.
- `make sec-scan` — Run `bandit`, `ruff --select S`, and SSRF/XSS security tests.
- `make ingest` / `make prepare` / `make train` / `make eval` — ML pipeline stages.
- `make up` / `make down` — Start/stop Docker Compose stack.

## 3. Non-Negotiable Rules
1. **Single Source of Truth:** Never duplicate URL parsing, canonicalization, or Layer A feature extraction outside `packages/phishguard_core`.
2. **Zero Data Leakage:** All dataset splits MUST use Domain-Grouped (`eTLD+1`) splitting + Out-of-Time holdout. Target encoding / scalers / vectorizers fit strictly inside training folds.
3. **Safe Serialization Only:** NEVER use `pickle` or `joblib` for production model loading. Use `ONNX`, `LightGBM .txt`, `XGBoost .ubj/.json`, `CatBoost .cbm`, `safetensors`, or JSON linear weights, verified via SHA-256 manifest on load.
4. **Defense-in-Depth:**
   - Every outbound network request MUST pass through `ssrf_guard` (re-validated per redirect hop, IP pinned).
   - Never use `eval`, `exec`, `shell=True`, raw SQL interpolation, or `dangerouslySetInnerHTML`.
   - URLs in UI MUST always be defanged (`hxxp://`) and non-clickable.
   - Containers MUST run non-root, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`.
5. **Known Pitfalls (Already Fixed Here):**
   - `t.co` substring bug: always match `registered_domain in KNOWN_SHORTENERS` via `tldextract`, never substring search.
   - Missing scheme (`google.com`): canonicalize before parsing so `netloc` is never empty.
   - HTTPS concept drift: phishing predominantly uses HTTPS today; monitor HTTPS slice metrics.
6. **File Modularity & Token Hygiene:** Keep modules focused (<300 lines), run installs quietly (`-q`), redirect heavy logs to `.logs/`.
