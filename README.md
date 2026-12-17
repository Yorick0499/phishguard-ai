# PhishGuard AI

**Production-Grade Two-Tier Hybrid AI Phishing URL Detector with Isolated Playwright Sandbox, Explainable AI (TreeSHAP) & Defense-in-Depth Architecture.**

[![CI](https://github.com/Yorick0499/phishguard-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/Yorick0499/phishguard-ai/actions/workflows/ci.yml)

---

## 1. Architecture Overview

PhishGuard AI uses a **Two-Tier Hybrid ML Pipeline** with **Graceful Degradation** and **strict network isolation** for analyzing untrusted, potentially malicious URLs:

```mermaid
flowchart LR
    User["Browser / API Client"] --> Nginx["Nginx Proxy (OWASP Headers)"]
    Nginx --> Web["Next.js App Router (Defanged UI + XAI)"]
    Nginx --> API["FastAPI Async API (REST + SSE)"]

    subgraph backend_net ["backend_net (internal: true — NO internet)"]
        API --> PG[("PostgreSQL 16")]
        API --> Redis[("Redis 7 Cache & RL")]
        Worker["ARQ Enrichment Worker"] --> Redis
    end

    subgraph tier1 ["Tier 1 Fast (<35 ms p95, Offline, Zero-Pickle)"]
        API --> Core["phishguard_core (76 Layer A Features)"]
        API --> Stack["LGB + XGB + CatBoost + Char-Ngram + CharCNN-BiGRU ONNX INT8"]
    end

    subgraph enrichment ["Layer C Live Enrichment (SSRF-Guarded)"]
        API --> Guard["ssrf_guard.py (IP Pinning + CIDR Block)"]
        Guard --> Net["DNS / SPF / DMARC / RDAP / Pinned TLS"]
    end

    subgraph sandbox_zone ["Isolated Sandbox (ZERO access to DB/Redis)"]
        API -->|"sandbox_bridge_net (internal)"| Sandbox["Playwright Chromium (read_only, non-root, 5s timeout)"]
        Sandbox -->|"sandbox_egress_net"| Target["Untrusted Target URL"]
    end
```

---

## 2. ML Benchmark Results (Zero Data Leakage)

All models were trained and evaluated on the **exact same Domain-Grouped (`eTLD+1`) split** (`0` shared domains between train/val/test across **120,923 unique training domains**) plus a strictly disjoint **Out-of-Time (Temporal) Holdout** built from live **OpenPhish**, **CERT.pl**, unseen **Tranco** domains, and **Hard Negatives** (legitimate login/OAuth/cloud-hosting/shortener URLs).

- **Hardware:** Intel Core i5-11400H (12 threads) + NVIDIA GeForce RTX 3050 Ti Laptop GPU (4 GB VRAM, FP16 AMP)
- **Legacy Baseline (prior thesis model on external data):** `F1 = 0.6950` (collapsed under HTTPS concept drift & `t.co` substring bug)

### Model Comparison (`ml/reports/benchmark_report.md`)

| Model | Test ROC-AUC | Test PR-AUC | Test F1 | Test Rec@0.5%FPR | Test Rec@1%FPR | OOT ROC-AUC | OOT PR-AUC | OOT F1 | Brier | ECE |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `char_ngram_linear` (JSON+NPZ) | 0.9773 | 0.9779 | 0.9156 | 0.6512 | 0.7107 | 0.9426 | 0.8828 | 0.8098 | 0.0598 | 0.0134 |
| `lightgbm` (`.txt`) | 0.9658 | 0.9677 | 0.8858 | 0.6141 | 0.6697 | 0.9467 | 0.9061 | 0.8102 | 0.0743 | 0.0074 |
| `xgboost_cuda` (`.ubj`) | 0.9657 | 0.9676 | 0.8880 | 0.6161 | 0.6710 | 0.9485 | 0.9094 | 0.8097 | 0.0744 | 0.0054 |
| `catboost` (`.cbm`) | 0.9655 | 0.9675 | 0.8871 | 0.6054 | 0.6647 | 0.9487 | 0.9092 | 0.8134 | 0.0746 | 0.0096 |
| `char_cnn_bigru_onnx_int8` (FP16 → INT8) | 0.9773 | 0.9785 | 0.9120 | 0.6837 | 0.7400 | 0.9577 | 0.9237 | 0.8490 | 0.0605 | 0.0100 |
| `electra_small_fp16` (14M benchmark) | 0.9729 | 0.9728 | 0.9063 | 0.5990 | 0.6669 | 0.9616 | 0.9276 | 0.8670 | 0.0664 | 0.0191 |
| **`stacking_tier1_calibrated` (Prod Tier 1)** | **0.9841** | **0.9847** | **0.9280** | **0.7274** | **0.7834** | **0.9565** | **0.9187** | **0.8483** | **0.0503** | **0.0032** |
| **`tier2_deep_fusion` (Layer A+B+C, 25% NaN)** | **0.9992** | **0.9992** | **0.9849** | **0.9645** | **0.9781** | — | — | — | **0.0109** | **0.0019** |

### Key Slice Metrics & Production Latency
- **Tier 1 Full 5-Model Stack CPU Latency (SHA-256 verified, zero-pickle):** **`p50 = 24.79 ms`**, **`p95 = 34.08 ms`** (strictly under the `< 40 ms p95` SLA)
- **Explicit HTTPS Phishing Slice (11,855 test URLs):** `ROC-AUC = 0.9919`, `PR-AUC = 0.9908`, `Rec@1%FPR = 0.8945`
- **Brand Impersonation Slice (1,656 test URLs):** `ROC-AUC = 0.9962`, `PR-AUC = 0.9990`, `F1 = 0.9844`
- **IDN / Homoglyph OOT Slice (275 URLs):** `ROC-AUC = 0.9918`, `PR-AUC = 0.9996`, `F1 = 0.9886`, `Rec@0.5%FPR = 0.9694`

---

## 3. Defense-in-Depth Security Controls

Every security requirement is enforced in code and covered by automated tests in `tests/security/`:

1. **SSRF & DNS Rebinding Guard (`packages/phishguard_core/src/phishguard_core/ssrf_guard.py`):**
   - Only `http` and `https`, max URL length 2048, max 5 redirects.
   - Blocks loopback, RFC1918 private networks, link-local / cloud metadata (`169.254.169.254`), CGNAT (`100.64.0.0/10`), IPv6 ULA/loopback/link-local, IPv4-mapped IPv6 (`::ffff:127.0.0.1`), and obfuscated IP encodings (decimal `2130706433`, hex `0x7f000001`, C-octal `0177.0.0.1`).
   - Dual-homed DNS rebinding defense (every resolved IP must be global public) + IP pinning in TLS connections + per-request `page.route()` validation inside Playwright.
2. **Hardened Multi-Network Docker Stack (`infra/docker-compose.yml`):**
   - `backend_net` (`internal: true`): Postgres & Redis have zero internet egress.
   - `sandbox_bridge_net` (`internal: true`) + `sandbox_egress_net`: Playwright sandbox has **zero connectivity** to Postgres, Redis, or internal services.
   - All containers enforce non-root `USER`, `read_only: true`, `tmpfs` (`noexec,nosuid,nodev`), `cap_drop: ["ALL"]`, `no-new-privileges:true`, `pids_limit`, `mem_limit`, and `cpus`.
3. **Zero Unsafe Deserialization:**
   - **Zero `pickle` or `joblib`** in production. Models ship strictly as LightGBM `.txt`, XGBoost `.ubj`, CatBoost `.cbm`, ONNX INT8 `.onnx`, and pure JSON/NPZ weights (`allow_pickle=False`), cryptographically verified via `manifest.sha256.json` before load.
4. **OWASP Web & API Security:**
   - Strict CSP, HSTS, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`.
   - All URLs in UI & API responses are **defanged (`hxxp://`, `[.]`)** and rendered strictly as non-clickable text (zero `dangerouslySetInnerHTML`).
   - Password hashing via `scrypt`, API keys hashed with SHA-256 + server pepper, sliding-window rate limiting.
5. **Automated Security Gates (Verified):**
   - `bandit` SAST: **0 Medium / 0 High**
   - `ruff check --select S`: **0 errors**
   - `pip-audit`: **0 known vulnerabilities**
   - `npm audit --audit-level=high --omit=dev`: **0 vulnerabilities**
   - `pytest tests`: **39/39 passed** (unit, SSRF/XSS/integrity/Docker hardening, full FastAPI integration)

---

## 4. Quick Start (1 Command)

### Option A — Full Hardened Docker Compose Stack
```bash
cp .env.example .env
# Edit .env to set strong secrets for POSTGRES_PASSWORD, REDIS_PASSWORD, JWT_SECRET_KEY, API_KEY_PEPPER, SANDBOX_INTERNAL_TOKEN
docker compose -f infra/docker-compose.yml up -d --build
# Open http://localhost:8080
```

### Option B — Local Development & ML Pipeline
```bash
make setup        # Create .venv and install phishguard_core + dev tools
make ingest       # Fetch OpenPhish, CERT.pl, Tranco Top 200k & Hard Negatives
make prepare      # Build zero-leakage Domain-Grouped + Out-of-Time datasets
make train        # Train all models (RTX GPU + CPU) & sign SHA-256 manifest
make eval         # Generate benchmark_report.md + slice & latency metrics
make lint         # ruff check + format check
make typecheck    # mypy strict contract check
make test         # Full pytest suite (unit + security + API integration)
make sec-scan     # Bandit SAST + Ruff security + SSRF/XSS/Docker hardening tests
```

Run backend & frontend locally:
```bash
# Terminal 1 — FastAPI API (port 8000)
PYTHONPATH=. .venv/bin/uvicorn services.api.app.main:app --host 0.0.0.0 --port 8000

# Terminal 2 — Next.js Frontend (port 3000)
cd web && npm run dev
```

### API Example
```bash
curl -X POST http://localhost:8000/api/v1/scan \
  -H "Content-Type: application/json" \
  -d '{"url": "https://inpost.paczkomat-doplata1zl.xyz/odbior/verify.php", "deep": true}'
```

---

## 5. Repository Structure

```text
├── AGENTS.md                        # Concise agent & developer handbook
├── Makefile                         # Single-line workflows
├── packages/phishguard_core/        # Single Source of Truth (canonicalize, Layer A, brands, SSRF, schemas, SHA-256)
├── ml/
│   ├── pipelines/                   # ingest_feeds.py, prepare_data.py, train_benchmark.py, evaluate.py
│   ├── models/                      # safe_linear.py, char_cnn_bigru.py, transformer_trainer.py, calibration.py
│   └── reports/                     # benchmark_report.md, benchmark_report.json
├── services/
│   ├── api/                         # FastAPI (REST + SSE, SQLAlchemy async, Alembic, JWT + SHA-256 API keys)
│   ├── worker_enrichment/           # ARQ async worker (DNS/RDAP/TLS/Sandbox + Redis cache)
│   └── sandbox/                     # Hardened Playwright Chromium container
├── web/                             # Next.js App Router + TypeScript strict + Tailwind + Recharts
├── infra/                           # Multi-network hardened docker-compose.yml + Nginx OWASP reverse proxy
└── tests/                           # Unit, security (SSRF/XSS/Docker/integrity), and API integration tests
```
