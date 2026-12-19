<p align="center">
  <img src="docs/assets/hero-banner.svg" alt="PhishGuard AI — Two-Tier Hybrid Phishing URL Detector & Zero-Trust Sandbox" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/Yorick0499/phishguard-ai/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/Yorick0499/phishguard-ai/ci.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=white&label=CI%20PIPELINE&labelColor=0f172a&color=10b981" alt="CI Pipeline" />
  </a>
  <img src="https://img.shields.io/badge/PYTEST-59%2F59%20PASSING-10b981?style=for-the-badge&logo=pytest&logoColor=10b981&labelColor=0f172a" alt="Pytest 59/59 Passing" />
  <img src="https://img.shields.io/badge/SAST%20%26%20AUDIT-0%20HIGH%2FMED-00f5d4?style=for-the-badge&logo=shield&logoColor=00f5d4&labelColor=0f172a" alt="SAST 0 High/Med" />
  <img src="https://img.shields.io/badge/DEPENDABOT-ENABLED-818cf8?style=for-the-badge&logo=dependabot&logoColor=818cf8&labelColor=0f172a" alt="Dependabot Enabled" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/PYTHON-3.12-38bdf8?style=for-the-badge&logo=python&logoColor=38bdf8&labelColor=0f172a" alt="Python 3.12" />
  <img src="https://img.shields.io/badge/FASTAPI-ASYNC%20%2B%20SSE-00f5d4?style=for-the-badge&logo=fastapi&logoColor=00f5d4&labelColor=0f172a" alt="FastAPI Async + SSE" />
  <img src="https://img.shields.io/badge/NEXT.JS-15%20APP%20ROUTER-e2e8f0?style=for-the-badge&logo=nextdotjs&logoColor=white&labelColor=0f172a" alt="Next.js 15" />
  <img src="https://img.shields.io/badge/DOCKER-6--NET%20ZERO--TRUST-38bdf8?style=for-the-badge&logo=docker&logoColor=38bdf8&labelColor=0f172a" alt="Docker 6-Net Zero-Trust" />
  <img src="https://img.shields.io/badge/MODELS-ZERO--PICKLE%20SHA--256-10b981?style=for-the-badge&logo=onnx&logoColor=10b981&labelColor=0f172a" alt="Zero-Pickle SHA-256" />
</p>

<p align="center">
  <strong>Production-Grade Two-Tier Hybrid AI Phishing URL Detector</strong> with <strong>Zero-Trust Playwright Sandbox</strong>, <strong>Pinned-IP SSRF Egress Proxy</strong>, and <strong>Explainable AI (TreeSHAP)</strong>.
</p>

<p align="center">
  <a href="#1-zero-trust-architecture--docker-isolation">Architecture &amp; Isolation</a> ·
  <a href="#2-final-system-evaluation--ml-benchmarks">Final System Score</a> ·
  <a href="#model-comparison-verified-against-mlreportsbenchmark_reportjson">Model Benchmarks</a> ·
  <a href="#3-defense-in-depth-security-controls">Defense-in-Depth</a> ·
  <a href="#4-quick-start">Quick Start</a> ·
  <a href="#5-repository-structure">Repository Map</a>
</p>

---

## 1. Zero-Trust Architecture & Docker Isolation

PhishGuard AI separates **untrusted URL inspection**, **ML inference**, and **stateful data stores** across **8 hardened containers** and **6 segmented Docker networks** (3 strictly `internal: true` with zero internet routing):

<p align="center">
  <img src="docs/assets/architecture-isolation.svg" alt="Zero-Trust Docker Architecture and Network Isolation Layers" width="100%" />
</p>

### Docker Network Segmentation Matrix

| Isolation Zone / Network | Type | Attached Services | Security Boundary &amp; Enforcement |
|---|---|---|---|
| **`frontend_net`** | Bridge | `nginx`, `web`, `api` | Public ingress on `:8080` only via Nginx (OWASP headers, strict CSP, `10r/s` rate limit, query-stripped logs). `worker`, `postgres`, `redis`, `sandbox` are unreachable here. |
| **`backend_net`** | **`internal: true`** | `api`, `worker`, `postgres`, `redis` | **Zero internet egress.** Houses PostgreSQL 16 (advisory-locked schema init) and Redis 7 (atomic Lua sliding-window RL + ARQ broker + TTL cache). Completely unreachable from sandbox containers. |
| **`enrichment_egress_net`** | Bridge | `api`, `worker` | Outbound live Layer C enrichment (DNS/SPF/DMARC, per-hop RDAP, IP-pinned TLS). **100% gated by `ssrf_guard.py`** (dual-stack IPv4/IPv6 DNS check + private/metadata/CGNAT CIDR block). |
| **`sandbox_bridge_net`** | **`internal: true`** | `api`, `worker`, `sandbox` | Dedicated internal RPC channel (`:8090`, HMAC `X-Sandbox-Token`). Prevents `sandbox` from ever touching `postgres` or `redis`. |
| **`sandbox_proxy_net`** | **`internal: true`** | `sandbox`, `sandbox-egress-proxy` | Forces 100% of Playwright Chromium traffic through `:3128`. The browser container has **zero direct internet access**. |
| **`sandbox_egress_net`** | Bridge | `sandbox-egress-proxy` | Sole browser egress point to the public internet. Strips spoofed `Host:` headers, validates every HTTP/`CONNECT` target via `ssrf_guard`, and connects directly to **pinned-IP TCP sockets** (eliminates DNS rebinding / TOCTOU). |

<details>
<summary><strong>View Interactive Mermaid Topology (Click to expand)</strong></summary>

```mermaid
flowchart LR
    User["SOC Analyst / API Client"] -->|":8080"| Nginx

    subgraph docker_host ["Docker Compose Host (non-root · read_only · cap_drop: ALL · no-new-privileges)"]
        subgraph frontend_net ["ZONE 1: frontend_net (bridge)"]
            Nginx["nginx (:8080, OWASP CSP, 10r/s RL)"] --> Web["web (Next.js 15, Defanged UI + TreeSHAP)"]
            Nginx -->|"/api/*"| API
        end

        subgraph compute ["ZONE 2: Core Compute & ML Inference"]
            API["api (FastAPI REST + POST-SSE, Tier 1 <35ms + Tier 2 Fusion)"]
            Worker["worker (ARQ Async Batch + Enrichment)"]
        end

        subgraph backend_net ["ZONE 3: backend_net (internal: true — ZERO INTERNET)"]
            PG[("postgres:16-alpine")]
            Redis[("redis:7-alpine (Lua RL + Cache + ARQ)")]
        end

        subgraph enrichment_net ["ZONE 4: enrichment_egress_net (SSRF-Guarded)"]
            Guard["ssrf_guard.py (Dual-Stack DNS + IP Pinning)"]
        end

        subgraph sandbox_zone ["ZONE 5: Two-Container Zero-Trust Sandbox"]
            Sandbox["sandbox (Playwright Chromium — NO DB/Redis, NO direct internet)"]
            EgressProxy["sandbox-egress-proxy (:3128 — Pinned-IP TCP Sockets)"]
            Sandbox -->|"sandbox_proxy_net (internal)"| EgressProxy
        end

        API --> PG
        API --> Redis
        Worker --> PG
        Worker --> Redis
        API --> Guard
        API -->|"sandbox_bridge_net (internal)"| Sandbox
        Worker -->|"sandbox_bridge_net (internal)"| Sandbox
    end

    Guard -->|"Ports 80/443"| LiveInfra["Public DNS / RDAP / TLS"]
    EgressProxy -->|"sandbox_egress_net"| Target["Untrusted Target URL"]
```

</details>

---

## 2. Final System Evaluation & ML Benchmarks

<p align="center">
  <img src="docs/assets/model-scorecard.svg" alt="PhishGuard AI Final System Evaluation Scorecard" width="100%" />
</p>

### Official End-to-End System Score

> **What single evaluation score represents the production PhishGuard AI system?**
>
> The official, leak-free quantitative benchmark of the production system is **`stacking_tier1_calibrated`** — our Platt-calibrated 5-model stacking ensemble (`char_ngram_linear` + `lightgbm` + `char_cnn_bigru_onnx_int8` + `catboost` + `xgboost_cuda`) running strictly on CPU within the `< 40 ms p95` SLA:
>
> | Evaluation Dimension | Official System Result | Notes / Context |
> |---|---|---|
> | **Domain-Grouped Test Set** (`36,891` URLs, `0` shared domains) | **`ROC-AUC 0.9841`** · **`PR-AUC 0.9847`** · **`F1 0.9280`** | Precision `0.9252` · Recall `0.9309` · **`+0.2330 F1`** over legacy thesis baseline (`0.6950`) |
> | **Low-FPR Security Operating Points (Test)** | **`Rec@0.5%FPR 0.7274`** · **`Rec@1%FPR 0.7834`** | High-precision SOC alerting thresholds |
> | **Probability Calibration (Test)** | **`ECE 0.0032`** · **`Brier 0.0503`** | Platt-calibrated meta-learner (well-calibrated risk scores) |
> | **Live Out-of-Time Holdout** (`12,963` unseen URLs, `37.9%` pos) | **`ROC-AUC 0.9565`** · **`PR-AUC 0.9187`** · **`F1 0.8483`** | Precision `0.8456` · Recall `0.8511` on live OpenPhish/CERT.pl/Tranco/Hard Negatives |
> | **Production CPU Inference Latency** (SHA-256 verified, zero-pickle) | **`p50 24.79 ms`** · **`p95 34.08 ms`** · **`mean 25.10 ms`** | Full 5-model stack + 76 Layer A features strictly under `< 40 ms p95` |
> | **Tier 2 Live Evidence Layer** (Production Runtime Extension) | **Deterministic Log-Odds + IOC Overrides** | Layers live SSRF-guarded DNS/RDAP/TLS/Tranco/Sandbox signals + OpenPhish/URLhaus hits on top of Tier 1 without inflated synthetic ML claims |

### Evaluation Protocol & Zero-Leakage Provenance

All 7 models were trained and evaluated on the **exact same Domain-Grouped (`eTLD+1`) split** (`0` shared registered domains between train/val/test) plus a strictly disjoint **Out-of-Time (Temporal) Holdout**:

- **Splits:** Train `172,184` rows (`50.0%` pos, `120,923` unique domains) · Val `36,889` (`50.0%` pos) · Test `36,891` (`50.0%` pos) · OOT `12,963` (`37.9%` pos).
- **Hardware:** Intel Core i5-11400H (12 threads) + NVIDIA GeForce RTX 3050 Ti Laptop GPU (4 GB VRAM, FP16 AMP).
- **Legacy Baseline Comparison:** Prior baseline collapsed to `F1 = 0.6950` under HTTPS concept drift and the `t.co` substring bug — resolved here via `tldextract` exact-domain matching, canonicalization-first parsing, and HTTPS-aware evaluation.

### Model Comparison (Verified Against `ml/reports/benchmark_report.json`)

| Model | Role | Format | Test ROC-AUC | Test PR-AUC | Test F1 | Rec@0.5%FPR | Rec@1%FPR | OOT ROC-AUC | OOT PR-AUC | OOT F1 | Brier | ECE |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `char_ngram_linear` | Stack Base (`w=0.5554`) | JSON + NPZ | 0.9773 | 0.9779 | 0.9156 | 0.6512 | 0.7107 | 0.9426 | 0.8828 | 0.8098 | 0.0598 | 0.0134 |
| `lightgbm` | Stack Base (`w=0.2662`) | `.txt` | 0.9658 | 0.9677 | 0.8858 | 0.6141 | 0.6697 | 0.9467 | 0.9061 | 0.8102 | 0.0743 | 0.0074 |
| `xgboost_cuda` | Stack Base (`w=0.0175`) | `.ubj` | 0.9657 | 0.9676 | 0.8880 | 0.6161 | 0.6710 | 0.9485 | 0.9094 | 0.8097 | 0.0744 | 0.0054 |
| `catboost` | Stack Base (`w=0.1166`) | `.cbm` | 0.9655 | 0.9675 | 0.8871 | 0.6054 | 0.6647 | 0.9487 | 0.9092 | 0.8134 | 0.0746 | 0.0096 |
| `char_cnn_bigru_onnx_int8` | Stack Base (`w=0.2588`) | ONNX INT8 | 0.9773 | 0.9785 | 0.9120 | 0.6837 | 0.7400 | 0.9577 | 0.9237 | 0.8490 | 0.0605 | 0.0100 |
| `electra_small_fp16` | Benchmark Ref (13.5M) | FP16 GPU | 0.9729 | 0.9728 | 0.9063 | 0.5990 | 0.6669 | 0.9616 | 0.9276 | 0.8670 | 0.0664 | 0.0191 |
| **`stacking_tier1_calibrated`** | **Prod System Core** | **Platt JSON** | **0.9841** | **0.9847** | **0.9280** | **0.7274** | **0.7834** | **0.9565** | **0.9187** | **0.8483** | **0.0503** | **0.0032** |

> **Methodological Transparency (Tier 2 &amp; Operating Limits):**
> - A prior synthetic label-conditioned Tier 2 GBDT experiment (`val ROC-AUC 0.9992`) was intentionally **decommissioned and removed** because synthetic Layer C features were generated conditionally on `y`. Production Tier 2 uses **auditable deterministic log-odds adjustments** + IOC overrides; an ML Tier 2 benchmark will only be reported once real, timestamp-aligned Layer C snapshots are collected across disjoint temporal windows.
> - OOT hard negatives (`54` URLs, `FPR@0.7 = 0.3704`) and strict-FPR OOT HTTPS recall (`Rec@0.5%FPR = 0.2778`) remain active improvement targets. Treat PhishGuard AI as a **SOC decision-support &amp; triage engine**, not a standalone security guarantee.

### High-Risk Attack Slice Breakdown (`stacking_tier1_calibrated`)

| Security Slice | Split | Sample Size | ROC-AUC | PR-AUC | F1 | Rec@0.5%FPR | Rec@1%FPR |
|---|---|---:|---:|---:|---:|---:|---:|
| **Explicit HTTPS Phishing** | Test | 11,855 | **0.9919** | **0.9908** | 0.9325 | 0.8405 | **0.8945** |
| **Brand Impersonation** | Test | 1,656 | **0.9962** | **0.9990** | **0.9844** | **0.9145** | **0.9527** |
| **IDN / Homoglyph Spoofing** | OOT | 275 | **0.9918** | **0.9996** | **0.9886** | **0.9694** | **0.9694** |
| **URL Shorteners** | Test | 35 | 0.9242 | 0.9953 | 0.9697 | 0.8485 | 0.8485 |
| **Free Cloud Hosting** | Test | 101 | 0.9245 | 0.9788 | 0.9468 | 0.1839 | 0.1839 |

---

## 3. Defense-in-Depth Security Controls

Every security control is enforced in code and continuously verified by GitHub Actions CI + `tests/security/`:

- **SSRF &amp; DNS Rebinding Prevention (`phishguard_core/ssrf_guard.py` + `services/egress_proxy/`):**
  - Strictly allows `http`/`https` on ports `80`/`443`, max URL length `2048`, max `5` redirects.
  - Blocks loopback, RFC1918 private ranges, cloud metadata (`169.254.169.254`), CGNAT (`100.64.0.0/10`), IPv6 ULA/loopback/link-local, IPv4-mapped IPv6 (`::ffff:127.0.0.1`), and obfuscated IP forms (decimal `2130706433`, hex `0x7f000001`, octal `0177.0.0.1`).
  - Dual-stack IPv4+IPv6 DNS validation, per-hop RDAP redirect pinning, IP-pinned TLS handshakes, and a dedicated **SSRF-Enforcing Egress Proxy** that strips spoofed `Host:` headers and pins TCP sockets for Playwright Chromium.
- **Zero Unsafe Deserialization &amp; Fail-Closed Integrity:**
  - **Zero `pickle` or `joblib`** in production. Models load strictly from LightGBM `.txt`, XGBoost `.ubj`, CatBoost `.cbm`, ONNX INT8 `.onnx`, and pure JSON/NPZ (`allow_pickle=False`).
  - Every artifact is verified for SHA-256 integrity, path containment (`is_relative_to`), and completeness via `manifest.sha256.json` before load (fail-closed in production).
- **OWASP API, Auth &amp; Multi-Tenant Hardening:**
  - Strict ownership enforcement (`user_id == current_user.id`) on `/scans`, `/batch`, `/batch/{id}/export.csv`, and `/feedback`; scrypt password hashing with constant-time dummy verification against user enumeration; `409` race-safe registration; fail-closed `401` on revoked JWT/API keys; throttled API-key `last_used_at` updates.
  - Atomic Redis Lua sliding-window rate limiter with bounded/pruned local fallback; `POST /api/v1/scan/stream` (no URLs in query strings or access logs); sensitive query-param redaction; CSV formula injection neutralization; trusted-proxy client IP extraction.
  - Every URL rendered in UI &amp; API responses is **defanged (`hxxp://`, `[.]`)** as non-clickable text (zero `dangerouslySetInnerHTML`).

### Verified Automated Security &amp; Quality Gates

| Gate | Scope | Verified Result |
|---|---|---|
| `pytest tests -q` | Unit, SSRF/XSS/Egress Proxy/Docker Hardening, Full FastAPI Integration | **59 / 59 PASSED** |
| `bandit -ll` | Static Application Security Testing (`packages/` + `services/`) | **0 Medium / 0 High** |
| `ruff check --select S` &amp; `ruff format` | Security lint rules + code formatting | **0 issues** |
| `mypy` | Strict static type checking across `core` &amp; all 4 services | **0 issues (25 files)** |
| `pip-audit` &amp; `npm audit --audit-level=high` | Supply-chain CVE scanning (CI + weekly Dependabot) | **0 vulnerabilities** |

---

## 4. Quick Start

### Option A — Full Hardened Docker Compose Stack (Recommended)

```bash
cp .env.example .env
# Edit .env to set strong secrets for POSTGRES_PASSWORD, REDIS_PASSWORD,
# JWT_SECRET_KEY, API_KEY_PEPPER, and SANDBOX_INTERNAL_TOKEN
docker compose --env-file .env -f infra/docker-compose.yml up -d --build
# Open http://localhost:8080
```

### Option B — Local Development &amp; ML Pipeline

```bash
make setup        # Create .venv and install phishguard_core + dev tools
make ingest       # Fetch OpenPhish, CERT.pl, Tranco Top 200k & Hard Negatives
make prepare      # Build zero-leakage Domain-Grouped + Out-of-Time datasets
make train        # Train all models (RTX GPU + CPU) & sign SHA-256 manifest
make eval         # Generate benchmark_report.md + slice & latency metrics
make lint         # ruff check + format check
make typecheck    # mypy static contract check
make test         # Full pytest suite (59 tests: unit + security + integration)
make sec-scan     # Bandit SAST + Ruff security + SSRF/XSS/Docker tests
```

Run API &amp; Web UI locally:

```bash
# Terminal 1 — FastAPI API (port 8000)
PYTHONPATH=. .venv/bin/uvicorn services.api.app.main:app --host 0.0.0.0 --port 8000

# Terminal 2 — Next.js Frontend (port 3000)
cd web && npm run dev
```

### API Usage Examples

```bash
# Synchronous scan (Tier 1 + optional Layer C deep enrichment)
curl -X POST http://localhost:8000/api/v1/scan \
  -H "Content-Type: application/json" \
  -d '{"url": "https://inpost.paczkomat-doplata1zl.xyz/odbior/verify.php", "deep": true}'

# Progressive live POST-SSE scan stream (instant Tier 1 -> TI -> DNS/TLS/RDAP -> Tier 2 final)
curl -N -X POST http://localhost:8000/api/v1/scan/stream \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com/login", "deep": false}'
```

---

## 5. Repository Structure

```text
├── .github/
│   ├── workflows/ci.yml             # Automated CI (ruff, mypy, bandit, pip/npm-audit, pytest, Next build)
│   └── dependabot.yml               # Weekly grouped updates (Actions, Python, npm, Docker, Compose)
├── docs/assets/                     # Cybersecurity hero banner, Zero-Trust isolation SVG & model scorecard
├── AGENTS.md                        # Engineering & security invariants handbook
├── Makefile                         # Reproducible dev, ML pipeline, and security commands
├── packages/phishguard_core/        # Single Source of Truth (canonicalize, 76 Layer A, brands, ssrf_guard, SHA-256)
├── ml/
│   ├── pipelines/                   # ingest_feeds.py, prepare_data.py, train_benchmark.py, evaluate.py
│   ├── models/                      # safe_linear.py, char_cnn_bigru.py, transformer_trainer.py, calibration.py
│   └── reports/                     # benchmark_report.md, benchmark_report.json, benchmark_raw.json
├── services/
│   ├── api/                         # FastAPI (REST + POST-SSE, SQLAlchemy async, Alembic, JWT + API keys, Lua RL)
│   ├── worker_enrichment/           # ARQ async worker (batch CSV, live DNS/RDAP/TLS/Sandbox + Redis cache)
│   ├── sandbox/                     # Hardened Playwright Chromium container (no DB/Redis, no direct internet)
│   └── egress_proxy/                # SSRF-enforcing HTTP/CONNECT proxy with connection-level IP pinning
├── web/                             # Next.js 15 App Router + TypeScript strict + Tailwind CSS + Recharts
├── infra/                           # Hardened 6-network docker-compose.yml + Nginx OWASP reverse proxy
└── tests/                           # 59 unit, security (SSRF/XSS/egress/Docker/integrity) & API integration tests
```
