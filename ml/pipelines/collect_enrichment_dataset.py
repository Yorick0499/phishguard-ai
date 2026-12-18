"""SSRF-guarded real Layer C enrichment collector for leakage-free Tier 2 ML datasets.

Collects real, timestamp-aligned DNS/RDAP/TLS/Tranco/(optional Sandbox) signals for labeled URLs.
All outbound requests pass through phishguard_core.ssrf_guard and services.api.app.enrichment.
NO synthetic label-conditioned features are ever generated here.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import polars as pl
from services.api.app.config import get_settings
from services.api.app.enrichment import (
    LocalThreatIntelStore,
    call_sandbox,
    enrich_dns,
    enrich_rdap,
    enrich_tls,
    validate_for_live_enrichment,
)
from services.api.app.ml_engine import PhishGuardMLEngine

from phishguard_core import canonicalize_url

DEFAULT_OUT_DIR = Path("ml/data/layer_c")


def build_layer_c_row(
    *,
    canonical_url: str,
    registered_domain: str,
    label: int,
    source: str,
    collected_at: datetime,
    tier1_prob: float,
    tranco_rank: int | None,
    tranco_excluded: bool,
    dns_error: str | None,
    has_spf: bool,
    has_dmarc: bool,
    has_mx: bool,
    rdap_error: str | None,
    domain_age_days: int | None,
    tls_valid: bool | None,
    cert_age_days: int | None,
    sb_executed: bool,
    sb_has_password: bool,
    sb_ext_form: bool,
    sb_title_mismatch: bool,
    sb_redirects: int,
    label_observed_at: datetime | None = None,
    tier1_model_version: str = "",
) -> dict[str, Any]:
    """Build a strictly prediction-time Layer C feature row (NaN for missing/errored probes).

    Separates label_observed_at (when ground-truth label was recorded) from collected_at
    (when live Layer C probes executed) so downstream pipelines can detect/filter post-event lag.
    """
    log_tranco = (
        math.log10(tranco_rank)
        if (tranco_rank is not None and tranco_rank > 0 and not tranco_excluded)
        else float("nan")
    )
    dns_ok = dns_error is None
    rdap_ok = rdap_error is None and domain_age_days is not None
    obs_dt = label_observed_at if label_observed_at is not None else collected_at
    lag_sec = max(0.0, (collected_at - obs_dt).total_seconds())

    return {
        "canonical_url": canonical_url,
        "registered_domain": registered_domain.lower(),
        "label": int(label),
        "source": source,
        "label_observed_at": obs_dt.isoformat(),
        "label_observed_ts": float(obs_dt.timestamp()),
        "collected_at": collected_at.isoformat(),
        "collected_ts": float(collected_at.timestamp()),
        "observation_lag_seconds": round(lag_sec, 2),
        "tier1_model_version": tier1_model_version,
        # Model input features (strictly independent of label, NaN when probe failed/skipped)
        "tier1_prob": float(tier1_prob),
        "domain_age_days": float(domain_age_days)
        if rdap_ok and domain_age_days is not None
        else float("nan"),
        "cert_age_days": float(cert_age_days) if cert_age_days is not None else float("nan"),
        "tls_valid": (1.0 if tls_valid else 0.0) if tls_valid is not None else float("nan"),
        "has_spf": (1.0 if has_spf else 0.0) if dns_ok else float("nan"),
        "has_dmarc": (1.0 if has_dmarc else 0.0) if dns_ok else float("nan"),
        "has_mx": (1.0 if has_mx else 0.0) if dns_ok else float("nan"),
        "log_tranco_rank": float(log_tranco),
        "sb_has_password": (1.0 if sb_has_password else 0.0) if sb_executed else float("nan"),
        "sb_ext_form": (1.0 if sb_ext_form else 0.0) if sb_executed else float("nan"),
        "sb_title_mismatch": (1.0 if sb_title_mismatch else 0.0) if sb_executed else float("nan"),
        "sb_redirects": float(sb_redirects) if sb_executed else float("nan"),
        # Provenance / availability flags (not fed directly unless desired for monitoring)
        "dns_ok": int(dns_ok),
        "rdap_ok": int(rdap_ok),
        "tls_ok": int(tls_valid is not None),
        "sandbox_ok": int(sb_executed),
    }


async def collect_batch(
    records: list[tuple[str, int, str, datetime | None]],
    *,
    concurrency: int = 8,
    run_sandbox: bool = False,
) -> list[dict[str, Any]]:
    """Collect real SSRF-guarded Layer C features using strictly verified Tier 1 models (never heuristic fallback)."""
    settings = get_settings()
    engine = PhishGuardMLEngine(settings.model_artifacts_dir, fail_closed=True)
    if engine.mode != "production_verified":
        raise RuntimeError(
            f"Refusing to collect Tier 2 training data with non-verified Tier 1 engine ({engine.mode})"
        )
    ti_store = LocalThreatIntelStore(settings.feeds_dir)

    sem = asyncio.Semaphore(max(1, concurrency))
    rdap_sem = asyncio.Semaphore(3)  # Polite RDAP rate limit
    rdap_cache: dict[str, tuple[str | None, int | None]] = {}

    async def _one(
        raw_url: str, label: int, source: str, obs_at: datetime | None
    ) -> dict[str, Any] | None:
        async with sem:
            try:
                c = canonicalize_url(raw_url)
                t1 = await asyncio.to_thread(engine.predict_tier1, c.canonical_url)
            except Exception:
                return None

            collected_at = datetime.now(UTC)
            ti = ti_store.lookup(c)
            target, ssrf_err = await validate_for_live_enrichment(c.canonical_url)

            dns_err: str | None = ssrf_err
            has_spf = has_dmarc = has_mx = False
            rdap_err: str | None = ssrf_err
            dom_age: int | None = None
            tls_valid: bool | None = None
            cert_age: int | None = None
            sb_exec = sb_pass = sb_ext = sb_mis = False
            sb_redir = 0

            if target is not None:
                dom = c.registered_domain.lower()
                dns_res, tls_res = await asyncio.gather(
                    enrich_dns(target, dom, timeout=2.0),
                    enrich_tls(target, timeout=2.0),
                )
                dns_err = dns_res.error
                has_spf = dns_res.has_spf
                has_dmarc = dns_res.has_dmarc
                has_mx = dns_res.has_mx
                tls_valid = tls_res.valid
                cert_age = tls_res.cert_age_days

                if dom in rdap_cache:
                    rdap_err, dom_age = rdap_cache[dom]
                else:
                    async with rdap_sem:
                        rdap_res = await enrich_rdap(dom, timeout=2.5)
                        rdap_err = rdap_res.error
                        dom_age = rdap_res.domain_age_days
                        rdap_cache[dom] = (rdap_err, dom_age)

                if run_sandbox:
                    sb = await call_sandbox(
                        c.canonical_url,
                        settings.sandbox_url,
                        settings.sandbox_internal_token,
                        settings.sandbox_timeout_seconds,
                    )
                    sb_exec = sb.executed
                    sb_pass = sb.has_password_input
                    sb_ext = sb.external_form_action
                    sb_mis = sb.title_domain_mismatch
                    sb_redir = sb.redirect_count

            return build_layer_c_row(
                canonical_url=c.canonical_url,
                registered_domain=c.registered_domain,
                label=label,
                source=source,
                collected_at=collected_at,
                tier1_prob=t1.probability,
                tranco_rank=ti.tranco_rank,
                tranco_excluded=ti.tranco_excluded_shared_host,
                dns_error=dns_err,
                has_spf=has_spf,
                has_dmarc=has_dmarc,
                has_mx=has_mx,
                rdap_error=rdap_err,
                domain_age_days=dom_age,
                tls_valid=tls_valid,
                cert_age_days=cert_age,
                sb_executed=sb_exec,
                sb_has_password=sb_pass,
                sb_ext_form=sb_ext,
                sb_title_mismatch=sb_mis,
                sb_redirects=sb_redir,
                label_observed_at=obs_at,
                tier1_model_version=engine.model_version,
            )

    tasks = [_one(u, lbl, src, obs) for u, lbl, src, obs in records]
    results = await asyncio.gather(*tasks)
    return [r for r in results if r is not None]


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Collect real timestamped Layer C enrichment records."
    )
    parser.add_argument(
        "--input-parquet",
        type=Path,
        required=True,
        help="Parquet with canonical_url, label, source",
    )
    parser.add_argument("--output-parquet", type=Path, default=DEFAULT_OUT_DIR / "snapshot.parquet")
    parser.add_argument("--max-samples", type=int, default=500, help="Stratified cap per run")
    parser.add_argument("--concurrency", type=int, default=8)
    parser.add_argument("--run-sandbox", action="store_true")
    args = parser.parse_args()

    df = pl.read_parquet(args.input_parquet)
    half = max(1, args.max_samples // 2)
    pos = df.filter(pl.col("label") == 1).head(half)
    neg = df.filter(pl.col("label") == 0).head(half)
    sub = pl.concat([pos, neg])

    records = [
        (str(r["canonical_url"]), int(r["label"]), str(r.get("source", "unknown")), None)
        for r in sub.iter_rows(named=True)
    ]
    rows = asyncio.run(
        collect_batch(records, concurrency=args.concurrency, run_sandbox=args.run_sandbox)
    )
    args.output_parquet.parent.mkdir(parents=True, exist_ok=True)
    out_df = pl.DataFrame(rows)
    out_df.write_parquet(args.output_parquet)

    summary = {
        "rows": len(out_df),
        "pos_rate": round(float(out_df["label"].mean()), 4) if len(out_df) else 0.0,
        "dns_ok_rate": round(float(out_df["dns_ok"].mean()), 4) if len(out_df) else 0.0,
        "rdap_ok_rate": round(float(out_df["rdap_ok"].mean()), 4) if len(out_df) else 0.0,
        "tls_ok_rate": round(float(out_df["tls_ok"].mean()), 4) if len(out_df) else 0.0,
        "sandbox_ok_rate": round(float(out_df["sandbox_ok"].mean()), 4) if len(out_df) else 0.0,
    }
    print("Collected real Layer C snapshot:", json.dumps(summary))


if __name__ == "__main__":
    main()
