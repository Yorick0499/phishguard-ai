"""Unit & leakage-prevention tests for Phase 5 real Layer C collector and temporal Tier 2 trainer."""

from __future__ import annotations

import math
from datetime import UTC, datetime, timedelta
from pathlib import Path

import numpy as np
import polars as pl
import pytest
from ml.pipelines.collect_enrichment_dataset import build_layer_c_row
from ml.pipelines.train_tier2_real import (
    evaluate_promotion_gate,
    split_temporal_domain_grouped,
    train_and_evaluate_tier2_real,
)


def test_build_layer_c_row_preserves_nan_on_probe_failure() -> None:
    now = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
    row_err = build_layer_c_row(
        canonical_url="https://example.org/login",
        registered_domain="example.org",
        label=0,
        source="test",
        collected_at=now,
        tier1_prob=0.12,
        tranco_rank=500,
        tranco_excluded=True,  # Shared host -> MUST become NaN!
        dns_error="partial_dns_timeout",
        has_spf=False,
        has_dmarc=False,
        has_mx=False,
        rdap_error="rdap_http_404",
        domain_age_days=None,
        tls_valid=None,
        cert_age_days=None,
        sb_executed=False,
        sb_has_password=False,
        sb_ext_form=False,
        sb_title_mismatch=False,
        sb_redirects=0,
    )
    assert math.isnan(row_err["log_tranco_rank"])
    assert math.isnan(row_err["has_spf"])
    assert math.isnan(row_err["has_dmarc"])
    assert math.isnan(row_err["domain_age_days"])
    assert math.isnan(row_err["sb_has_password"])
    assert row_err["dns_ok"] == 0
    assert row_err["rdap_ok"] == 0
    assert row_err["sandbox_ok"] == 0


def test_split_temporal_domain_grouped_enforces_zero_overlap_and_chronology() -> None:
    t0 = datetime(2026, 11, 1, tzinfo=UTC)
    rows = []
    for i in range(100):
        # Deliberately repeat domain_0 across all windows to verify it is dropped from Val/OOT!
        dom = "shared-leak.com" if i in (5, 70, 90) else f"dom-{i}.example"
        rows.append(
            {
                "canonical_url": f"https://{dom}/p/{i}",
                "registered_domain": dom,
                "label": i % 2,
                "collected_ts": (t0 + timedelta(hours=i)).timestamp(),
            }
        )
    df = pl.DataFrame(rows)
    tr, va, oo = split_temporal_domain_grouped(df)

    tr_doms = set(tr["registered_domain"].to_list())
    va_doms = set(va["registered_domain"].to_list())
    oo_doms = set(oo["registered_domain"].to_list())
    assert len(tr_doms & va_doms) == 0
    assert len(tr_doms & oo_doms) == 0
    assert len(va_doms & oo_doms) == 0
    assert "shared-leak.com" in tr_doms
    assert "shared-leak.com" not in va_doms
    assert "shared-leak.com" not in oo_doms
    assert float(tr["collected_ts"].max()) <= float(va["collected_ts"].min())  # type: ignore[arg-type]
    assert float(va["collected_ts"].max()) <= float(oo["collected_ts"].min())  # type: ignore[arg-type]


def test_promotion_gate_blocks_insufficient_or_regressed_models() -> None:
    t1 = {"pr_auc": 0.92, "recall_at_fpr_1_0pct": 0.65, "ece": 0.02}
    t2_good = {"pr_auc": 0.95, "recall_at_fpr_1_0pct": 0.72, "ece": 0.025}
    t2_weak = {"pr_auc": 0.921, "recall_at_fpr_1_0pct": 0.60, "ece": 0.05}

    ok_small, reasons_small = evaluate_promotion_gate(t1, t2_good, oot_rows=50, min_oot_rows=200)
    assert ok_small is False
    assert any("insufficient_oot_rows" in r for r in reasons_small)

    ok_weak, reasons_weak = evaluate_promotion_gate(t1, t2_weak, oot_rows=500, min_oot_rows=200)
    assert ok_weak is False
    assert len(reasons_weak) == 3

    ok_good, reasons_good = evaluate_promotion_gate(t1, t2_good, oot_rows=500, min_oot_rows=200)
    assert ok_good is True
    assert reasons_good == []


def test_train_and_evaluate_tier2_real_end_to_end(tmp_path: Path) -> None:
    rng = np.random.default_rng(7)
    t0 = datetime(2026, 10, 1, tzinfo=UTC)
    rows = []
    for i in range(180):
        y = i % 2
        t1_p = float(np.clip(rng.normal(0.75 if y else 0.25, 0.18), 0.02, 0.98))
        rows.append(
            build_layer_c_row(
                canonical_url=f"https://site-{i}.example/path",
                registered_domain=f"site-{i}.example",
                label=y,
                source="fixture",
                collected_at=t0 + timedelta(hours=i),
                tier1_prob=t1_p,
                tranco_rank=int(rng.integers(50, 5000)) if (y == 0 and i % 3 == 0) else None,
                tranco_excluded=False,
                dns_error=None,
                has_spf=bool(y == 0),
                has_dmarc=bool(y == 0),
                has_mx=True,
                rdap_error=None,
                domain_age_days=int(rng.integers(1, 20)) if y else int(rng.integers(400, 2000)),
                tls_valid=True,
                cert_age_days=10 if y else 120,
                sb_executed=False,
                sb_has_password=False,
                sb_ext_form=False,
                sb_title_mismatch=False,
                sb_redirects=0,
            )
        )
    df = pl.DataFrame(rows)
    report = train_and_evaluate_tier2_real(df, out_dir=tmp_path, min_oot_rows=200)
    assert report["provenance"]["oot_rows"] < 200
    assert report["promotion_gate"]["promoted"] is False
    assert not (tmp_path / "tier2_fusion_lgb.txt").exists()


def test_split_temporal_rejects_tiny_dataset() -> None:
    df = pl.DataFrame(
        {"registered_domain": ["a.com"], "label": [0], "collected_ts": [1700000000.0]}
    )
    with pytest.raises(ValueError, match="at least 30"):
        split_temporal_domain_grouped(df)


def test_split_temporal_deduplicates_urls_and_filters_lag() -> None:
    t0 = datetime(2026, 11, 1, tzinfo=UTC)
    rows = []
    for i in range(60):
        obs = t0 + timedelta(hours=i)
        # Duplicate URL at a later time + high-lag row
        lag_hours = 100 if i == 10 else 0
        rows.append(
            {
                "canonical_url": f"https://u-{i}.example/",
                "registered_domain": f"u-{i}.example",
                "label": i % 2,
                "label_observed_ts": obs.timestamp(),
                "collected_ts": (obs + timedelta(hours=lag_hours)).timestamp(),
                "observation_lag_seconds": float(lag_hours * 3600),
            }
        )
    # Add exact duplicate canonical_url in OOT window
    rows.append({**rows[0], "label_observed_ts": (t0 + timedelta(hours=200)).timestamp()})
    tr, va, oo = split_temporal_domain_grouped(
        pl.DataFrame(rows), max_observation_lag_seconds=3600.0
    )
    all_urls = (
        tr["canonical_url"].to_list()
        + va["canonical_url"].to_list()
        + oo["canonical_url"].to_list()
    )
    assert len(all_urls) == len(set(all_urls))
    assert "https://u-10.example/" not in all_urls
