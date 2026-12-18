"""Leakage-free Tier 2 ML fusion trainer on REAL, timestamp-aligned Layer C enrichment snapshots.

Enforces:
1. Strict chronological splitting (Train < Val < OOT Test by collected_ts).
2. Strict zero registered_domain overlap across Train, Val, and OOT.
3. Calibration fitted strictly on Val (zero peeking at OOT).
4. Automatic OOT Promotion Gate: only exports production artifact if Tier 2 beats Tier 1 on untouched OOT.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any

import lightgbm as lgb
import numpy as np
import polars as pl
from ml.models.calibration import SafeCalibrator, compute_metrics

TIER2_FEATURE_NAMES: tuple[str, ...] = (
    "tier1_prob",
    "domain_age_days",
    "cert_age_days",
    "tls_valid",
    "has_spf",
    "has_dmarc",
    "has_mx",
    "log_tranco_rank",
    "sb_has_password",
    "sb_ext_form",
    "sb_title_mismatch",
    "sb_redirects",
)

N_JOBS = max(1, (os.cpu_count() or 8) - 2)


def split_temporal_domain_grouped(
    df: pl.DataFrame,
    *,
    train_frac: float = 0.60,
    val_frac: float = 0.20,
    max_observation_lag_seconds: float | None = None,
) -> tuple[pl.DataFrame, pl.DataFrame, pl.DataFrame]:
    """Deduplicate by canonical_url, filter excessive post-event lag, and split chronologically with 0% domain overlap."""
    work = df
    if max_observation_lag_seconds is not None and "observation_lag_seconds" in work.columns:
        work = work.filter(pl.col("observation_lag_seconds") <= max_observation_lag_seconds)

    ts_col = "label_observed_ts" if "label_observed_ts" in work.columns else "collected_ts"
    ordered = work.sort(ts_col)
    if "canonical_url" in ordered.columns:
        ordered = ordered.unique(subset=["canonical_url"], keep="first", maintain_order=True)

    n = len(ordered)
    if n < 30:
        raise ValueError(f"Need at least 30 deduplicated Layer C rows to split cleanly (got {n})")

    i_train = int(n * train_frac)
    i_val = int(n * (train_frac + val_frac))

    # Align split cutoffs to strict timestamp boundaries when distinct timestamps exist
    ts_vals = ordered[ts_col].to_list()
    train_cutoff = float(ts_vals[i_train - 1])
    val_cutoff = float(ts_vals[i_val - 1])

    train_df = ordered.filter(pl.col(ts_col) <= train_cutoff)
    if len(train_df) >= n:
        # Fallback if all rows share an identical timestamp (single-batch fixture)
        train_df = ordered.slice(0, i_train)
        val_raw = ordered.slice(i_train, i_val - i_train)
        oot_raw = ordered.slice(i_val, n - i_val)
    else:
        val_raw = ordered.filter((pl.col(ts_col) > train_cutoff) & (pl.col(ts_col) <= val_cutoff))
        oot_raw = ordered.filter(pl.col(ts_col) > val_cutoff)
        if len(val_raw) == 0 or len(oot_raw) == 0:
            train_df = ordered.slice(0, i_train)
            val_raw = ordered.slice(i_train, i_val - i_train)
            oot_raw = ordered.slice(i_val, n - i_val)

    train_doms = set(train_df["registered_domain"].to_list())
    val_df = val_raw.filter(~pl.col("registered_domain").is_in(list(train_doms)))
    val_doms = set(val_df["registered_domain"].to_list())

    seen_doms = train_doms | val_doms
    oot_df = oot_raw.filter(~pl.col("registered_domain").is_in(list(seen_doms)))
    oot_doms = set(oot_df["registered_domain"].to_list())

    # Mandatory zero-leakage invariants
    assert len(train_doms & val_doms) == 0, "LEAKAGE: train & val share domains"
    assert len(train_doms & oot_doms) == 0, "LEAKAGE: train & oot share domains"
    assert len(val_doms & oot_doms) == 0, "LEAKAGE: val & oot share domains"
    if len(train_df) > 0 and len(val_df) > 0:
        assert float(train_df[ts_col].max()) <= float(val_df[ts_col].min())  # type: ignore[arg-type]
    if len(val_df) > 0 and len(oot_df) > 0:
        assert float(val_df[ts_col].max()) <= float(oot_df[ts_col].min())  # type: ignore[arg-type]

    return train_df, val_df, oot_df


def evaluate_promotion_gate(
    tier1_oot: dict[str, float],
    tier2_oot: dict[str, float],
    *,
    oot_rows: int,
    min_oot_rows: int = 200,
    min_pr_auc_lift: float = 0.005,
    max_ece_regression: float = 0.015,
) -> tuple[bool, list[str]]:
    """Decide whether a real Tier 2 ML model qualifies for production promotion."""
    reasons: list[str] = []
    if oot_rows < min_oot_rows:
        reasons.append(f"insufficient_oot_rows:{oot_rows}<{min_oot_rows}")
    if tier2_oot["pr_auc"] < tier1_oot["pr_auc"] + min_pr_auc_lift:
        reasons.append(
            f"pr_auc_lift_too_small:{tier2_oot['pr_auc']:.4f}_vs_{tier1_oot['pr_auc']:.4f}"
        )
    if tier2_oot["recall_at_fpr_1_0pct"] < tier1_oot["recall_at_fpr_1_0pct"]:
        reasons.append(
            f"recall_at_1pct_fpr_regressed:{tier2_oot['recall_at_fpr_1_0pct']:.4f}_vs_{tier1_oot['recall_at_fpr_1_0pct']:.4f}"
        )
    if tier2_oot["ece"] > tier1_oot["ece"] + max_ece_regression:
        reasons.append(f"ece_regressed:{tier2_oot['ece']:.4f}_vs_{tier1_oot['ece']:.4f}")
    return len(reasons) == 0, reasons


def train_and_evaluate_tier2_real(
    df: pl.DataFrame,
    *,
    out_dir: Path | None = None,
    min_oot_rows: int = 200,
) -> dict[str, Any]:
    """Train Tier 2 LightGBM on real timestamped Layer C data and evaluate against Tier 1 on OOT."""
    train_df, val_df, oot_df = split_temporal_domain_grouped(df)

    def _xy(sub: pl.DataFrame) -> tuple[np.ndarray, np.ndarray]:
        x = sub.select(list(TIER2_FEATURE_NAMES)).to_numpy().astype(np.float32)
        y = sub["label"].to_numpy().astype(np.int32)
        return x, y

    x_tr, y_tr = _xy(train_df)
    x_va, y_va = _xy(val_df)
    x_oo, y_oo = _xy(oot_df)

    dtrain = lgb.Dataset(x_tr, label=y_tr, feature_name=list(TIER2_FEATURE_NAMES))
    dval = lgb.Dataset(x_va, label=y_va, reference=dtrain, feature_name=list(TIER2_FEATURE_NAMES))
    params = {
        "objective": "binary",
        "metric": ["auc", "binary_logloss"],
        "learning_rate": 0.04,
        "num_leaves": 15,
        "min_child_samples": 20,
        "subsample": 0.8,
        "colsample_bytree": 0.85,
        "reg_alpha": 1.0,
        "reg_lambda": 5.0,
        "n_jobs": N_JOBS,
        "verbose": -1,
        "seed": 42,
    }
    model = lgb.train(
        params,
        dtrain,
        num_boost_round=300,
        valid_sets=[dval],
        callbacks=[lgb.early_stopping(25, verbose=False)],
    )

    raw_va = np.asarray(model.predict(x_va), dtype=np.float64)
    raw_oo = np.asarray(model.predict(x_oo), dtype=np.float64)

    calibrator = SafeCalibrator.fit_platt(raw_va, y_va)
    cal_va = calibrator.predict(raw_va)
    cal_oo = calibrator.predict(raw_oo)

    t1_oot_probs = x_oo[:, 0].astype(np.float64)
    t1_oot_metrics = compute_metrics(y_oo, t1_oot_probs)
    t2_val_metrics = compute_metrics(y_va, cal_va)
    t2_oot_metrics = compute_metrics(y_oo, cal_oo)

    promoted, block_reasons = evaluate_promotion_gate(
        t1_oot_metrics,
        t2_oot_metrics,
        oot_rows=len(oot_df),
        min_oot_rows=min_oot_rows,
    )

    if promoted and out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        model.save_model(str(out_dir / "tier2_fusion_lgb.txt"))
        calibrator.save(out_dir / "tier2_calibrator.json")

    return {
        "provenance": {
            "train_rows": len(train_df),
            "val_rows": len(val_df),
            "oot_rows": len(oot_df),
            "train_pos_rate": round(float(y_tr.mean()), 4),
            "val_pos_rate": round(float(y_va.mean()), 4),
            "oot_pos_rate": round(float(y_oo.mean()), 4),
            "features": list(TIER2_FEATURE_NAMES),
            "split_method": "chronological_domain_grouped",
        },
        "tier1_baseline_oot": t1_oot_metrics,
        "tier2_real_val": t2_val_metrics,
        "tier2_real_oot": t2_oot_metrics,
        "promotion_gate": {
            "promoted": promoted,
            "block_reasons": block_reasons,
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Train real Tier 2 ML fusion on timestamped Layer C data."
    )
    parser.add_argument("--input-dir", type=Path, default=Path("ml/data/layer_c"))
    parser.add_argument("--out-dir", type=Path, default=Path("ml/artifacts/tier2_candidate"))
    parser.add_argument(
        "--report-path", type=Path, default=Path("ml/reports/tier2_real_evaluation.json")
    )
    parser.add_argument("--min-oot-rows", type=int, default=200)
    args = parser.parse_args()

    parquet_files = sorted(args.input_dir.glob("*.parquet"))
    if not parquet_files:
        raise SystemExit(
            f"No real Layer C parquet snapshots found in {args.input_dir}. "
            "Run ml/pipelines/collect_enrichment_dataset.py across disjoint time windows first."
        )

    df = pl.concat([pl.read_parquet(p) for p in parquet_files])
    report = train_and_evaluate_tier2_real(df, out_dir=args.out_dir, min_oot_rows=args.min_oot_rows)
    args.report_path.parent.mkdir(parents=True, exist_ok=True)
    args.report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("Tier 2 Real Evaluation:", json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
