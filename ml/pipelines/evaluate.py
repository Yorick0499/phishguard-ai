"""Comprehensive Evaluation Harness: Test + Out-of-Time + Slice Eval + Latency p50/p95."""

from __future__ import annotations

import json
import math
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
import onnxruntime as ort
import polars as pl
import xgboost as xgb
from catboost import CatBoostClassifier, Pool
from ml.models.calibration import SafeCalibrator, compute_metrics
from ml.models.char_cnn_bigru import encode_url_batch, encode_url_chars
from ml.models.safe_linear import SafeCharNgramLinear

from phishguard_core import (
    CATEGORICAL_FEATURE_NAMES,
    NUMERIC_FEATURE_NAMES,
    extract_layer_a,
    verify_manifest,
)

DATA_DIR = Path("ml/data/processed")
ARTIFACTS_DIR = Path("ml/artifacts/prod")
REPORTS_DIR = Path("ml/reports")


class Tier1ProdVerifier:
    """Loads signed zero-pickle production artifacts and scores URLs end-to-end on CPU."""

    def __init__(self, artifacts_dir: Path = ARTIFACTS_DIR) -> None:
        verify_manifest(artifacts_dir)
        self.cfg = json.loads((artifacts_dir / "prod_config.json").read_text(encoding="utf-8"))
        self.calibrator = SafeCalibrator.load(artifacts_dir / "tier1_calibrator.json")
        self.lgb_model = lgb.Booster(model_file=str(artifacts_dir / "layer_a_lgb.txt"))
        self.xgb_model = xgb.Booster()
        self.xgb_model.load_model(str(artifacts_dir / "layer_a_xgb.ubj"))
        self.cb_model = CatBoostClassifier()
        self.cb_model.load_model(str(artifacts_dir / "layer_a_catboost.cbm"))
        self.lin_model = SafeCharNgramLinear.load(artifacts_dir, prefix="char_ngram_linear")
        sess_opts = ort.SessionOptions()
        sess_opts.intra_op_num_threads = 2
        self.ort_sess = ort.InferenceSession(
            str(artifacts_dir / "char_cnn_bigru_int8.onnx"),
            sess_options=sess_opts,
            providers=["CPUExecutionProvider"],
        )
        self.meta_coef = np.array(self.cfg["meta_coef"], dtype=np.float64)
        self.meta_intercept = float(self.cfg["meta_intercept"])

    def score_single_url(self, raw_url: str) -> float:
        ext = extract_layer_a(raw_url)
        c = ext.canonical
        url_text = f"{c.hostname_ascii}{c.path_raw}" + (f"?{c.query}" if c.query else "")

        num_vals = [float(ext.numeric[k]) for k in NUMERIC_FEATURE_NAMES]
        cat_ids = [
            float(self.cfg["cat_vocabs"][col].get(ext.categorical[col], 0))
            for col in CATEGORICAL_FEATURE_NAMES
        ]
        te_vals = [
            float(self.cfg["te_maps"][col].get(ext.categorical[col], self.cfg["te_priors"][col]))
            for col in CATEGORICAL_FEATURE_NAMES
        ]
        x_tab = np.array([num_vals + cat_ids + te_vals], dtype=np.float32)

        p_lgb = float(self.lgb_model.predict(x_tab)[0])
        p_xgb = float(self.xgb_model.inplace_predict(x_tab)[0])
        cb_row = [*num_vals, *(ext.categorical[col] for col in CATEGORICAL_FEATURE_NAMES)]
        p_cb = float(self.cb_model.predict(cb_row, prediction_type="Probability")[1])
        p_lin = self.lin_model.predict_proba_one(url_text)
        seq = encode_url_chars(url_text).reshape(1, -1)
        dl_logit = float(self.ort_sess.run(None, {"input_ids": seq})[0][0])
        p_dl = 1.0 / (1.0 + math.exp(-max(min(dl_logit, 30.0), -30.0)))

        probs = np.clip(
            np.array([p_lgb, p_xgb, p_cb, p_lin, p_dl], dtype=np.float64), 1e-5, 1.0 - 1e-5
        )
        logits = np.log(probs / (1.0 - probs))
        z = float(np.dot(logits, self.meta_coef) + self.meta_intercept)
        raw_p = 1.0 / (1.0 + math.exp(-max(min(z, 30.0), -30.0)))
        return self.calibrator.predict_one(raw_p)

    def score_df(self, df: pl.DataFrame) -> np.ndarray:
        num = df.select(list(NUMERIC_FEATURE_NAMES)).to_numpy().astype(np.float32)
        cat_ids = [
            np.array(
                [self.cfg["cat_vocabs"][col].get(str(x), 0) for x in df[col].to_list()],
                dtype=np.float32,
            ).reshape(-1, 1)
            for col in CATEGORICAL_FEATURE_NAMES
        ]
        te_cols = [
            np.array(
                [
                    self.cfg["te_maps"][col].get(str(x), self.cfg["te_priors"][col])
                    for x in df[col].to_list()
                ],
                dtype=np.float32,
            ).reshape(-1, 1)
            for col in CATEGORICAL_FEATURE_NAMES
        ]
        x_tab = np.hstack([num, *cat_ids, *te_cols])

        p_lgb = self.lgb_model.predict(x_tab)
        p_xgb = self.xgb_model.predict(
            xgb.DMatrix(x_tab, feature_names=self.cfg["tab_feature_names"])
        )
        cols_cb = [*NUMERIC_FEATURE_NAMES, *CATEGORICAL_FEATURE_NAMES]
        cb_rows = [list(r) for r in df.select(cols_cb).iter_rows()]
        cat_idx = [len(NUMERIC_FEATURE_NAMES) + i for i in range(len(CATEGORICAL_FEATURE_NAMES))]
        p_cb = self.cb_model.predict_proba(Pool(cb_rows, cat_features=cat_idx))[:, 1]
        texts = df["url_text"].to_list()
        p_lin = self.lin_model.predict_proba_batch(texts)

        seq = encode_url_batch(texts)
        dl_outs = []
        for i in range(0, len(seq), 512):
            lgt = self.ort_sess.run(None, {"input_ids": seq[i : i + 512]})[0]
            dl_outs.append(1.0 / (1.0 + np.exp(-np.clip(lgt, -30.0, 30.0))))
        p_dl = np.concatenate(dl_outs, axis=0)

        mat = np.clip(np.column_stack([p_lgb, p_xgb, p_cb, p_lin, p_dl]), 1e-5, 1.0 - 1e-5)
        logits = np.log(mat / (1.0 - mat))
        z = logits @ self.meta_coef + self.meta_intercept
        raw_p = 1.0 / (1.0 + np.exp(-np.clip(z, -30.0, 30.0)))
        return self.calibrator.predict(raw_p)


def evaluate_slices(df: pl.DataFrame, probs: np.ndarray) -> dict[str, dict[str, object]]:
    y = df["label"].to_numpy().astype(int)
    slices: dict[str, np.ndarray] = {
        "https_explicit_urls": (df["scheme"].to_numpy() == "https")
        & (df["had_explicit_scheme"].to_numpy() == 1),
        "free_cloud_hosting": df["is_free_hosting"].to_numpy() > 0.5,
        "shorteners": df["is_shortener"].to_numpy() > 0.5,
        "idn_or_homoglyphs": (df["is_punycode"].to_numpy() > 0.5)
        | (df["has_mixed_scripts"].to_numpy() > 0.5),
        "brand_impersonation": (
            (df["brand_in_subdomain"].to_numpy() > 0.5)
            | (df["brand_in_domain_token"].to_numpy() > 0.5)
            | (df["brand_typosquat"].to_numpy() > 0.5)
        ),
        "hard_negatives": np.array(["hard_negative" in str(s) for s in df["source"].to_list()]),
    }
    out: dict[str, dict[str, object]] = {}
    for name, mask in slices.items():
        n = int(mask.sum())
        if n == 0:
            continue
        sub_y = y[mask]
        sub_p = probs[mask]
        if len(np.unique(sub_y)) == 2:
            out[name] = {"count": n, **compute_metrics(sub_y, sub_p)}
        else:
            # Single-class slice (e.g. hard negatives all label=0): report FPR or TPR at 0.5 & 0.7
            if int(sub_y[0]) == 0:
                out[name] = {
                    "count": n,
                    "fpr_at_0_5": round(float((sub_p >= 0.5).mean()), 4),
                    "fpr_at_0_7": round(float((sub_p >= 0.7).mean()), 4),
                    "mean_score": round(float(sub_p.mean()), 4),
                }
            else:
                out[name] = {
                    "count": n,
                    "recall_at_0_5": round(float((sub_p >= 0.5).mean()), 4),
                    "mean_score": round(float(sub_p.mean()), 4),
                }
    return out


def run_evaluation() -> None:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    verifier = Tier1ProdVerifier(ARTIFACTS_DIR)

    test_df = pl.read_parquet(DATA_DIR / "test.parquet")
    oot_df = pl.read_parquet(DATA_DIR / "oot_holdout.parquet")
    bench_raw = json.loads((REPORTS_DIR / "benchmark_raw.json").read_text(encoding="utf-8"))

    test_probs = verifier.score_df(test_df)
    oot_probs = verifier.score_df(oot_df)

    test_metrics = compute_metrics(test_df["label"].to_numpy(), test_probs)
    oot_metrics = compute_metrics(oot_df["label"].to_numpy(), oot_probs)
    test_slices = evaluate_slices(test_df, test_probs)
    oot_slices = evaluate_slices(oot_df, oot_probs)

    # Measure single-URL Tier 1 end-to-end CPU latency (p50 / p95) over 200 URLs
    sample_urls = test_df["canonical_url"].head(220).to_list()
    for u in sample_urls[:20]:  # Warmup
        verifier.score_single_url(u)
    lat_ms: list[float] = []
    for u in sample_urls[20:220]:
        t0 = time.perf_counter()
        verifier.score_single_url(u)
        lat_ms.append((time.perf_counter() - t0) * 1000.0)
    latency = {
        "p50_ms": round(float(np.percentile(lat_ms, 50)), 2),
        "p95_ms": round(float(np.percentile(lat_ms, 95)), 2),
        "mean_ms": round(float(np.mean(lat_ms)), 2),
    }

    report = {
        "benchmark_models": bench_raw,
        "verified_prod_tier1_test": test_metrics,
        "verified_prod_tier1_oot": oot_metrics,
        "slices_test": test_slices,
        "slices_oot": oot_slices,
        "tier1_cpu_latency": latency,
    }
    (REPORTS_DIR / "benchmark_report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )

    # Build clean Markdown report
    lines = [
        "# PhishGuard AI — ML Evaluation Report",
        "",
        "## 1. Model Comparison (Domain-Grouped Test vs Out-of-Time Holdout)",
        "",
        "| Model | Test ROC-AUC | Test PR-AUC | Test F1 | Test Rec@0.5%FPR | Test Rec@1%FPR | OOT ROC-AUC | OOT PR-AUC | OOT F1 | Brier | ECE |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name in (
        "char_ngram_linear",
        "lightgbm",
        "xgboost_cuda",
        "catboost",
        "char_cnn_bigru_onnx_int8",
        "electra_small_fp16",
        "stacking_tier1_calibrated",
    ):
        entry = bench_raw.get(name, {})
        if "test" not in entry:
            continue
        t = entry["test"]
        o = entry["oot"]
        lines.append(
            f"| `{name}` | {t['roc_auc']:.4f} | {t['pr_auc']:.4f} | {t['f1']:.4f} | "
            f"{t['recall_at_fpr_0_5pct']:.4f} | {t['recall_at_fpr_1_0pct']:.4f} | "
            f"{o['roc_auc']:.4f} | {o['pr_auc']:.4f} | {o['f1']:.4f} | {t['brier']:.4f} | {t['ece']:.4f} |"
        )

    stats_path = DATA_DIR / "dataset_stats.json"
    dataset_stats = (
        json.loads(stats_path.read_text(encoding="utf-8")) if stats_path.is_file() else {}
    )

    lines += [
        "",
        "## 2. Dataset Provenance & Split Integrity",
        f"- Dataset stats: `{json.dumps(dataset_stats)}`",
        "",
        "## 3. Production Tier 1 Latency (CPU, SHA-256 Verified Zero-Pickle Stack)",
        f"- **p50:** `{latency['p50_ms']} ms` | **p95:** `{latency['p95_ms']} ms` | **mean:** `{latency['mean_ms']} ms`",
        "",
        "## 4. Tier 2 Live Enrichment Layer (Evidence Adjustment)",
        "- Production Tier 2 applies deterministic, bounded log-odds evidence adjustments (Tranco, RDAP age, pinned TLS, Sandbox DOM/redirects) plus deterministic IOC overrides (`OpenPhish`/`URLhaus`) on top of the calibrated Tier 1 stack.",
        "- Synthetic label-conditioned Tier 2 ML training has been permanently removed; an ML Tier 2 fusion model will only be benchmarked once real, timestamp-aligned Layer C enrichment records are collected across disjoint temporal windows.",
        "",
        "## 5. Slice Evaluation (Test & Out-of-Time)",
        "### Test Slices",
        "```json",
        json.dumps(test_slices, indent=2),
        "```",
        "### Out-of-Time Slices",
        "```json",
        json.dumps(oot_slices, indent=2),
        "```",
    ]
    (REPORTS_DIR / "benchmark_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("Evaluation complete! Latency:", latency)
    print("Verified Test:", test_metrics)
    print("Verified OOT:", oot_metrics)


if __name__ == "__main__":
    run_evaluation()
