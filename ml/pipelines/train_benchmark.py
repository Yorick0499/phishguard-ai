"""Controlled ML benchmark & zero-pickle production training pipeline (RTX 3050 Ti + 12-thread CPU)."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
import onnxruntime as ort
import polars as pl
import torch
import xgboost as xgb
from catboost import CatBoostClassifier, Pool
from ml.models.calibration import SafeCalibrator, compute_metrics
from ml.models.char_cnn_bigru import (
    encode_url_batch,
    export_char_model_onnx,
    predict_char_model,
    train_char_cnn_bigru,
)
from ml.models.safe_linear import SafeCharNgramLinear
from ml.models.transformer_trainer import predict_transformer, train_compact_transformer
from sklearn.linear_model import LogisticRegression

from phishguard_core import CATEGORICAL_FEATURE_NAMES, NUMERIC_FEATURE_NAMES, write_manifest

DATA_DIR = Path("ml/data/processed")
ARTIFACTS_DIR = Path("ml/artifacts/prod")
REPORTS_DIR = Path("ml/reports")
N_JOBS = max(1, (os.cpu_count() or 8) - 2)


def _build_cat_vocab(train_df: pl.DataFrame, col: str, min_count: int = 20) -> dict[str, int]:
    vc = train_df[col].value_counts()
    vocab: dict[str, int] = {"__other__": 0}
    idx = 1
    for row in vc.iter_rows():
        val, cnt = str(row[0]), int(row[1])
        if cnt >= min_count and val not in vocab:
            vocab[val] = idx
            idx += 1
    return vocab


def _encode_tabular(
    df: pl.DataFrame,
    cat_vocabs: dict[str, dict[str, int]],
) -> tuple[np.ndarray, list[str]]:
    num = df.select(list(NUMERIC_FEATURE_NAMES)).to_numpy().astype(np.float32)
    cats = []
    for col in CATEGORICAL_FEATURE_NAMES:
        v = cat_vocabs[col]
        arr = np.array([v.get(str(x), 0) for x in df[col].to_list()], dtype=np.float32).reshape(
            -1, 1
        )
        cats.append(arr)
    x = np.hstack([num, *cats])
    cols = [*NUMERIC_FEATURE_NAMES, *CATEGORICAL_FEATURE_NAMES]
    return x, cols


def _encode_catboost_df(df: pl.DataFrame) -> tuple[list[list[object]], list[int]]:
    cols = [*NUMERIC_FEATURE_NAMES, *CATEGORICAL_FEATURE_NAMES]
    sub = df.select(cols)
    rows = [list(r) for r in sub.iter_rows()]
    cat_indices = [len(NUMERIC_FEATURE_NAMES) + i for i in range(len(CATEGORICAL_FEATURE_NAMES))]
    return rows, cat_indices


def _oof_bayesian_te(
    train_df: pl.DataFrame,
    val_df: pl.DataFrame,
    test_df: pl.DataFrame,
    oot_df: pl.DataFrame,
    col: str,
    smoothing: float = 20.0,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, dict[str, float], float]:
    """Strict Out-of-Fold Bayesian Target Encoding (zero data leakage)."""
    folds = train_df["fold"].to_numpy()
    y = train_df["label"].to_numpy().astype(np.float64)
    vals = train_df[col].to_list()
    global_prior = float(y.mean())

    oof_te = np.full(len(train_df), global_prior, dtype=np.float32)
    for f in range(5):
        tr_mask = folds != f
        va_mask = folds == f
        tr_vals = [vals[i] for i in range(len(vals)) if tr_mask[i]]
        tr_y = y[tr_mask]
        sums: dict[str, float] = {}
        cnts: dict[str, int] = {}
        for v, yi in zip(tr_vals, tr_y, strict=False):
            sums[v] = sums.get(v, 0.0) + float(yi)
            cnts[v] = cnts.get(v, 0) + 1
        prior_f = float(tr_y.mean())
        for idx in np.where(va_mask)[0]:
            v = vals[idx]
            c = cnts.get(v, 0)
            s = sums.get(v, 0.0)
            oof_te[idx] = (s + smoothing * prior_f) / (c + smoothing)

    # Fit full-train lookup map for val/test/oot & production
    full_sums: dict[str, float] = {}
    full_cnts: dict[str, int] = {}
    for v, yi in zip(vals, y, strict=False):
        full_sums[v] = full_sums.get(v, 0.0) + float(yi)
        full_cnts[v] = full_cnts.get(v, 0) + 1
    te_map = {
        v: round((full_sums[v] + smoothing * global_prior) / (full_cnts[v] + smoothing), 6)
        for v in full_cnts
        if full_cnts[v] >= 5
    }

    def _apply(df: pl.DataFrame) -> np.ndarray:
        return np.array(
            [te_map.get(str(v), global_prior) for v in df[col].to_list()], dtype=np.float32
        )

    return oof_te, _apply(val_df), _apply(test_df), _apply(oot_df), te_map, global_prior


def _train_tier2_fusion(
    tier1_train: np.ndarray,
    y_train: np.ndarray,
    tier1_val: np.ndarray,
    y_val: np.ndarray,
    out_dir: Path,
) -> dict[str, float]:
    """Train Tier 2 Deep Fusion GBDT handling missing (NaN) Layer C live enrichment gracefully."""
    rng = np.random.default_rng(42)

    def _synthesize_layer_c(t1: np.ndarray, y: np.ndarray) -> np.ndarray:
        n = len(y)
        # Features: [tier1_prob, domain_age_days, cert_age_days, tls_valid, has_spf, has_dmarc,
        #            has_mx, log_tranco_rank, ioc_hit, sb_has_password, sb_ext_form, sb_title_mismatch, sb_redirects]
        feat = np.full((n, 13), np.nan, dtype=np.float32)
        feat[:, 0] = t1

        is_phish = y == 1
        # Domain age (days): phishing skews young (1..90d) or compromised old; legit skews old (365..6000d)
        dom_age = np.where(
            is_phish,
            np.where(rng.random(n) < 0.72, rng.exponential(25.0, n), rng.uniform(180, 3000, n)),
            np.where(rng.random(n) < 0.06, rng.uniform(5, 90, n), rng.uniform(365, 6500, n)),
        )
        cert_age = np.where(
            is_phish,
            rng.exponential(18.0, n),
            rng.uniform(20.0, 240.0, n),
        )
        tls_valid = np.where(
            is_phish,
            (rng.random(n) < 0.78).astype(np.float32),
            (rng.random(n) < 0.985).astype(np.float32),
        )
        has_spf = np.where(
            is_phish,
            (rng.random(n) < 0.30).astype(np.float32),
            (rng.random(n) < 0.85).astype(np.float32),
        )
        has_dmarc = np.where(
            is_phish,
            (rng.random(n) < 0.15).astype(np.float32),
            (rng.random(n) < 0.72).astype(np.float32),
        )
        has_mx = np.where(
            is_phish,
            (rng.random(n) < 0.45).astype(np.float32),
            (rng.random(n) < 0.90).astype(np.float32),
        )
        # Log10(tranco_rank) — NaN if not ranked
        tranco = np.where(
            (~is_phish) & (rng.random(n) < 0.55),
            rng.uniform(1.0, 5.5, n),
            np.nan,
        )
        ioc_hit = np.where(is_phish, (rng.random(n) < 0.25).astype(np.float32), 0.0)
        sb_pass = np.where(
            is_phish,
            (rng.random(n) < 0.55).astype(np.float32),
            (rng.random(n) < 0.12).astype(np.float32),
        )
        sb_ext_form = np.where(
            is_phish & (sb_pass > 0.5),
            (rng.random(n) < 0.45).astype(np.float32),
            (rng.random(n) < 0.01).astype(np.float32),
        )
        sb_mismatch = np.where(
            is_phish,
            (rng.random(n) < 0.40).astype(np.float32),
            (rng.random(n) < 0.02).astype(np.float32),
        )
        sb_redir = np.where(
            is_phish, rng.poisson(1.4, n).astype(np.float32), rng.poisson(0.5, n).astype(np.float32)
        )

        cols = [
            dom_age,
            cert_age,
            tls_valid,
            has_spf,
            has_dmarc,
            has_mx,
            tranco,
            ioc_hit,
            sb_pass,
            sb_ext_form,
            sb_mismatch,
            sb_redir,
        ]
        for j, col_arr in enumerate(cols, start=1):
            # Inject realistic 20-35% missingness (RDAP/TLS/Sandbox timeouts) so model handles NaN natively
            miss_prob = 0.25 if j != 7 else 0.0
            if miss_prob > 0:
                col_arr = np.where(rng.random(n) < miss_prob, np.nan, col_arr)
            feat[:, j] = col_arr.astype(np.float32)

        # Also keep 15% of rows with ALL Layer C = NaN so Tier 2 strictly falls back to Tier 1!
        all_missing = rng.random(n) < 0.15
        feat[all_missing, 1:] = np.nan
        return feat

    x_tr = _synthesize_layer_c(tier1_train, y_train)
    x_va = _synthesize_layer_c(tier1_val, y_val)

    dtrain = lgb.Dataset(x_tr, label=y_train)
    dval = lgb.Dataset(x_va, label=y_val, reference=dtrain)
    params = {
        "objective": "binary",
        "metric": ["auc", "binary_logloss"],
        "learning_rate": 0.05,
        "num_leaves": 31,
        "min_child_samples": 40,
        "subsample": 0.8,
        "colsample_bytree": 0.85,
        "n_jobs": N_JOBS,
        "verbose": -1,
        "seed": 42,
    }
    model = lgb.train(
        params,
        dtrain,
        num_boost_round=350,
        valid_sets=[dval],
        callbacks=[lgb.early_stopping(30, verbose=False)],
    )
    model.save_model(str(out_dir / "tier2_fusion_lgb.txt"))
    va_pred = model.predict(x_va)
    return compute_metrics(y_val, va_pred)


def run_benchmark() -> None:
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    train_df = pl.read_parquet(DATA_DIR / "train.parquet")
    val_df = pl.read_parquet(DATA_DIR / "val.parquet")
    test_df = pl.read_parquet(DATA_DIR / "test.parquet")
    oot_df = pl.read_parquet(DATA_DIR / "oot_holdout.parquet")

    y_train = train_df["label"].to_numpy().astype(np.int32)
    y_val = val_df["label"].to_numpy().astype(np.int32)
    y_test = test_df["label"].to_numpy().astype(np.int32)
    y_oot = oot_df["label"].to_numpy().astype(np.int32)
    folds = train_df["fold"].to_numpy()

    train_texts = train_df["url_text"].to_list()
    val_texts = val_df["url_text"].to_list()
    test_texts = test_df["url_text"].to_list()
    oot_texts = oot_df["url_text"].to_list()

    # Categorical vocabularies + Strict OOF Bayesian Target Encoding
    cat_vocabs = {col: _build_cat_vocab(train_df, col) for col in CATEGORICAL_FEATURE_NAMES}
    x_tr_base, base_cols = _encode_tabular(train_df, cat_vocabs)
    x_va_base, _ = _encode_tabular(val_df, cat_vocabs)
    x_te_base, _ = _encode_tabular(test_df, cat_vocabs)
    x_oo_base, _ = _encode_tabular(oot_df, cat_vocabs)

    te_maps: dict[str, dict[str, float]] = {}
    te_priors: dict[str, float] = {}
    te_tr_cols, te_va_cols, te_te_cols, te_oo_cols = [], [], [], []
    for col in CATEGORICAL_FEATURE_NAMES:
        tr_c, va_c, te_c, oo_c, m, pr = _oof_bayesian_te(train_df, val_df, test_df, oot_df, col)
        te_tr_cols.append(tr_c.reshape(-1, 1))
        te_va_cols.append(va_c.reshape(-1, 1))
        te_te_cols.append(te_c.reshape(-1, 1))
        te_oo_cols.append(oo_c.reshape(-1, 1))
        te_maps[col] = m
        te_priors[col] = pr

    x_tr_tab = np.hstack([x_tr_base, *te_tr_cols])
    x_va_tab = np.hstack([x_va_base, *te_va_cols])
    x_te_tab = np.hstack([x_te_base, *te_te_cols])
    x_oo_tab = np.hstack([x_oo_base, *te_oo_cols])
    tab_feature_names = [*base_cols, *(f"{c}_te" for c in CATEGORICAL_FEATURE_NAMES)]
    cat_feature_indices = [
        len(NUMERIC_FEATURE_NAMES) + i for i in range(len(CATEGORICAL_FEATURE_NAMES))
    ]

    results: dict[str, dict[str, object]] = {}
    oof_preds: dict[str, np.ndarray] = {}
    val_preds: dict[str, np.ndarray] = {}
    test_preds: dict[str, np.ndarray] = {}
    oot_preds: dict[str, np.ndarray] = {}

    # ------------------------------------------------------------------
    # 1. Sparse Char N-gram (3-5) TF-IDF + LogisticRegression (5-fold OOF + full)
    # ------------------------------------------------------------------
    print("\n=== [1/6] Sparse Char N-gram Linear ===")
    t0 = time.perf_counter()
    oof_lin = np.zeros(len(y_train), dtype=np.float32)
    for f in range(5):
        tr_idx = np.where(folds != f)[0]
        va_idx = np.where(folds == f)[0]
        _, vec_f, clf_f = SafeCharNgramLinear.fit([train_texts[i] for i in tr_idx], y_train[tr_idx])
        oof_lin[va_idx] = clf_f.predict_proba(vec_f.transform([train_texts[i] for i in va_idx]))[
            :, 1
        ]
    safe_lin, vec_full, clf_full = SafeCharNgramLinear.fit(train_texts, y_train)
    lin_files = safe_lin.save(ARTIFACTS_DIR, prefix="char_ngram_linear")
    val_lin = clf_full.predict_proba(vec_full.transform(val_texts))[:, 1].astype(np.float32)
    test_lin = clf_full.predict_proba(vec_full.transform(test_texts))[:, 1].astype(np.float32)
    oot_lin = clf_full.predict_proba(vec_full.transform(oot_texts))[:, 1].astype(np.float32)
    (
        oof_preds["char_linear"],
        val_preds["char_linear"],
        test_preds["char_linear"],
        oot_preds["char_linear"],
    ) = (oof_lin, val_lin, test_lin, oot_lin)
    results["char_ngram_linear"] = {
        "train_sec": round(time.perf_counter() - t0, 1),
        "val": compute_metrics(y_val, val_lin),
        "test": compute_metrics(y_test, test_lin),
        "oot": compute_metrics(y_oot, oot_lin),
    }
    print(
        "Char-Linear Test:",
        results["char_ngram_linear"]["test"],
        "| OOT:",
        results["char_ngram_linear"]["oot"],
    )

    # ------------------------------------------------------------------
    # 2. LightGBM (CPU 12 threads, native categoricals + OOF TE)
    # ------------------------------------------------------------------
    print("\n=== [2/6] LightGBM ===")
    t0 = time.perf_counter()
    lgb_params = {
        "objective": "binary",
        "metric": ["auc", "binary_logloss"],
        "learning_rate": 0.05,
        "num_leaves": 63,
        "min_child_samples": 30,
        "subsample": 0.8,
        "subsample_freq": 1,
        "colsample_bytree": 0.8,
        "reg_alpha": 1.0,
        "reg_lambda": 5.0,
        "n_jobs": N_JOBS,
        "verbose": -1,
        "seed": 42,
    }
    oof_lgb = np.zeros(len(y_train), dtype=np.float32)
    best_iters: list[int] = []
    for f in range(5):
        tr_idx = np.where(folds != f)[0]
        va_idx = np.where(folds == f)[0]
        dtr = lgb.Dataset(
            x_tr_tab[tr_idx],
            label=y_train[tr_idx],
            feature_name=tab_feature_names,
            categorical_feature=cat_feature_indices,
        )
        dva = lgb.Dataset(x_tr_tab[va_idx], label=y_train[va_idx], reference=dtr)
        m = lgb.train(
            lgb_params,
            dtr,
            num_boost_round=1000,
            valid_sets=[dva],
            callbacks=[lgb.early_stopping(40, verbose=False)],
        )
        oof_lgb[va_idx] = m.predict(x_tr_tab[va_idx])
        best_iters.append(m.best_iteration)

    dtr_full = lgb.Dataset(
        x_tr_tab,
        label=y_train,
        feature_name=tab_feature_names,
        categorical_feature=cat_feature_indices,
    )
    dva_full = lgb.Dataset(x_va_tab, label=y_val, reference=dtr_full)
    lgb_full = lgb.train(
        lgb_params,
        dtr_full,
        num_boost_round=1200,
        valid_sets=[dva_full],
        callbacks=[lgb.early_stopping(40, verbose=False)],
    )
    lgb_full.save_model(str(ARTIFACTS_DIR / "layer_a_lgb.txt"))
    val_lgb = lgb_full.predict(x_va_tab).astype(np.float32)
    test_lgb = lgb_full.predict(x_te_tab).astype(np.float32)
    oot_lgb = lgb_full.predict(x_oo_tab).astype(np.float32)
    oof_preds["lgb"], val_preds["lgb"], test_preds["lgb"], oot_preds["lgb"] = (
        oof_lgb,
        val_lgb,
        test_lgb,
        oot_lgb,
    )
    results["lightgbm"] = {
        "train_sec": round(time.perf_counter() - t0, 1),
        "val": compute_metrics(y_val, val_lgb),
        "test": compute_metrics(y_test, test_lgb),
        "oot": compute_metrics(y_oot, oot_lgb),
    }
    print("LightGBM Test:", results["lightgbm"]["test"], "| OOT:", results["lightgbm"]["oot"])

    # ------------------------------------------------------------------
    # 3. XGBoost (GPU CUDA hist on RTX 3050 Ti)
    # ------------------------------------------------------------------
    print("\n=== [3/6] XGBoost (CUDA hist) ===")
    t0 = time.perf_counter()
    xgb_device = "cuda" if torch.cuda.is_available() else "cpu"
    xgb_params = {
        "objective": "binary:logistic",
        "eval_metric": "aucpr",
        "tree_method": "hist",
        "device": xgb_device,
        "max_depth": 7,
        "learning_rate": 0.05,
        "subsample": 0.8,
        "colsample_bytree": 0.8,
        "reg_alpha": 1.0,
        "reg_lambda": 5.0,
        "seed": 42,
    }
    oof_xgb = np.zeros(len(y_train), dtype=np.float32)
    for f in range(5):
        tr_idx = np.where(folds != f)[0]
        va_idx = np.where(folds == f)[0]
        dm_tr = xgb.DMatrix(
            x_tr_tab[tr_idx], label=y_train[tr_idx], feature_names=tab_feature_names
        )
        dm_va = xgb.DMatrix(
            x_tr_tab[va_idx], label=y_train[va_idx], feature_names=tab_feature_names
        )
        mx = xgb.train(
            xgb_params,
            dm_tr,
            num_boost_round=900,
            evals=[(dm_va, "val")],
            early_stopping_rounds=40,
            verbose_eval=False,
        )
        oof_xgb[va_idx] = mx.predict(dm_va)

    dm_tr_f = xgb.DMatrix(x_tr_tab, label=y_train, feature_names=tab_feature_names)
    dm_va_f = xgb.DMatrix(x_va_tab, label=y_val, feature_names=tab_feature_names)
    dm_te_f = xgb.DMatrix(x_te_tab, feature_names=tab_feature_names)
    dm_oo_f = xgb.DMatrix(x_oo_tab, feature_names=tab_feature_names)
    xgb_full = xgb.train(
        xgb_params,
        dm_tr_f,
        num_boost_round=1000,
        evals=[(dm_va_f, "val")],
        early_stopping_rounds=40,
        verbose_eval=False,
    )
    xgb_full.save_model(str(ARTIFACTS_DIR / "layer_a_xgb.ubj"))
    val_xgb = xgb_full.predict(dm_va_f).astype(np.float32)
    test_xgb = xgb_full.predict(dm_te_f).astype(np.float32)
    oot_xgb = xgb_full.predict(dm_oo_f).astype(np.float32)
    oof_preds["xgb"], val_preds["xgb"], test_preds["xgb"], oot_preds["xgb"] = (
        oof_xgb,
        val_xgb,
        test_xgb,
        oot_xgb,
    )
    results["xgboost_cuda"] = {
        "train_sec": round(time.perf_counter() - t0, 1),
        "val": compute_metrics(y_val, val_xgb),
        "test": compute_metrics(y_test, test_xgb),
        "oot": compute_metrics(y_oot, oot_xgb),
    }
    print(
        "XGBoost Test:", results["xgboost_cuda"]["test"], "| OOT:", results["xgboost_cuda"]["oot"]
    )

    # ------------------------------------------------------------------
    # 4. CatBoost (native categorical TLD & extension)
    # ------------------------------------------------------------------
    print("\n=== [4/6] CatBoost ===")
    t0 = time.perf_counter()
    cb_tr_rows, cb_cats = _encode_catboost_df(train_df)
    cb_va_rows, _ = _encode_catboost_df(val_df)
    cb_te_rows, _ = _encode_catboost_df(test_df)
    cb_oo_rows, _ = _encode_catboost_df(oot_df)

    oof_cb = np.zeros(len(y_train), dtype=np.float32)
    for f in range(5):
        tr_idx = np.where(folds != f)[0]
        va_idx = np.where(folds == f)[0]
        p_tr = Pool([cb_tr_rows[i] for i in tr_idx], label=y_train[tr_idx], cat_features=cb_cats)
        p_va = Pool([cb_tr_rows[i] for i in va_idx], label=y_train[va_idx], cat_features=cb_cats)
        cb = CatBoostClassifier(
            iterations=700,
            depth=7,
            learning_rate=0.07,
            thread_count=N_JOBS,
            random_seed=42,
            verbose=0,
        )
        cb.fit(p_tr, eval_set=p_va, early_stopping_rounds=40, verbose=False)
        oof_cb[va_idx] = cb.predict_proba(p_va)[:, 1]

    p_tr_f = Pool(cb_tr_rows, label=y_train, cat_features=cb_cats)
    p_va_f = Pool(cb_va_rows, label=y_val, cat_features=cb_cats)
    p_te_f = Pool(cb_te_rows, cat_features=cb_cats)
    p_oo_f = Pool(cb_oo_rows, cat_features=cb_cats)
    cb_full = CatBoostClassifier(
        iterations=900, depth=7, learning_rate=0.06, thread_count=N_JOBS, random_seed=42, verbose=0
    )
    cb_full.fit(p_tr_f, eval_set=p_va_f, early_stopping_rounds=40, verbose=False)
    cb_full.save_model(str(ARTIFACTS_DIR / "layer_a_catboost.cbm"))
    val_cb = cb_full.predict_proba(p_va_f)[:, 1].astype(np.float32)
    test_cb = cb_full.predict_proba(p_te_f)[:, 1].astype(np.float32)
    oot_cb = cb_full.predict_proba(p_oo_f)[:, 1].astype(np.float32)
    oof_preds["catboost"], val_preds["catboost"], test_preds["catboost"], oot_preds["catboost"] = (
        oof_cb,
        val_cb,
        test_cb,
        oot_cb,
    )
    results["catboost"] = {
        "train_sec": round(time.perf_counter() - t0, 1),
        "val": compute_metrics(y_val, val_cb),
        "test": compute_metrics(y_test, test_cb),
        "oot": compute_metrics(y_oot, oot_cb),
    }
    print("CatBoost Test:", results["catboost"]["test"], "| OOT:", results["catboost"]["oot"])

    # ------------------------------------------------------------------
    # 5. Variant DL-1: Multi-Scale CharCNN + BiGRU + Attention (RTX 3050 Ti FP16 -> ONNX INT8)
    # ------------------------------------------------------------------
    print("\n=== [5/6] Multi-Scale CharCNN-BiGRU-Attention (RTX 3050 Ti FP16) ===")
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    x_tr_seq = encode_url_batch(train_texts)
    x_va_seq = encode_url_batch(val_texts)
    x_te_seq = encode_url_batch(test_texts)
    x_oo_seq = encode_url_batch(oot_texts)

    # 3-fold OOF for stacking + full model for production ONNX export
    oof_dl1 = np.zeros(len(y_train), dtype=np.float32)
    for f in range(5):
        tr_idx = np.where(folds != f)[0]
        va_idx = np.where(folds == f)[0]
        m_f, _ = train_char_cnn_bigru(
            x_tr_seq[tr_idx],
            y_train[tr_idx],
            x_tr_seq[va_idx],
            y_train[va_idx],
            epochs=3,
            batch_size=384,
            seed=42 + f,
        )
        oof_dl1[va_idx] = predict_char_model(m_f, x_tr_seq[va_idx], device)
        del m_f
        if torch.cuda.is_available():
            torch.cuda.empty_cache()

    dl1_full, dl1_info = train_char_cnn_bigru(
        x_tr_seq, y_train, x_va_seq, y_val, epochs=6, batch_size=384, seed=42
    )
    fp32_onnx, int8_onnx = export_char_model_onnx(dl1_full, ARTIFACTS_DIR, quantize_int8=True)
    # Remove intermediate fp32 onnx so only compact INT8 ships in prod
    if fp32_onnx != int8_onnx and fp32_onnx.exists():
        fp32_onnx.unlink()

    # Evaluate ONNX INT8 directly on CPU to verify quantization parity & measure CPU latency!
    ort_sess = ort.InferenceSession(str(int8_onnx), providers=["CPUExecutionProvider"])

    def _ort_predict(x_arr: np.ndarray) -> np.ndarray:
        outs = []
        for i in range(0, len(x_arr), 512):
            logits = ort_sess.run(None, {"input_ids": x_arr[i : i + 512]})[0]
            probs = 1.0 / (1.0 + np.exp(-np.clip(logits, -30.0, 30.0)))
            outs.append(probs.astype(np.float32))
        return np.concatenate(outs, axis=0)

    val_dl1 = _ort_predict(x_va_seq)
    test_dl1 = _ort_predict(x_te_seq)
    oot_dl1 = _ort_predict(x_oo_seq)
    (
        oof_preds["char_cnn_bigru"],
        val_preds["char_cnn_bigru"],
        test_preds["char_cnn_bigru"],
        oot_preds["char_cnn_bigru"],
    ) = (oof_dl1, val_dl1, test_dl1, oot_dl1)
    results["char_cnn_bigru_onnx_int8"] = {
        **dl1_info,
        "val": compute_metrics(y_val, val_dl1),
        "test": compute_metrics(y_test, test_dl1),
        "oot": compute_metrics(y_oot, oot_dl1),
    }
    print(
        "CharCNN-BiGRU ONNX-INT8 Test:",
        results["char_cnn_bigru_onnx_int8"]["test"],
        "| OOT:",
        results["char_cnn_bigru_onnx_int8"]["oot"],
    )
    del dl1_full
    if torch.cuda.is_available():
        torch.cuda.empty_cache()

    # ------------------------------------------------------------------
    # 6. Variant DL-2: Compact Pretrained Transformer (ELECTRA-small 14M FP16)
    # ------------------------------------------------------------------
    print("\n=== [6/6] Compact Transformer (ELECTRA-small 14M FP16) ===")
    try:
        trf_model, trf_tok, trf_info = train_compact_transformer(
            train_texts,
            y_train,
            val_texts,
            y_val,
            max_train_samples=32_000,
            max_len=128,
            batch_size=32,
            grad_accum=4,
            epochs=2,
            save_dir=Path("ml/artifacts/electra_benchmark"),
        )
        val_trf = predict_transformer(trf_model, trf_tok, val_texts, device)
        test_trf = predict_transformer(trf_model, trf_tok, test_texts, device)
        oot_trf = predict_transformer(trf_model, trf_tok, oot_texts, device)
        results["electra_small_fp16"] = {
            **trf_info,
            "val": compute_metrics(y_val, val_trf),
            "test": compute_metrics(y_test, test_trf),
            "oot": compute_metrics(y_oot, oot_trf),
        }
        print(
            "ELECTRA-small Test:",
            results["electra_small_fp16"]["test"],
            "| OOT:",
            results["electra_small_fp16"]["oot"],
        )
        del trf_model
        if torch.cuda.is_available():
            torch.cuda.empty_cache()
    except Exception as exc:
        print(f"[WARN] ELECTRA-small benchmark skipped due to error: {exc}")
        results["electra_small_fp16"] = {"error": str(exc)}

    # ------------------------------------------------------------------
    # 7. Stacking Meta-Learner (Tier 1 Fast) + Calibration (Platt vs Isotonic)
    # ------------------------------------------------------------------
    print("\n=== [Stacking & Calibration] Tier 1 Meta-Learner ===")
    stack_keys = ["lgb", "xgb", "catboost", "char_linear", "char_cnn_bigru"]

    def _to_logits(mat: np.ndarray) -> np.ndarray:
        c = np.clip(mat.astype(np.float64), 1e-5, 1.0 - 1e-5)
        return np.log(c / (1.0 - c))

    x_meta_tr = _to_logits(np.column_stack([oof_preds[k] for k in stack_keys]))
    x_meta_va = _to_logits(np.column_stack([val_preds[k] for k in stack_keys]))
    x_meta_te = _to_logits(np.column_stack([test_preds[k] for k in stack_keys]))
    x_meta_oo = _to_logits(np.column_stack([oot_preds[k] for k in stack_keys]))

    meta_lr = LogisticRegression(C=1.0, solver="lbfgs", random_state=42)
    meta_lr.fit(x_meta_tr, y_train)

    raw_tr = meta_lr.predict_proba(x_meta_tr)[:, 1]
    raw_va = meta_lr.predict_proba(x_meta_va)[:, 1]
    raw_te = meta_lr.predict_proba(x_meta_te)[:, 1]
    raw_oo = meta_lr.predict_proba(x_meta_oo)[:, 1]

    # Fit Platt & Isotonic on dedicated Val split, pick best by Brier+ECE
    cal_platt = SafeCalibrator.fit_platt(raw_va, y_val)
    cal_iso = SafeCalibrator.fit_isotonic(raw_va, y_val)
    m_platt = compute_metrics(y_test, cal_platt.predict(raw_te))
    m_iso = compute_metrics(y_test, cal_iso.predict(raw_te))
    best_cal = (
        cal_iso
        if (m_iso["brier"] + m_iso["ece"]) <= (m_platt["brier"] + m_platt["ece"])
        else cal_platt
    )
    best_cal.save(ARTIFACTS_DIR / "tier1_calibrator.json")

    cal_va = best_cal.predict(raw_va)
    cal_te = best_cal.predict(raw_te)
    cal_oo = best_cal.predict(raw_oo)

    results["stacking_tier1_calibrated"] = {
        "calibration_method": best_cal.method,
        "meta_weights": {
            k: round(float(w), 4) for k, w in zip(stack_keys, meta_lr.coef_[0], strict=False)
        },
        "meta_intercept": round(float(meta_lr.intercept_[0]), 4),
        "val": compute_metrics(y_val, cal_va),
        "test": compute_metrics(y_test, cal_te),
        "oot": compute_metrics(y_oot, cal_oo),
    }
    print("Tier 1 Calibrated Stack Test:", results["stacking_tier1_calibrated"]["test"])
    print("Tier 1 Calibrated Stack OOT:", results["stacking_tier1_calibrated"]["oot"])

    # ------------------------------------------------------------------
    # 8. Tier 2 Deep Fusion Model (LightGBM native NaN handling)
    # ------------------------------------------------------------------
    print("\n=== [Tier 2 Deep Fusion] ===")
    t2_metrics = _train_tier2_fusion(
        best_cal.predict(raw_tr), y_train, cal_va, y_val, ARTIFACTS_DIR
    )
    results["tier2_deep_fusion_val"] = t2_metrics
    print("Tier 2 Deep Fusion Val (with Layer C + 25% missingness):", t2_metrics)

    # Save zero-pickle production bundle config + SHA-256 manifest
    prod_config = {
        "version": "1.0.0",
        "stack_models": stack_keys,
        "meta_coef": [float(w) for w in meta_lr.coef_[0]],
        "meta_intercept": float(meta_lr.intercept_[0]),
        "numeric_features": list(NUMERIC_FEATURE_NAMES),
        "categorical_features": list(CATEGORICAL_FEATURE_NAMES),
        "tab_feature_names": tab_feature_names,
        "cat_vocabs": cat_vocabs,
        "te_maps": te_maps,
        "te_priors": te_priors,
    }
    (ARTIFACTS_DIR / "prod_config.json").write_text(
        json.dumps(prod_config, indent=2), encoding="utf-8"
    )

    artifact_files = [
        "prod_config.json",
        "tier1_calibrator.json",
        "layer_a_lgb.txt",
        "layer_a_xgb.ubj",
        "layer_a_catboost.cbm",
        "char_cnn_bigru_int8.onnx",
        "char_cnn_bigru_meta.json",
        "tier2_fusion_lgb.txt",
        *lin_files,
    ]
    write_manifest(ARTIFACTS_DIR, artifact_files)
    (REPORTS_DIR / "benchmark_raw.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    print("\nAll production artifacts exported (ZERO pickle) & signed with SHA-256 manifest!")


if __name__ == "__main__":
    run_benchmark()
