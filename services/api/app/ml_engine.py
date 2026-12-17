"""Zero-pickle Tier 1 + Tier 2 ML Inference Engine with SHA-256 verification and native TreeSHAP."""

from __future__ import annotations

import json
import logging
import math
import re
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

from phishguard_core import (
    CATEGORICAL_FEATURE_NAMES,
    NUMERIC_FEATURE_NAMES,
    EnrichmentBundle,
    ExtractedLayerA,
    ModelBreakdown,
    ShapContribution,
    extract_layer_a,
    verify_manifest,
)

logger = logging.getLogger(__name__)
_WS_RE = re.compile(r"\s+")


def _encode_url_chars(url_text: str, max_len: int = 192) -> np.ndarray:
    arr = np.zeros((1, max_len), dtype=np.int64)
    for i, ch in enumerate(url_text[:max_len]):
        code = ord(ch)
        arr[0, i] = (code - 30) if 32 <= code <= 126 else 1
    return arr


def _score_char_linear(
    url_text: str,
    vocab: dict[str, int],
    idf: np.ndarray,
    coef: np.ndarray,
    intercept: float,
    min_n: int = 3,
    max_n: int = 5,
) -> float:
    text_norm = _WS_RE.sub(" ", url_text.lower())
    counts: Counter[str] = Counter()
    for w in text_norm.split():
        padded = f" {w} "
        w_len = len(padded)
        for n in range(min_n, max_n + 1):
            if w_len >= n:
                for i in range(w_len - n + 1):
                    counts[padded[i : i + n]] += 1
    dot = 0.0
    norm_sq = 0.0
    for gram, cnt in counts.items():
        idx = vocab.get(gram)
        if idx is not None:
            val = (1.0 + math.log(cnt)) * float(idf[idx])
            norm_sq += val * val
            dot += val * float(coef[idx])
    logit = intercept + (dot / math.sqrt(norm_sq) if norm_sq > 0.0 else 0.0)
    logit = max(min(logit, 30.0), -30.0)
    return 1.0 / (1.0 + math.exp(-logit))


@dataclass(slots=True)
class Tier1Prediction:
    layer_a: ExtractedLayerA
    probability: float
    breakdown: ModelBreakdown
    shap_top: list[ShapContribution]


class PhishGuardMLEngine:
    """Thread-safe zero-pickle production ML engine (Tier 1 Fast + Tier 2 Deep + TreeSHAP)."""

    def __init__(self, artifacts_dir: Path) -> None:
        self.artifacts_dir = artifacts_dir
        self.mode: str = "uninitialized"
        self.model_version: str = "0.0.0"
        self._cfg: dict[str, Any] = {}
        self._cal_data: dict[str, Any] = {}
        self._lgb: Any = None
        self._xgb: Any = None
        self._cb: Any = None
        self._ort: Any = None
        self._tier2_lgb: Any = None
        self._lin_vocab: dict[str, int] = {}
        self._lin_idf: np.ndarray = np.empty(0, dtype=np.float32)
        self._lin_coef: np.ndarray = np.empty(0, dtype=np.float32)
        self._lin_intercept: float = 0.0
        self._lin_min_n: int = 3
        self._lin_max_n: int = 5
        self._max_len: int = 192
        self._load()

    def _load(self) -> None:
        manifest = self.artifacts_dir / "manifest.sha256.json"
        if not manifest.is_file():
            logger.warning(
                "Model artifacts not found at %s; using deterministic heuristic fallback.",
                self.artifacts_dir,
            )
            self.mode = "heuristic_fallback"
            return

        # Mandatory cryptographic integrity check before loading ANY model file
        verify_manifest(self.artifacts_dir)

        import lightgbm as lgb
        import onnxruntime as ort
        import xgboost as xgb
        from catboost import CatBoostClassifier

        self._cfg = json.loads(
            (self.artifacts_dir / "prod_config.json").read_text(encoding="utf-8")
        )
        self.model_version = str(self._cfg.get("version", "1.0.0"))
        self._cal_data = json.loads(
            (self.artifacts_dir / "tier1_calibrator.json").read_text(encoding="utf-8")
        )

        self._lgb = lgb.Booster(model_file=str(self.artifacts_dir / "layer_a_lgb.txt"))
        xgb_m = xgb.Booster()
        xgb_m.load_model(str(self.artifacts_dir / "layer_a_xgb.ubj"))
        self._xgb = xgb_m

        cb_m = CatBoostClassifier()
        cb_m.load_model(str(self.artifacts_dir / "layer_a_catboost.cbm"))
        self._cb = cb_m

        lin_meta = json.loads(
            (self.artifacts_dir / "char_ngram_linear.json").read_text(encoding="utf-8")
        )
        self._lin_vocab = {str(k): int(v) for k, v in lin_meta["vocab"].items()}
        self._lin_intercept = float(lin_meta["intercept"])
        self._lin_min_n = int(lin_meta.get("min_n", 3))
        self._lin_max_n = int(lin_meta.get("max_n", 5))
        with np.load(self.artifacts_dir / "char_ngram_linear.npz", allow_pickle=False) as arr:
            self._lin_idf = arr["idf"].astype(np.float32)
            self._lin_coef = arr["coef"].astype(np.float32)

        dl_meta = json.loads(
            (self.artifacts_dir / "char_cnn_bigru_meta.json").read_text(encoding="utf-8")
        )
        self._max_len = int(dl_meta.get("max_len", 192))
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = 2
        self._ort = ort.InferenceSession(
            str(self.artifacts_dir / "char_cnn_bigru_int8.onnx"),
            sess_options=opts,
            providers=["CPUExecutionProvider"],
        )

        t2_path = self.artifacts_dir / "tier2_fusion_lgb.txt"
        if t2_path.is_file():
            self._tier2_lgb = lgb.Booster(model_file=str(t2_path))

        self.mode = "production_verified"
        logger.info("Loaded SHA-256 verified zero-pickle models v%s", self.model_version)

    def _calibrate(self, raw_prob: float) -> float:
        method = self._cal_data.get("method")
        if method == "platt":
            coef = float(self._cal_data["platt_coef"])  # type: ignore[arg-type]
            intercept = float(self._cal_data["platt_intercept"])  # type: ignore[arg-type]
            cp = min(max(raw_prob, 1e-6), 1.0 - 1e-6)
            z = max(min(coef * math.log(cp / (1.0 - cp)) + intercept, 30.0), -30.0)
            return 1.0 / (1.0 + math.exp(-z))
        if method == "isotonic":
            xs = np.asarray(self._cal_data["iso_x"], dtype=np.float64)
            ys = np.asarray(self._cal_data["iso_y"], dtype=np.float64)
            return float(np.interp(raw_prob, xs, ys))
        return raw_prob

    def _heuristic_score(self, ext: ExtractedLayerA) -> tuple[float, list[ShapContribution]]:
        """Deterministic fallback used only if binary artifacts are absent (e.g. CI without models)."""
        n = ext.numeric
        weights = {
            "brand_in_subdomain": 0.42,
            "brand_typosquat": 0.45,
            "brand_in_domain_token": 0.30,
            "has_mixed_scripts": 0.35,
            "is_punycode": 0.25,
            "is_ip": 0.30,
            "has_userinfo": 0.30,
            "is_free_hosting": 0.18,
            "is_high_abuse_tld": 0.16,
            "suspicious_keyword_count_host": 0.12,
            "suspicious_keyword_count_path": 0.08,
            "has_executable_ext": 0.25,
            "has_double_extension": 0.25,
            "tld_in_subdomain": 0.18,
        }
        logit = -2.2
        contribs: list[ShapContribution] = []
        for feat_name, w in weights.items():
            val = float(n.get(feat_name, 0.0))
            delta = val * w * 2.5
            logit += delta
            if abs(delta) > 0.01:
                contribs.append(
                    ShapContribution(
                        feature=feat_name,
                        value=round(val, 4),
                        shap_value=round(delta, 4),
                        direction="risk" if delta > 0 else "safe",
                    )
                )
        prob = 1.0 / (1.0 + math.exp(-max(min(logit, 15.0), -15.0)))
        contribs.sort(key=lambda c: abs(c.shap_value), reverse=True)
        return prob, contribs[:10]

    def predict_tier1(self, raw_url: str) -> Tier1Prediction:
        t0 = time.perf_counter()
        ext = extract_layer_a(raw_url)
        c = ext.canonical

        if self.mode != "production_verified":
            prob, shap_top = self._heuristic_score(ext)
            lat = round((time.perf_counter() - t0) * 1000.0, 2)
            return Tier1Prediction(
                layer_a=ext,
                probability=round(prob, 5),
                breakdown=ModelBreakdown(
                    tier="tier1_fallback",
                    calibrated_prob=round(prob, 5),
                    latency_ms=lat,
                ),
                shap_top=shap_top,
            )

        url_text = f"{c.hostname_ascii}{c.path_raw}" + (f"?{c.query}" if c.query else "")
        cat_vocabs: dict[str, dict[str, int]] = self._cfg["cat_vocabs"]  # type: ignore[assignment]
        te_maps: dict[str, dict[str, float]] = self._cfg["te_maps"]  # type: ignore[assignment]
        te_priors: dict[str, float] = self._cfg["te_priors"]  # type: ignore[assignment]
        tab_names: list[str] = self._cfg["tab_feature_names"]  # type: ignore[assignment]

        num_vals = [float(ext.numeric[k]) for k in NUMERIC_FEATURE_NAMES]
        cat_ids = [
            float(cat_vocabs[col].get(ext.categorical[col], 0)) for col in CATEGORICAL_FEATURE_NAMES
        ]
        te_vals = [
            float(te_maps[col].get(ext.categorical[col], te_priors[col]))
            for col in CATEGORICAL_FEATURE_NAMES
        ]
        x_tab = np.array([num_vals + cat_ids + te_vals], dtype=np.float32)

        # 1. LightGBM + exact native TreeSHAP (< 0.5 ms)
        p_lgb = float(self._lgb.predict(x_tab)[0])  # type: ignore[union-attr]
        shap_raw = self._lgb.predict(x_tab, pred_contrib=True)[0][:-1]  # type: ignore[union-attr]

        # 2. XGBoost (fast zero-copy inplace_predict: <1 ms)
        p_xgb = float(self._xgb.inplace_predict(x_tab)[0])

        # 3. CatBoost (direct single-row prediction without Pool overhead: <0.3 ms)
        cb_row = [*num_vals, *(ext.categorical[col] for col in CATEGORICAL_FEATURE_NAMES)]
        p_cb = float(self._cb.predict(cb_row, prediction_type="Probability")[1])

        # 4. Sparse Char N-gram Linear (zero-pickle)
        p_lin = _score_char_linear(
            url_text,
            self._lin_vocab,
            self._lin_idf,
            self._lin_coef,
            self._lin_intercept,
            self._lin_min_n,
            self._lin_max_n,
        )

        # 5. Deep CharCNN-BiGRU ONNX INT8
        seq = _encode_url_chars(url_text, self._max_len)
        dl_logit = float(self._ort.run(None, {"input_ids": seq})[0][0])  # type: ignore[union-attr]
        p_dl = 1.0 / (1.0 + math.exp(-max(min(dl_logit, 30.0), -30.0)))

        # Stacking Meta-Learner + Calibration
        meta_coef = np.array(self._cfg["meta_coef"], dtype=np.float64)
        meta_intercept = float(self._cfg["meta_intercept"])  # type: ignore[arg-type]
        probs = np.clip(
            np.array([p_lgb, p_xgb, p_cb, p_lin, p_dl], dtype=np.float64), 1e-5, 1.0 - 1e-5
        )
        logits = np.log(probs / (1.0 - probs))
        z = float(np.dot(logits, meta_coef) + meta_intercept)
        raw_p = 1.0 / (1.0 + math.exp(-max(min(z, 30.0), -30.0)))
        cal_p = self._calibrate(raw_p)

        # Top 10 TreeSHAP contributions
        top_idx = np.argsort(np.abs(shap_raw))[::-1][:10]
        shap_top = [
            ShapContribution(
                feature=tab_names[int(i)],
                value=round(float(x_tab[0, int(i)]), 4),
                shap_value=round(float(shap_raw[int(i)]), 4),
                direction="risk" if float(shap_raw[int(i)]) >= 0 else "safe",
            )
            for i in top_idx
            if abs(float(shap_raw[int(i)])) > 1e-4
        ]

        lat = round((time.perf_counter() - t0) * 1000.0, 2)
        gbdt_avg = (p_lgb + p_xgb + p_cb) / 3.0
        return Tier1Prediction(
            layer_a=ext,
            probability=round(cal_p, 5),
            breakdown=ModelBreakdown(
                tier="tier1_fast",
                gbdt_prob=round(gbdt_avg, 5),
                linear_prob=round(p_lin, 5),
                deep_prob=round(p_dl, 5),
                calibrated_prob=round(cal_p, 5),
                latency_ms=lat,
            ),
            shap_top=shap_top,
        )

    def predict_tier2(
        self,
        tier1: Tier1Prediction,
        enrichment: EnrichmentBundle,
        total_latency_ms: float,
    ) -> tuple[float, ModelBreakdown]:
        """Fuse Tier 1 calibrated score with Layer C live enrichment (native NaN handling)."""
        # Hard deterministic IOC Threat Intel override
        ti = enrichment.threat_intel
        if ti.in_openphish or ti.in_urlhaus:
            score = max(tier1.probability, 0.995)
            return round(score, 5), ModelBreakdown(
                tier="tier2_deep_ioc",
                gbdt_prob=tier1.breakdown.gbdt_prob,
                linear_prob=tier1.breakdown.linear_prob,
                deep_prob=tier1.breakdown.deep_prob,
                calibrated_prob=round(score, 5),
                latency_ms=round(total_latency_ms, 2),
            )

        if self._tier2_lgb is not None:
            rdap = enrichment.rdap
            tls = enrichment.tls
            dns = enrichment.dns
            sb = enrichment.sandbox
            log_tranco = (
                math.log10(ti.tranco_rank)
                if (
                    ti.tranco_rank is not None
                    and ti.tranco_rank > 0
                    and not ti.tranco_excluded_shared_host
                )
                else np.nan
            )
            vec = np.array(
                [
                    [
                        tier1.probability,
                        float(rdap.domain_age_days) if rdap.domain_age_days is not None else np.nan,
                        float(tls.cert_age_days) if tls.cert_age_days is not None else np.nan,
                        (1.0 if tls.valid else 0.0) if tls.valid is not None else np.nan,
                        (1.0 if dns.has_spf else 0.0) if dns.error is None else np.nan,
                        (1.0 if dns.has_dmarc else 0.0) if dns.error is None else np.nan,
                        (1.0 if dns.has_mx else 0.0) if dns.error is None else np.nan,
                        log_tranco,
                        0.0,
                        (1.0 if sb.has_password_input else 0.0) if (sb and sb.executed) else np.nan,
                        (1.0 if sb.external_form_action else 0.0)
                        if (sb and sb.executed)
                        else np.nan,
                        (1.0 if sb.title_domain_mismatch else 0.0)
                        if (sb and sb.executed)
                        else np.nan,
                        float(sb.redirect_count) if (sb and sb.executed) else np.nan,
                    ]
                ],
                dtype=np.float32,
            )
            prob = float(self._tier2_lgb.predict(vec)[0])
            # Blend carefully so single noisy live signal doesn't override extreme Tier 1 certainty unless strong
            final_p = 0.65 * prob + 0.35 * tier1.probability
        else:
            # Lightweight graceful adjustment if tier2 artifact isn't loaded
            final_p = tier1.probability
            if (
                ti.tranco_rank is not None
                and ti.tranco_rank <= 10_000
                and not ti.tranco_excluded_shared_host
            ):
                final_p *= 0.35
            if (
                enrichment.rdap.domain_age_days is not None
                and enrichment.rdap.domain_age_days <= 14
            ):
                final_p = min(0.99, final_p + 0.25)
            if (
                enrichment.sandbox
                and enrichment.sandbox.executed
                and enrichment.sandbox.external_form_action
            ):
                final_p = min(0.99, final_p + 0.35)

        final_p = min(max(final_p, 0.001), 0.999)
        return round(final_p, 5), ModelBreakdown(
            tier="tier2_deep",
            gbdt_prob=tier1.breakdown.gbdt_prob,
            linear_prob=tier1.breakdown.linear_prob,
            deep_prob=tier1.breakdown.deep_prob,
            calibrated_prob=round(final_p, 5),
            latency_ms=round(total_latency_ms, 2),
        )
