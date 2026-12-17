"""Zero-pickle probability calibration (Platt & Isotonic JSON) and ML evaluation metrics."""

from __future__ import annotations

import json
import math
from pathlib import Path

import numpy as np
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)


def _clip_prob(p: np.ndarray) -> np.ndarray:
    return np.clip(p.astype(np.float64), 1e-6, 1.0 - 1e-6)


def _logit(p: np.ndarray) -> np.ndarray:
    cp = _clip_prob(p)
    return np.log(cp / (1.0 - cp))


class SafeCalibrator:
    """Zero-pickle Platt or Isotonic calibrator serialized purely to JSON."""

    def __init__(
        self,
        method: str,
        platt_coef: float | None = None,
        platt_intercept: float | None = None,
        iso_x: list[float] | None = None,
        iso_y: list[float] | None = None,
    ) -> None:
        self.method = method
        self.platt_coef = platt_coef
        self.platt_intercept = platt_intercept
        self.iso_x = np.array(iso_x, dtype=np.float64) if iso_x is not None else None
        self.iso_y = np.array(iso_y, dtype=np.float64) if iso_y is not None else None

    @classmethod
    def fit_platt(cls, probs: np.ndarray, y: np.ndarray) -> SafeCalibrator:
        lr = LogisticRegression(C=1e6, solver="lbfgs")
        lr.fit(_logit(probs).reshape(-1, 1), y)
        return cls(
            method="platt",
            platt_coef=float(lr.coef_[0, 0]),
            platt_intercept=float(lr.intercept_[0]),
        )

    @classmethod
    def fit_isotonic(cls, probs: np.ndarray, y: np.ndarray) -> SafeCalibrator:
        iso = IsotonicRegression(y_min=0.001, y_max=0.999, out_of_bounds="clip")
        iso.fit(probs.astype(np.float64), y.astype(np.float64))
        return cls(
            method="isotonic",
            iso_x=[float(v) for v in iso.X_thresholds_],
            iso_y=[float(v) for v in iso.y_thresholds_],
        )

    def predict(self, probs: np.ndarray) -> np.ndarray:
        arr = np.asarray(probs, dtype=np.float64)
        if self.method == "platt":
            assert self.platt_coef is not None and self.platt_intercept is not None
            z = self.platt_coef * _logit(arr) + self.platt_intercept
            return 1.0 / (1.0 + np.exp(-np.clip(z, -30.0, 30.0)))
        assert self.iso_x is not None and self.iso_y is not None
        return np.interp(arr, self.iso_x, self.iso_y)

    def predict_one(self, prob: float) -> float:
        if self.method == "platt":
            assert self.platt_coef is not None and self.platt_intercept is not None
            cp = min(max(prob, 1e-6), 1.0 - 1e-6)
            z = self.platt_coef * math.log(cp / (1.0 - cp)) + self.platt_intercept
            z = min(max(z, -30.0), 30.0)
            return 1.0 / (1.0 + math.exp(-z))
        assert self.iso_x is not None and self.iso_y is not None
        return float(np.interp(prob, self.iso_x, self.iso_y))

    def save(self, path: Path) -> None:
        payload: dict[str, object] = {"method": self.method}
        if self.method == "platt":
            payload["platt_coef"] = self.platt_coef
            payload["platt_intercept"] = self.platt_intercept
        else:
            payload["iso_x"] = self.iso_x.tolist() if self.iso_x is not None else []
            payload["iso_y"] = self.iso_y.tolist() if self.iso_y is not None else []
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> SafeCalibrator:
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls(
            method=str(data["method"]),
            platt_coef=data.get("platt_coef"),
            platt_intercept=data.get("platt_intercept"),
            iso_x=data.get("iso_x"),
            iso_y=data.get("iso_y"),
        )


def expected_calibration_error(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 15) -> float:
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(y_true)
    if n == 0:
        return 0.0
    for i in range(n_bins):
        lo, hi = bins[i], bins[i + 1]
        mask = (y_prob >= lo) & (y_prob < hi if i < n_bins - 1 else y_prob <= hi)
        cnt = int(mask.sum())
        if cnt > 0:
            acc = float(y_true[mask].mean())
            conf = float(y_prob[mask].mean())
            ece += (cnt / n) * abs(acc - conf)
    return float(ece)


def recall_at_fpr(y_true: np.ndarray, y_prob: np.ndarray, max_fpr: float) -> float:
    if len(np.unique(y_true)) < 2:
        return 0.0
    fpr, tpr, _ = roc_curve(y_true, y_prob)
    valid = np.where(fpr <= max_fpr)[0]
    if len(valid) == 0:
        return 0.0
    return float(tpr[valid[-1]])


def compute_metrics(
    y_true: np.ndarray, y_prob: np.ndarray, threshold: float = 0.5
) -> dict[str, float]:
    y_true_i = y_true.astype(int)
    y_prob_f = np.asarray(y_prob, dtype=np.float64)
    y_pred = (y_prob_f >= threshold).astype(int)
    has_both = len(np.unique(y_true_i)) == 2
    return {
        "roc_auc": round(float(roc_auc_score(y_true_i, y_prob_f)), 5) if has_both else 0.0,
        "pr_auc": round(float(average_precision_score(y_true_i, y_prob_f)), 5) if has_both else 0.0,
        "f1": round(float(f1_score(y_true_i, y_pred, zero_division=0)), 5),
        "precision": round(float(precision_score(y_true_i, y_pred, zero_division=0)), 5),
        "recall": round(float(recall_score(y_true_i, y_pred, zero_division=0)), 5),
        "recall_at_fpr_0_5pct": round(recall_at_fpr(y_true_i, y_prob_f, 0.005), 5),
        "recall_at_fpr_1_0pct": round(recall_at_fpr(y_true_i, y_prob_f, 0.010), 5),
        "brier": round(float(brier_score_loss(y_true_i, y_prob_f)), 5),
        "ece": round(expected_calibration_error(y_true_i, y_prob_f), 5),
    }
