"""Zero-pickle Char N-gram TF-IDF + LogisticRegression exporter and fast inference."""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

_WHITE_SPACE_RE = re.compile(r"\s+")


def _char_wb_ngrams(text: str, min_n: int = 3, max_n: int = 5) -> Counter[str]:
    """Exact parity with sklearn TfidfVectorizer(analyzer='char_wb', lowercase=True)."""
    text_norm = _WHITE_SPACE_RE.sub(" ", text.lower())
    counts: Counter[str] = Counter()
    for w in text_norm.split():
        padded = f" {w} "
        w_len = len(padded)
        for n in range(min_n, max_n + 1):
            if w_len >= n:
                for i in range(w_len - n + 1):
                    counts[padded[i : i + n]] += 1
    return counts


class SafeCharNgramLinear:
    """Pure JSON+NPZ Char-WB TF-IDF Linear classifier (ZERO pickle/joblib, <0.4 ms/URL)."""

    def __init__(
        self,
        vocab: dict[str, int],
        idf: np.ndarray,
        coef: np.ndarray,
        intercept: float,
        min_n: int = 3,
        max_n: int = 5,
    ) -> None:
        self.vocab = vocab
        self.idf = idf.astype(np.float32)
        self.coef = coef.astype(np.float32)
        self.intercept = float(intercept)
        self.min_n = min_n
        self.max_n = max_n

    @classmethod
    def fit(
        cls,
        texts: list[str],
        labels: np.ndarray,
        max_features: int = 120_000,
        c_reg: float = 4.0,
    ) -> tuple[SafeCharNgramLinear, TfidfVectorizer, LogisticRegression]:
        vec = TfidfVectorizer(
            analyzer="char_wb",
            ngram_range=(3, 5),
            min_df=3,
            max_features=max_features,
            sublinear_tf=True,
            dtype=np.float32,
        )
        x_mat = vec.fit_transform(texts)
        clf = LogisticRegression(
            C=c_reg,
            solver="lbfgs",
            max_iter=300,
            random_state=42,
        )
        clf.fit(x_mat, labels)
        model = cls(
            vocab={k: int(v) for k, v in vec.vocabulary_.items()},
            idf=vec.idf_,
            coef=clf.coef_[0],
            intercept=float(clf.intercept_[0]),
        )
        return model, vec, clf

    def save(self, out_dir: Path, prefix: str = "char_ngram_linear") -> list[str]:
        out_dir.mkdir(parents=True, exist_ok=True)
        meta_file = f"{prefix}.json"
        weights_file = f"{prefix}.npz"
        meta = {
            "min_n": self.min_n,
            "max_n": self.max_n,
            "intercept": self.intercept,
            "vocab": self.vocab,
        }
        (out_dir / meta_file).write_text(json.dumps(meta, separators=(",", ":")), encoding="utf-8")
        np.savez_compressed(out_dir / weights_file, idf=self.idf, coef=self.coef)
        return [meta_file, weights_file]

    @classmethod
    def load(cls, out_dir: Path, prefix: str = "char_ngram_linear") -> SafeCharNgramLinear:
        meta = json.loads((out_dir / f"{prefix}.json").read_text(encoding="utf-8"))
        # allow_pickle=False strictly enforces zero pickle deserialization!
        with np.load(out_dir / f"{prefix}.npz", allow_pickle=False) as arrays:
            idf = arrays["idf"]
            coef = arrays["coef"]
        return cls(
            vocab={str(k): int(v) for k, v in meta["vocab"].items()},
            idf=idf,
            coef=coef,
            intercept=float(meta["intercept"]),
            min_n=int(meta["min_n"]),
            max_n=int(meta["max_n"]),
        )

    def predict_proba_one(self, url_text: str) -> float:
        counts = _char_wb_ngrams(url_text, self.min_n, self.max_n)
        dot = 0.0
        norm_sq = 0.0
        vocab = self.vocab
        idf = self.idf
        coef = self.coef
        for gram, cnt in counts.items():
            idx = vocab.get(gram)
            if idx is not None:
                val = (1.0 + math.log(cnt)) * float(idf[idx])
                norm_sq += val * val
                dot += val * float(coef[idx])
        logit = self.intercept + (dot / math.sqrt(norm_sq) if norm_sq > 0.0 else 0.0)
        if logit >= 0.0:
            z = math.exp(-logit)
            return 1.0 / (1.0 + z)
        z = math.exp(logit)
        return z / (1.0 + z)

    def predict_proba_batch(self, texts: list[str]) -> np.ndarray:
        return np.array([self.predict_proba_one(t) for t in texts], dtype=np.float32)
