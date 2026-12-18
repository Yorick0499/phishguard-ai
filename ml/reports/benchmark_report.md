# PhishGuard AI — ML Evaluation Report

## 1. Model Comparison (Domain-Grouped Test vs Out-of-Time Holdout)

| Model | Test ROC-AUC | Test PR-AUC | Test F1 | Test Rec@0.5%FPR | Test Rec@1%FPR | OOT ROC-AUC | OOT PR-AUC | OOT F1 | Brier | ECE |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `char_ngram_linear` | 0.9773 | 0.9779 | 0.9156 | 0.6512 | 0.7107 | 0.9426 | 0.8828 | 0.8098 | 0.0598 | 0.0134 |
| `lightgbm` | 0.9658 | 0.9677 | 0.8858 | 0.6141 | 0.6697 | 0.9467 | 0.9061 | 0.8102 | 0.0743 | 0.0074 |
| `xgboost_cuda` | 0.9657 | 0.9676 | 0.8880 | 0.6161 | 0.6710 | 0.9485 | 0.9094 | 0.8097 | 0.0744 | 0.0054 |
| `catboost` | 0.9655 | 0.9675 | 0.8871 | 0.6054 | 0.6647 | 0.9487 | 0.9092 | 0.8134 | 0.0746 | 0.0096 |
| `char_cnn_bigru_onnx_int8` | 0.9773 | 0.9785 | 0.9120 | 0.6837 | 0.7400 | 0.9577 | 0.9237 | 0.8490 | 0.0605 | 0.0100 |
| `electra_small_fp16` | 0.9729 | 0.9728 | 0.9063 | 0.5990 | 0.6669 | 0.9616 | 0.9276 | 0.8670 | 0.0664 | 0.0191 |
| `stacking_tier1_calibrated` | 0.9841 | 0.9847 | 0.9280 | 0.7274 | 0.7834 | 0.9565 | 0.9187 | 0.8483 | 0.0503 | 0.0032 |

## 2. Production Tier 1 Latency (CPU, SHA-256 Verified Zero-Pickle Stack)
- **p50:** `24.79 ms` | **p95:** `34.08 ms` | **mean:** `25.1 ms`

## 3. Tier 2 Live Enrichment Layer (Deterministic Evidence Adjustment)
- **Methodological note:** A prior synthetic label-conditioned Tier 2 GBDT experiment (`val ROC-AUC 0.9992`) was decommissioned and removed from production because its synthetic Layer C features were generated conditionally on `y`.
- Production Tier 2 combines the **calibrated Tier 1 stack** with deterministic, auditable log-odds adjustments from verified live DNS/RDAP/TLS/Tranco/Sandbox signals and deterministic IOC feed overrides (`OpenPhish`/`URLhaus`). An ML Tier 2 fusion model will only be reported after clean evaluation on real, timestamp-aligned Layer C records across disjoint temporal windows.

## 4. Slice Evaluation (Test & Out-of-Time)
### Test Slices
```json
{
  "https_explicit_urls": {
    "count": 11855,
    "roc_auc": 0.99187,
    "pr_auc": 0.99076,
    "f1": 0.9325,
    "precision": 0.89695,
    "recall": 0.97097,
    "recall_at_fpr_0_5pct": 0.84045,
    "recall_at_fpr_1_0pct": 0.89452,
    "brier": 0.0429,
    "ece": 0.03789
  },
  "free_cloud_hosting": {
    "count": 101,
    "roc_auc": 0.92447,
    "pr_auc": 0.9788,
    "f1": 0.94675,
    "precision": 0.97561,
    "recall": 0.91954,
    "recall_at_fpr_0_5pct": 0.18391,
    "recall_at_fpr_1_0pct": 0.18391,
    "brier": 0.07155,
    "ece": 0.1137
  },
  "shorteners": {
    "count": 35,
    "roc_auc": 0.92424,
    "pr_auc": 0.99526,
    "f1": 0.9697,
    "precision": 0.9697,
    "recall": 0.9697,
    "recall_at_fpr_0_5pct": 0.84848,
    "recall_at_fpr_1_0pct": 0.84848,
    "brier": 0.04915,
    "ece": 0.05847
  },
  "idn_or_homoglyphs": {
    "count": 36,
    "roc_auc": 0.88333,
    "pr_auc": 0.9739,
    "f1": 0.95238,
    "precision": 0.90909,
    "recall": 1.0,
    "recall_at_fpr_0_5pct": 0.63333,
    "recall_at_fpr_1_0pct": 0.63333,
    "brier": 0.0777,
    "ece": 0.09536
  },
  "brand_impersonation": {
    "count": 1656,
    "roc_auc": 0.99619,
    "pr_auc": 0.99902,
    "f1": 0.9844,
    "precision": 0.98105,
    "recall": 0.98779,
    "recall_at_fpr_0_5pct": 0.9145,
    "recall_at_fpr_1_0pct": 0.95267,
    "brier": 0.0194,
    "ece": 0.01272
  },
  "hard_negatives": {
    "count": 8,
    "fpr_at_0_5": 0.5,
    "fpr_at_0_7": 0.25,
    "mean_score": 0.4763
  }
}
```
### Out-of-Time Slices
```json
{
  "https_explicit_urls": {
    "count": 12946,
    "roc_auc": 0.95652,
    "pr_auc": 0.91857,
    "f1": 0.84815,
    "precision": 0.84514,
    "recall": 0.85119,
    "recall_at_fpr_0_5pct": 0.2778,
    "recall_at_fpr_1_0pct": 0.36079,
    "brier": 0.0825,
    "ece": 0.03053
  },
  "free_cloud_hosting": {
    "count": 13,
    "fpr_at_0_5": 0.3846,
    "fpr_at_0_7": 0.3846,
    "mean_score": 0.3864
  },
  "shorteners": {
    "count": 3,
    "fpr_at_0_5": 1.0,
    "fpr_at_0_7": 1.0,
    "mean_score": 0.9107
  },
  "idn_or_homoglyphs": {
    "count": 275,
    "roc_auc": 0.99179,
    "pr_auc": 0.99956,
    "f1": 0.98859,
    "precision": 0.98113,
    "recall": 0.99617,
    "recall_at_fpr_0_5pct": 0.96935,
    "recall_at_fpr_1_0pct": 0.96935,
    "brier": 0.01721,
    "ece": 0.02067
  },
  "brand_impersonation": {
    "count": 339,
    "roc_auc": 0.95137,
    "pr_auc": 0.85934,
    "f1": 0.75152,
    "precision": 0.71264,
    "recall": 0.79487,
    "recall_at_fpr_0_5pct": 0.35897,
    "recall_at_fpr_1_0pct": 0.44872,
    "brier": 0.08431,
    "ece": 0.07038
  },
  "hard_negatives": {
    "count": 54,
    "fpr_at_0_5": 0.4259,
    "fpr_at_0_7": 0.3704,
    "mean_score": 0.4277
  }
}
```
