"""Build clean, deduplicated, zero-leakage Domain-Grouped + Out-of-Time ML datasets."""

from __future__ import annotations

import csv
import json
import random
import re
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import polars as pl
from sklearn.model_selection import StratifiedGroupKFold

from phishguard_core import (
    CATEGORICAL_FEATURE_NAMES,
    NUMERIC_FEATURE_NAMES,
    canonicalize_url,
    extract_layer_a,
)

RAW_DIR = Path("ml/data/raw")
FEEDS_DIR = Path("ml/data/feeds")
OUT_DIR = Path("ml/data/processed")

SEED = 42
MAX_PER_DOMAIN = 25  # Prevent single mega-domains from dominating splits
TARGET_TRAIN_POOL_PER_CLASS = 125_000  # ~250k diverse clean URLs
BENIGN_REALISTIC_PATHS = (
    "/",
    "/",
    "/",
    "/",
    "/about",
    "/contact",
    "/pricing",
    "/docs/getting-started",
    "/blog/2026/overview",
    "/products/catalog",
    "/search?q=help&page=1",
    "/login",
    "/signin",
    "/account/settings",
)

_CONTROL_OR_SPACE_RE = re.compile(r"[\x00-\x1f\x7f\s]")
_VALID_ASCII_HOST_RE = re.compile(r"^[a-z0-9.\-:\[\]]+$")


def _is_clean_url(url: str) -> bool:
    """Filter out corrupted/mojibake/binary rows discovered in new_test_data.csv."""
    if not url or len(url) < 4 or len(url) > 1024:
        return False
    if _CONTROL_OR_SPACE_RE.search(url):
        return False
    if url[0] in ("-", "'", '"', "`", "<", ">"):
        return False
    # Reject high ratio of non-ASCII replacement/mojibake bytes outside valid IDN
    non_ascii = sum(1 for c in url if ord(c) > 127)
    return not (non_ascii > 0 and non_ascii / len(url) > 0.25)


def _canonicalize_record(item: tuple[str, int, str]) -> dict[str, object] | None:
    raw_url, label, source = item
    if not _is_clean_url(raw_url):
        return None
    try:
        c = canonicalize_url(raw_url)
    except Exception:
        return None
    host = c.hostname_ascii
    if not host or len(host) < 3 or len(host) > 253:
        return None
    if not c.is_ip and ("." not in host or not _VALID_ASCII_HOST_RE.match(host)):
        return None
    if not c.registered_domain:
        return None

    feat = extract_layer_a(raw_url, parsed=c)
    # Scheme-stripped URL body for sequence/text models (prevents HTTP/HTTPS dataset artifact)
    url_text = f"{c.hostname_ascii}{c.path_raw}" + (f"?{c.query}" if c.query else "")

    row: dict[str, object] = {
        "canonical_url": c.canonical_url,
        "url_text": url_text[:512],
        "registered_domain": c.registered_domain.lower(),
        "scheme": c.scheme,
        "had_explicit_scheme": int(c.had_explicit_scheme),
        "label": int(label),
        "source": source,
    }
    for k in NUMERIC_FEATURE_NAMES:
        row[k] = float(feat.numeric[k])
    for k in CATEGORICAL_FEATURE_NAMES:
        row[k] = str(feat.categorical[k])
    return row


def _extract_batch(items: list[tuple[str, int, str]], workers: int = 10) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    chunksize = max(200, len(items) // (workers * 8))
    with ProcessPoolExecutor(max_workers=workers) as ex:
        for res in ex.map(_canonicalize_record, items, chunksize=chunksize):
            if res is not None:
                out.append(res)
    return out


def _split_hard_negatives_by_domain(hn_path: Path) -> tuple[list[str], list[str]]:
    """Split hard_negatives.txt strictly by registered_domain (zero domain overlap between train and OOT)."""
    if not hn_path.is_file():
        return [], []
    by_dom: dict[str, list[str]] = defaultdict(list)
    for line in hn_path.read_text(encoding="utf-8").splitlines():
        u = line.strip()
        if not u:
            continue
        dom = canonicalize_url(u).registered_domain.lower()
        if dom:
            by_dom[dom].append(u)
    doms = sorted(by_dom.keys())
    rng = random.Random(SEED)
    rng.shuffle(doms)
    split_idx = len(doms) // 2
    train_urls = [u for d in doms[:split_idx] for u in by_dom[d]]
    oot_urls = [u for d in doms[split_idx:] for u in by_dom[d]]
    return train_urls, oot_urls


def _load_historical_pool() -> list[tuple[str, int, str]]:
    rng = random.Random(SEED)
    records: list[tuple[str, int, str]] = []

    # 1. dataset_phishing.csv: 'phishing' -> 1, 'legitimate' -> 0
    ds1 = RAW_DIR / "dataset_phishing.csv"
    with ds1.open(newline="", encoding="utf-8", errors="replace") as f:
        for row in csv.DictReader(f):
            u = (row.get("url") or "").strip()
            s = (row.get("status") or "").strip().lower()
            if s in ("phishing", "legitimate"):
                records.append((u, 1 if s == "phishing" else 0, "dataset_phishing"))

    # 2. new_test_data.csv: VERIFIED INVERTED LABELS: '0' -> phishing (1), '1' -> legitimate (0)!
    ds2 = RAW_DIR / "new_test_data.csv"
    pos_buf: list[tuple[str, int, str]] = []
    neg_buf: list[tuple[str, int, str]] = []
    with ds2.open(newline="", encoding="utf-8", errors="replace") as f:
        for row in csv.DictReader(f):
            u = (row.get("url") or "").strip()
            if not _is_clean_url(u):
                continue
            s = (row.get("status") or "").strip()
            if s == "0":
                pos_buf.append((u, 1, "new_test_data"))
            elif s == "1":
                neg_buf.append((u, 0, "new_test_data"))

    rng.shuffle(pos_buf)
    rng.shuffle(neg_buf)
    # Keep a generous, clean, balanced pool before domain-capping & dedup
    records.extend(pos_buf[: int(TARGET_TRAIN_POOL_PER_CLASS * 1.4)])
    records.extend(neg_buf[: int(TARGET_TRAIN_POOL_PER_CLASS * 1.0)])

    # Add 35,000 disjoint Top-60k Tranco domains with realistic root/content/login paths
    # (Eliminates the dataset artifact where benign training URLs rarely had root '/' or '/login')
    tranco_path = FEEDS_DIR / "tranco_top200k.csv"
    if tranco_path.is_file():
        tranco_top: list[str] = []
        with tranco_path.open(newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                d = (row.get("domain") or "").strip().lower()
                if d:
                    tranco_top.append(d)
                if len(tranco_top) >= 60_000:
                    break
        rng.shuffle(tranco_top)
        # First 40k strictly for train/val/test pool; remaining 20k strictly disjoint for OOT!
        for idx, d in enumerate(tranco_top[:40_000]):
            path = BENIGN_REALISTIC_PATHS[idx % len(BENIGN_REALISTIC_PATHS)]
            prefix = "www." if idx % 3 == 0 else ""
            records.append((f"https://{prefix}{d}{path}", 0, "tranco_train_pool"))

    # Add half of hard negatives (domain-grouped) into train/val/test pool
    hn_train, _ = _split_hard_negatives_by_domain(FEEDS_DIR / "hard_negatives.txt")
    for u in hn_train:
        records.append((u, 0, "hard_negative_train"))

    return records


def _load_oot_pool(existing_domains: set[str]) -> list[tuple[str, int, str]]:
    """Build strictly Out-of-Time holdout from fresh feeds + unseen Tranco domains + hard negatives."""
    rng = random.Random(SEED + 99)
    oot: list[tuple[str, int, str]] = []

    # Fresh phishing from OpenPhish & CERT.pl / URLhaus
    for fname, src in (("openphish.txt", "openphish"), ("urlhaus.txt", "urlhaus")):
        p = FEEDS_DIR / fname
        if p.is_file():
            urls = [u.strip() for u in p.read_text(encoding="utf-8").splitlines() if u.strip()]
            rng.shuffle(urls)
            for u in urls[:8000]:
                oot.append((u, 1, src))

    # Fresh benign strictly from unseen Top-60k Tranco domains (0% overlap with train/val/test!)
    tranco_path = FEEDS_DIR / "tranco_top200k.csv"
    if tranco_path.is_file():
        domains: list[str] = []
        with tranco_path.open(newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                d = (row.get("domain") or "").strip().lower()
                if d and d not in existing_domains:
                    domains.append(d)
                if len(domains) >= 15_000:
                    break
        rng.shuffle(domains)
        for idx, d in enumerate(domains[:8000]):
            path = BENIGN_REALISTIC_PATHS[idx % len(BENIGN_REALISTIC_PATHS)]
            prefix = "www." if idx % 3 == 0 else ""
            oot.append((f"https://{prefix}{d}{path}", 0, "tranco_oot"))

    # Second half of Hard Negatives (strictly domain-disjoint) reserved for OOT evaluation
    _, hn_oot = _split_hard_negatives_by_domain(FEEDS_DIR / "hard_negatives.txt")
    for u in hn_oot:
        oot.append((u, 0, "hard_negative_oot"))

    return oot


def _dedup_and_cap(rows: list[dict[str, object]], max_per_domain: int) -> list[dict[str, object]]:
    """Canonical dedup (drop conflicting labels) + cap rows per registered_domain."""
    rng = random.Random(SEED)
    by_url: dict[str, dict[str, object]] = {}
    conflicts: set[str] = set()
    for row in rows:
        u = str(row["canonical_url"])
        if u in by_url:
            if by_url[u]["label"] != row["label"]:
                conflicts.add(u)
            continue
        by_url[u] = row

    dom_buckets: dict[str, list[dict[str, object]]] = defaultdict(list)
    for u, row in by_url.items():
        if u in conflicts:
            continue
        dom_buckets[str(row["registered_domain"])].append(row)

    capped: list[dict[str, object]] = []
    for _dom, items in dom_buckets.items():
        if len(items) > max_per_domain:
            rng.shuffle(items)
            items = items[:max_per_domain]
        capped.extend(items)
    return capped


def prepare_all() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    print("Loading & extracting historical corpus...")
    hist_raw = _load_historical_pool()
    hist_extracted = _extract_batch(hist_raw)
    hist_clean = _dedup_and_cap(hist_extracted, max_per_domain=MAX_PER_DOMAIN)

    # Balance classes gently to TARGET_TRAIN_POOL_PER_CLASS max
    rng = random.Random(SEED)
    pos = [r for r in hist_clean if r["label"] == 1]
    neg = [r for r in hist_clean if r["label"] == 0]
    rng.shuffle(pos)
    rng.shuffle(neg)
    cap = min(len(pos), len(neg), TARGET_TRAIN_POOL_PER_CLASS)
    balanced = pos[:cap] + neg[:cap]
    rng.shuffle(balanced)

    df = pl.DataFrame(balanced)
    # Domain-Grouped split: 70% train (with 5-fold StratifiedGroupKFold), 15% val (calibration), 15% test
    y = df["label"].to_numpy()
    groups = df["registered_domain"].to_numpy()

    # Use 20-fold StratifiedGroupKFold to carve exact 15% test (3 folds), 15% val (3 folds), 70% train (14 folds)
    sgkf_outer = StratifiedGroupKFold(n_splits=20, shuffle=True, random_state=SEED)
    split_tag = ["train"] * len(df)
    for fold_idx, (_, val_idx) in enumerate(sgkf_outer.split(y, y, groups)):
        if fold_idx in (0, 1, 2):
            for i in val_idx:
                split_tag[i] = "test"
        elif fold_idx in (3, 4, 5):
            for i in val_idx:
                split_tag[i] = "val"

    df = df.with_columns(pl.Series("split", split_tag))
    train_df = df.filter(pl.col("split") == "train")
    val_df = df.filter(pl.col("split") == "val")
    test_df = df.filter(pl.col("split") == "test")

    # Assign 5-fold Domain-Grouped CV folds inside train_df (zero leakage for OOF stacking!)
    sgkf_cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED)
    folds = [-1] * len(train_df)
    ty = train_df["label"].to_numpy()
    tg = train_df["registered_domain"].to_numpy()
    for f_idx, (_, f_val) in enumerate(sgkf_cv.split(ty, ty, tg)):
        for i in f_val:
            folds[i] = f_idx
    train_df = train_df.with_columns(pl.Series("fold", folds, dtype=pl.Int32))

    # Verify ZERO domain overlap across train / val / test
    train_doms = set(train_df["registered_domain"].to_list())
    val_doms = set(val_df["registered_domain"].to_list())
    test_doms = set(test_df["registered_domain"].to_list())
    assert len(train_doms & val_doms) == 0, "LEAKAGE: train & val share domains!"
    assert len(train_doms & test_doms) == 0, "LEAKAGE: train & test share domains!"
    assert len(val_doms & test_doms) == 0, "LEAKAGE: val & test share domains!"

    # Build strictly disjoint Out-of-Time holdout
    all_hist_doms = train_doms | val_doms | test_doms
    print("Extracting Out-of-Time holdout...")
    oot_raw = _load_oot_pool(all_hist_doms)
    oot_extracted = _extract_batch(oot_raw)
    oot_clean = _dedup_and_cap(oot_extracted, max_per_domain=15)
    # Enforce STRICT ZERO domain overlap with historical train/val/test across ALL sources (including hard negatives)
    oot_disjoint = [r for r in oot_clean if str(r["registered_domain"]) not in all_hist_doms]
    oot_df = pl.DataFrame(oot_disjoint) if oot_disjoint else test_df.head(0)
    oot_doms = set(oot_df["registered_domain"].to_list()) if len(oot_df) else set()
    assert len(oot_doms & all_hist_doms) == 0, "LEAKAGE: OOT shares domains with train/val/test!"

    train_df.write_parquet(OUT_DIR / "train.parquet")
    val_df.write_parquet(OUT_DIR / "val.parquet")
    test_df.write_parquet(OUT_DIR / "test.parquet")
    oot_df.write_parquet(OUT_DIR / "oot_holdout.parquet")

    stats = {
        "train_rows": len(train_df),
        "train_pos_rate": round(float(train_df["label"].mean()), 4),
        "train_unique_domains": len(train_doms),
        "val_rows": len(val_df),
        "val_pos_rate": round(float(val_df["label"].mean()), 4),
        "test_rows": len(test_df),
        "test_pos_rate": round(float(test_df["label"].mean()), 4),
        "oot_rows": len(oot_df),
        "oot_pos_rate": round(float(oot_df["label"].mean()), 4) if len(oot_df) else 0.0,
        "domain_overlap_train_test": len(train_doms & test_doms),
        "domain_overlap_train_val": len(train_doms & val_doms),
        "domain_overlap_hist_oot": len(oot_doms & all_hist_doms),
    }
    (OUT_DIR / "dataset_stats.json").write_text(json.dumps(stats, indent=2), encoding="utf-8")
    print("Dataset stats:", json.dumps(stats))


if __name__ == "__main__":
    prepare_all()
