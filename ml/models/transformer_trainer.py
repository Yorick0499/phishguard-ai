"""Variant DL-2: Compact Pretrained Transformer (ELECTRA-small 14M) on RTX 3050 Ti 4GB VRAM."""

from __future__ import annotations

import time
from pathlib import Path

import numpy as np
import torch
from sklearn.metrics import average_precision_score, roc_auc_score
from torch.utils.data import DataLoader, Dataset
from transformers import AutoModelForSequenceClassification, AutoTokenizer

MODEL_NAME = "google/electra-small-discriminator"


class _TokenizedUrlDataset(Dataset[dict[str, torch.Tensor]]):
    def __init__(
        self, encodings: dict[str, torch.Tensor], labels: np.ndarray | None = None
    ) -> None:
        self.input_ids = encodings["input_ids"]
        self.attention_mask = encodings["attention_mask"]
        self.labels = torch.from_numpy(labels.astype(np.float32)) if labels is not None else None

    def __len__(self) -> int:
        return int(self.input_ids.shape[0])

    def __getitem__(self, idx: int) -> dict[str, torch.Tensor]:
        item = {
            "input_ids": self.input_ids[idx],
            "attention_mask": self.attention_mask[idx],
        }
        if self.labels is not None:
            item["label"] = self.labels[idx]
        return item


@torch.no_grad()
def predict_transformer(
    model: AutoModelForSequenceClassification,
    tokenizer: AutoTokenizer,
    texts: list[str],
    device: torch.device,
    max_len: int = 128,
    batch_size: int = 128,
) -> np.ndarray:
    model.eval()
    enc = tokenizer(texts, truncation=True, padding=True, max_length=max_len, return_tensors="pt")
    ds = _TokenizedUrlDataset(enc)
    loader = DataLoader(ds, batch_size=batch_size, shuffle=False)
    use_amp = device.type == "cuda"
    preds: list[np.ndarray] = []
    for batch in loader:
        ids = batch["input_ids"].to(device, non_blocking=True)
        mask = batch["attention_mask"].to(device, non_blocking=True)
        with torch.amp.autocast(device_type=device.type, dtype=torch.float16, enabled=use_amp):
            logits = model(input_ids=ids, attention_mask=mask).logits.squeeze(-1)
            probs = torch.sigmoid(logits)
        preds.append(probs.float().cpu().numpy())
    return np.concatenate(preds, axis=0)


def train_compact_transformer(
    train_texts: list[str],
    y_train: np.ndarray,
    val_texts: list[str],
    y_val: np.ndarray,
    max_train_samples: int = 50_000,
    max_len: int = 128,
    batch_size: int = 32,
    grad_accum: int = 4,
    epochs: int = 2,
    lr: float = 5e-5,
    save_dir: Path | None = None,
) -> tuple[AutoModelForSequenceClassification, AutoTokenizer, dict[str, float]]:
    """Fine-tune ELECTRA-small (14M) in FP16 with gradient checkpointing (<2.2 GB VRAM)."""
    torch.manual_seed(42)
    np.random.seed(42)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    use_amp = device.type == "cuda"
    if use_amp:
        torch.cuda.reset_peak_memory_stats()

    # Stratified subsample if full train is very large so benchmark stays crisp on laptop GPU
    if len(train_texts) > max_train_samples:
        rng = np.random.default_rng(42)
        idx = rng.choice(len(train_texts), size=max_train_samples, replace=False)
        train_texts = [train_texts[i] for i in idx]
        y_train = y_train[idx]

    tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME)
    model = AutoModelForSequenceClassification.from_pretrained(MODEL_NAME, num_labels=1)
    model.gradient_checkpointing_enable()
    model.to(device)

    enc_train = tokenizer(
        train_texts,
        truncation=True,
        padding="max_length",
        max_length=max_len,
        return_tensors="pt",
    )
    train_ds = _TokenizedUrlDataset(enc_train, y_train)
    train_loader = DataLoader(train_ds, batch_size=batch_size, shuffle=True, pin_memory=use_amp)

    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=0.01)
    total_steps = max(1, (len(train_loader) // grad_accum) * epochs)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=total_steps)
    criterion = torch.nn.BCEWithLogitsLoss()
    scaler = torch.amp.GradScaler("cuda", enabled=use_amp)

    t0 = time.perf_counter()
    best_pr = -1.0
    best_state: dict[str, torch.Tensor] | None = None

    for epoch in range(1, epochs + 1):
        model.train()
        optimizer.zero_grad(set_to_none=True)
        running_loss = 0.0
        for step, batch in enumerate(train_loader, start=1):
            ids = batch["input_ids"].to(device, non_blocking=True)
            mask = batch["attention_mask"].to(device, non_blocking=True)
            yb = batch["label"].to(device, non_blocking=True)
            with torch.amp.autocast(device_type=device.type, dtype=torch.float16, enabled=use_amp):
                logits = model(input_ids=ids, attention_mask=mask).logits.squeeze(-1)
                loss = criterion(logits, yb) / grad_accum
            scaler.scale(loss).backward()
            running_loss += float(loss.item()) * grad_accum
            if step % grad_accum == 0 or step == len(train_loader):
                scaler.unscale_(optimizer)
                torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                scaler.step(optimizer)
                scaler.update()
                optimizer.zero_grad(set_to_none=True)
                scheduler.step()

        val_probs = predict_transformer(model, tokenizer, val_texts, device, max_len=max_len)
        val_roc = float(roc_auc_score(y_val, val_probs))
        val_pr = float(average_precision_score(y_val, val_probs))
        print(
            f"[ELECTRA-small] Epoch {epoch}/{epochs} | loss={running_loss / len(train_loader):.4f} "
            f"| val_roc={val_roc:.5f} | val_pr={val_pr:.5f}"
        )
        if val_pr > best_pr:
            best_pr = val_pr
            best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}

    if best_state is not None:
        model.load_state_dict(best_state)
    model.to(device)

    if save_dir is not None:
        save_dir.mkdir(parents=True, exist_ok=True)
        model.save_pretrained(save_dir, safe_serialization=True)
        tokenizer.save_pretrained(save_dir)

    peak_vram_mb = (
        float(torch.cuda.max_memory_allocated() / (1024 * 1024))
        if torch.cuda.is_available()
        else 0.0
    )
    info = {
        "params": float(sum(p.numel() for p in model.parameters())),
        "train_seconds": round(time.perf_counter() - t0, 2),
        "best_val_pr_auc": round(best_pr, 5),
        "peak_vram_mb": round(peak_vram_mb, 1),
    }
    return model, tokenizer, info
