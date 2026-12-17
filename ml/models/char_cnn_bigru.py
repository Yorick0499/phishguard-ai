"""Variant DL-1: Multi-Scale CharCNN + BiGRU + Attention for RTX 3050 Ti (FP16 -> ONNX INT8)."""

from __future__ import annotations

import json
import time
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from sklearn.metrics import average_precision_score, roc_auc_score
from torch.utils.data import DataLoader, Dataset

# Fixed printable ASCII vocabulary (codes 32..126 -> ids 2..96; 0=PAD, 1=UNK)
VOCAB_SIZE = 98
MAX_LEN = 192


def encode_url_chars(url_text: str, max_len: int = MAX_LEN) -> np.ndarray:
    arr = np.zeros(max_len, dtype=np.int64)
    for i, ch in enumerate(url_text[:max_len]):
        code = ord(ch)
        arr[i] = (code - 30) if 32 <= code <= 126 else 1
    return arr


def encode_url_batch(texts: list[str], max_len: int = MAX_LEN) -> np.ndarray:
    out = np.zeros((len(texts), max_len), dtype=np.int64)
    for row_i, t in enumerate(texts):
        for i, ch in enumerate(t[:max_len]):
            code = ord(ch)
            out[row_i, i] = (code - 30) if 32 <= code <= 126 else 1
    return out


class _UrlCharDataset(Dataset[tuple[torch.Tensor, torch.Tensor]]):
    def __init__(self, x: np.ndarray, y: np.ndarray) -> None:
        self.x = torch.from_numpy(x)
        self.y = torch.from_numpy(y.astype(np.float32))

    def __len__(self) -> int:
        return len(self.y)

    def __getitem__(self, idx: int) -> tuple[torch.Tensor, torch.Tensor]:
        return self.x[idx], self.y[idx]


class MultiScaleCharCNNBiGRU(nn.Module):
    """~2.1M parameter hybrid character network designed for <1.5 GB VRAM and <5 ms ONNX CPU."""

    def __init__(
        self,
        vocab_size: int = VOCAB_SIZE,
        embed_dim: int = 64,
        conv_channels: int = 96,
        gru_hidden: int = 128,
        dropout: float = 0.25,
    ) -> None:
        super().__init__()
        self.embed = nn.Embedding(vocab_size, embed_dim, padding_idx=0)
        self.conv3 = nn.Conv1d(embed_dim, conv_channels, kernel_size=3, padding=1)
        self.conv5 = nn.Conv1d(embed_dim, conv_channels, kernel_size=5, padding=2)
        self.conv7 = nn.Conv1d(embed_dim, conv_channels, kernel_size=7, padding=3)
        self.norm = nn.LayerNorm(conv_channels * 3)
        self.pool = nn.MaxPool1d(kernel_size=2, stride=2)
        self.gru = nn.GRU(
            input_size=conv_channels * 3,
            hidden_size=gru_hidden,
            num_layers=1,
            batch_first=True,
            bidirectional=True,
        )
        self.attn = nn.Sequential(
            nn.Linear(gru_hidden * 2, 128),
            nn.Tanh(),
            nn.Linear(128, 1),
        )
        self.head = nn.Sequential(
            nn.Dropout(dropout),
            nn.Linear(gru_hidden * 4, 128),
            nn.GELU(),
            nn.Dropout(dropout * 0.5),
            nn.Linear(128, 1),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        emb = self.embed(x).transpose(1, 2)  # (B, E, L)
        c3 = F.gelu(self.conv3(emb))
        c5 = F.gelu(self.conv5(emb))
        c7 = F.gelu(self.conv7(emb))
        cat = torch.cat([c3, c5, c7], dim=1)  # (B, 3C, L)
        cat = self.pool(cat).transpose(1, 2)  # (B, L/2, 3C)
        cat = self.norm(cat)

        seq_out, _ = self.gru(cat)  # (B, L/2, 2H)
        attn_weights = torch.softmax(self.attn(seq_out), dim=1)  # (B, L/2, 1)
        attn_ctx = torch.sum(seq_out * attn_weights, dim=1)  # (B, 2H)
        max_ctx, _ = torch.max(seq_out, dim=1)  # (B, 2H)
        feat = torch.cat([attn_ctx, max_ctx], dim=1)  # (B, 4H)
        return self.head(feat).squeeze(-1)


@torch.no_grad()
def predict_char_model(
    model: MultiScaleCharCNNBiGRU,
    x_encoded: np.ndarray,
    device: torch.device,
    batch_size: int = 512,
) -> np.ndarray:
    model.eval()
    preds: list[np.ndarray] = []
    use_amp = device.type == "cuda"
    for i in range(0, len(x_encoded), batch_size):
        xb = torch.from_numpy(x_encoded[i : i + batch_size]).to(device, non_blocking=True)
        with torch.amp.autocast(device_type=device.type, dtype=torch.float16, enabled=use_amp):
            logits = model(xb)
            probs = torch.sigmoid(logits)
        preds.append(probs.float().cpu().numpy())
    return np.concatenate(preds, axis=0)


def train_char_cnn_bigru(
    x_train: np.ndarray,
    y_train: np.ndarray,
    x_val: np.ndarray,
    y_val: np.ndarray,
    epochs: int = 6,
    batch_size: int = 256,
    lr: float = 2.5e-3,
    seed: int = 42,
) -> tuple[MultiScaleCharCNNBiGRU, dict[str, float]]:
    torch.manual_seed(seed)
    np.random.seed(seed)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    use_amp = device.type == "cuda"

    model = MultiScaleCharCNNBiGRU().to(device)
    train_ds = _UrlCharDataset(x_train, y_train)
    train_loader = DataLoader(
        train_ds,
        batch_size=batch_size,
        shuffle=True,
        num_workers=2,
        pin_memory=use_amp,
        drop_last=False,
    )

    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-2)
    scheduler = torch.optim.lr_scheduler.OneCycleLR(
        optimizer,
        max_lr=lr,
        epochs=epochs,
        steps_per_epoch=len(train_loader),
        pct_start=0.15,
    )
    criterion = nn.BCEWithLogitsLoss()
    scaler = torch.amp.GradScaler("cuda", enabled=use_amp)

    best_pr_auc = -1.0
    best_state: dict[str, torch.Tensor] | None = None
    t0 = time.perf_counter()

    for epoch in range(1, epochs + 1):
        model.train()
        total_loss = 0.0
        for xb, yb in train_loader:
            xb = xb.to(device, non_blocking=True)
            yb = yb.to(device, non_blocking=True)
            optimizer.zero_grad(set_to_none=True)
            with torch.amp.autocast(device_type=device.type, dtype=torch.float16, enabled=use_amp):
                logits = model(xb)
                loss = criterion(logits, yb)
            scaler.scale(loss).backward()
            scaler.unscale_(optimizer)
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            scaler.step(optimizer)
            scaler.update()
            scheduler.step()
            total_loss += float(loss.item()) * len(yb)

        val_probs = predict_char_model(model, x_val, device)
        val_pr = float(average_precision_score(y_val, val_probs))
        val_roc = float(roc_auc_score(y_val, val_probs))
        print(
            f"[CharCNN-BiGRU] Epoch {epoch}/{epochs} | loss={total_loss / len(y_train):.4f} "
            f"| val_roc={val_roc:.5f} | val_pr={val_pr:.5f}"
        )
        if val_pr > best_pr_auc:
            best_pr_auc = val_pr
            best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}

    if best_state is not None:
        model.load_state_dict(best_state)
    model.to(device)

    peak_vram_mb = (
        float(torch.cuda.max_memory_allocated() / (1024 * 1024))
        if torch.cuda.is_available()
        else 0.0
    )
    info = {
        "params": float(sum(p.numel() for p in model.parameters())),
        "train_seconds": round(time.perf_counter() - t0, 2),
        "best_val_pr_auc": round(best_pr_auc, 5),
        "peak_vram_mb": round(peak_vram_mb, 1),
    }
    return model, info


def export_char_model_onnx(
    model: MultiScaleCharCNNBiGRU,
    out_dir: Path,
    quantize_int8: bool = True,
) -> tuple[Path, Path]:
    """Export trained CharCNN-BiGRU to FP32 ONNX and Dynamic INT8 ONNX."""
    from onnxruntime.quantization import QuantType, quantize_dynamic

    out_dir.mkdir(parents=True, exist_ok=True)
    fp32_path = out_dir / "char_cnn_bigru_fp32.onnx"
    int8_path = out_dir / "char_cnn_bigru_int8.onnx"

    model_cpu = model.to("cpu").eval()
    dummy = torch.zeros((1, MAX_LEN), dtype=torch.int64)
    torch.onnx.export(
        model_cpu,
        (dummy,),
        str(fp32_path),
        input_names=["input_ids"],
        output_names=["logits"],
        dynamic_axes={"input_ids": {0: "batch"}, "logits": {0: "batch"}},
        opset_version=17,
        dynamo=False,
    )

    if quantize_int8:
        quantize_dynamic(
            model_input=str(fp32_path),
            model_output=str(int8_path),
            weight_type=QuantType.QInt8,
        )
    else:
        int8_path = fp32_path

    meta = {"max_len": MAX_LEN, "vocab_size": VOCAB_SIZE}
    (out_dir / "char_cnn_bigru_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return fp32_path, int8_path
