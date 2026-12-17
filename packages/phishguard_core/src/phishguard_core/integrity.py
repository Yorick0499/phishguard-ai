"""SHA-256 artifact integrity verification (zero pickle/untrusted deserialization)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path


class ArtifactIntegrityError(RuntimeError):
    """Raised when a model artifact is missing or fails SHA-256 verification."""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def write_manifest(
    artifacts_dir: Path, filenames: list[str], manifest_name: str = "manifest.sha256.json"
) -> Path:
    """Compute SHA-256 hashes for all production model artifacts and write manifest."""
    entries: dict[str, dict[str, int | str]] = {}
    for rel in sorted(filenames):
        p = artifacts_dir / rel
        if not p.is_file():
            raise FileNotFoundError(f"Artifact not found: {p}")
        entries[rel] = {
            "sha256": sha256_file(p),
            "size_bytes": p.stat().st_size,
        }
    manifest_path = artifacts_dir / manifest_name
    manifest_path.write_text(
        json.dumps({"artifacts": entries}, indent=2, sort_keys=True), encoding="utf-8"
    )
    return manifest_path


def verify_manifest(
    artifacts_dir: Path, manifest_name: str = "manifest.sha256.json"
) -> dict[str, str]:
    """Verify every file listed in manifest.sha256.json before loading any model."""
    manifest_path = artifacts_dir / manifest_name
    if not manifest_path.is_file():
        raise ArtifactIntegrityError(f"Missing artifact manifest: {manifest_path}")

    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    entries = data.get("artifacts", {})
    if not entries:
        raise ArtifactIntegrityError("Manifest contains no artifacts")

    verified: dict[str, str] = {}
    for rel, meta in entries.items():
        # Block path traversal in manifest entries
        target = (artifacts_dir / rel).resolve()
        if not str(target).startswith(str(artifacts_dir.resolve())):
            raise ArtifactIntegrityError(f"Unsafe artifact path in manifest: {rel}")
        if not target.is_file():
            raise ArtifactIntegrityError(f"Missing artifact file: {rel}")
        expected = meta["sha256"]
        actual = sha256_file(target)
        if actual != expected:
            raise ArtifactIntegrityError(
                f"SHA-256 mismatch for {rel}: expected {expected}, got {actual}"
            )
        verified[rel] = actual
    return verified
