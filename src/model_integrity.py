"""SHA-256 integrity verification helpers for locally stored joblib/pickle model bundles."""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
from typing import Any

import joblib

logger = logging.getLogger("soc.model_integrity")

_CHUNK_SIZE = 1024 * 1024  # 1 MiB


def compute_sha256(path: Path) -> str:
    """Compute the lowercase hexadecimal SHA-256 digest of a file."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(_CHUNK_SIZE)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def sidecar_path(model_path: Path) -> Path:
    """Return the companion `.sha256` sidecar path for a model bundle."""
    return model_path.with_name(f"{model_path.name}.sha256")


def write_checksum(model_path: Path, digest: str | None = None) -> str:
    """Write a standard `<sha256>  <filename>` sidecar checksum file and return the digest."""
    resolved_digest = (digest or compute_sha256(model_path)).lower()
    sidecar_path(model_path).write_text(f"{resolved_digest}  {model_path.name}\n", encoding="utf-8")
    return resolved_digest


def _parse_checksum_file(path: Path, target_name: str) -> str | None:
    """Parse a checksum file (either bare `<hex>` or `<hex>  <filename>` lines)."""
    if not path.exists():
        return None
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) == 1 and len(parts[0]) == 64:
            return parts[0].lower()
        if len(parts) >= 2 and len(parts[0]) == 64:
            listed_name = Path(parts[1].lstrip("*")).name
            if listed_name == target_name:
                return parts[0].lower()
    return None


def load_expected_checksum(
    model_path: Path,
    metadata_path: Path | None = None,
    manifest_path: Path | None = None,
) -> tuple[str | None, str | None]:
    """Look up an expected SHA-256 digest from sidecar file, metadata JSON, or manifest."""
    sc = sidecar_path(model_path)
    digest = _parse_checksum_file(sc, model_path.name)
    if digest:
        return digest, str(sc)

    if metadata_path is not None and metadata_path.exists():
        try:
            meta = json.loads(metadata_path.read_text(encoding="utf-8"))
            val = meta.get("bundle_sha256")
            if isinstance(val, str) and len(val.strip()) == 64:
                return val.strip().lower(), f"{metadata_path}#bundle_sha256"
        except (ValueError, OSError) as exc:
            logger.warning("Could not read model metadata %s for checksum: %s", metadata_path, exc)

    env_manifest = os.environ.get("MODEL_CHECKSUMS_FILE", "").strip()
    manifest = manifest_path or (Path(env_manifest) if env_manifest else model_path.parent / "checksums.sha256")
    digest = _parse_checksum_file(manifest, model_path.name)
    if digest:
        return digest, str(manifest)

    return None, None


def verify_model_checksum(
    model_path: Path,
    metadata_path: Path | None = None,
    manifest_path: Path | None = None,
    *,
    require_checksum: bool | None = None,
) -> bool:
    """Verify SHA-256 integrity of a model bundle before deserialization.

    Returns True when a matching checksum is verified, or False when no checksum was found
    and strict mode is disabled (a loud warning is logged in that case).
    Raises ValueError on checksum mismatch or missing checksum when required.
    """
    actual = compute_sha256(model_path)
    expected, source = load_expected_checksum(model_path, metadata_path=metadata_path, manifest_path=manifest_path)

    if expected is not None:
        if not hmac.compare_digest(actual.lower(), expected.lower()):
            raise ValueError(
                f"Model checksum mismatch for {model_path.name} (expected from {source}). "
                "Refusing to deserialize potentially tampered or corrupted model file."
            )
        return True

    strict = (
        require_checksum
        if require_checksum is not None
        else os.environ.get("REQUIRE_MODEL_CHECKSUM", "false").lower() in {"1", "true", "yes"}
    )
    if strict:
        raise ValueError(
            f"Missing SHA-256 checksum for {model_path.name} while REQUIRE_MODEL_CHECKSUM is enabled. "
            f"Generate {sidecar_path(model_path).name} or retrain the model."
        )

    logger.warning(
        "SECURITY WARNING: Loading pickle/joblib model '%s' without SHA-256 checksum verification "
        "(no %s, metadata 'bundle_sha256', or manifest entry found). "
        "Retrain models to generate checksums and set REQUIRE_MODEL_CHECKSUM=true to enforce integrity.",
        model_path,
        sidecar_path(model_path).name,
    )
    return False


def safe_joblib_load(
    model_path: Path,
    metadata_path: Path | None = None,
    manifest_path: Path | None = None,
    *,
    require_checksum: bool | None = None,
) -> Any:
    """Verify SHA-256 checksum (when available/required) and then call joblib.load."""
    verify_model_checksum(
        model_path,
        metadata_path=metadata_path,
        manifest_path=manifest_path,
        require_checksum=require_checksum,
    )
    return joblib.load(model_path)
