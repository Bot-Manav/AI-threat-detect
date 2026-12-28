"""Centralized configuration loaded from environment variables."""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _load_dotenv(env_path: Path) -> None:
    """Load simple KEY=VALUE pairs from .env without requiring python-dotenv."""
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = val


_load_dotenv(BASE_DIR / ".env")


def _resolve_path(value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else (BASE_DIR / path)


@dataclass(frozen=True)
class Settings:
    base_dir: Path = BASE_DIR
    data_dir: Path = _resolve_path(os.environ.get("DATA_DIR", "data"))
    model_dir: Path = _resolve_path(os.environ.get("MODEL_DIR", "models"))
    db_path: Path = _resolve_path(os.environ.get("DB_PATH", "data/soc_alerts.db"))
    secret_key: str = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
    debug: bool = os.environ.get("FLASK_DEBUG", "false").lower() in {"1", "true", "yes"}
    host: str = os.environ.get("APP_HOST", "127.0.0.1")
    port: int = int(os.environ.get("APP_PORT", "5000"))
    max_upload_bytes: int = int(os.environ.get("MAX_UPLOAD_MB", "16")) * 1024 * 1024
    rate_limit_per_min: int = int(os.environ.get("RATE_LIMIT_PER_MIN", "120"))
    log_level: str = os.environ.get("LOG_LEVEL", "INFO").upper()
    # --- website traffic monitoring ---
    detection_profile: str = os.environ.get("DETECTION_PROFILE", "balanced").lower()   # balanced | sensitive | strict
    ingest_queue_size: int = int(os.environ.get("INGEST_QUEUE_SIZE", "50000"))
    store_benign_rate: float = float(os.environ.get("STORE_BENIGN_RATE", "1.0"))         # share of clean requests kept (1.0 = every request is listed under All Requests)
    max_benign_rows: int = int(os.environ.get("MAX_BENIGN_ROWS", "200000"))             # oldest clean, unreviewed requests are trimmed beyond this
    retention_days: int = int(os.environ.get("RETENTION_DAYS", "30"))
    dashboard_password: str = os.environ.get("DASHBOARD_PASSWORD", "")                  # required unless DEV_ALLOW_NO_AUTH=true
    dev_allow_no_auth: bool = os.environ.get("DEV_ALLOW_NO_AUTH", "false").lower() in {"1", "true", "yes"}
    brute_force_per_min: int = int(os.environ.get("BRUTE_FORCE_PER_MIN", "10"))
    flood_per_min: int = int(os.environ.get("FLOOD_PER_MIN", "300"))
    ml_learning_requests: int = int(os.environ.get("ML_LEARNING_REQUESTS", "1000"))     # clean requests before ML may alert on a new site (0 = off)
    honeypot_paths: tuple = tuple(x.strip().lower().rstrip("/") for x in os.environ.get("HONEYPOT_PATHS", "/admin-backup,/.internal/debug,/private-api/export").split(",") if x.strip())
    stuffing_users: int = int(os.environ.get("STUFFING_USERS_PER_5MIN", "8"))
    enum_ids: int = int(os.environ.get("ENUM_IDS_PER_MIN", "25"))
    scraper_paths: int = int(os.environ.get("SCRAPER_PATHS_PER_MIN", "40"))
    scan_distinct_404: int = int(os.environ.get("SCAN_DISTINCT_404", "20"))

    @property
    def model_bundle_path(self) -> Path:
        return self.model_dir / "threat_detector_bundle.joblib"

    @property
    def legacy_model_path(self) -> Path:
        return self.model_dir / "threat_detector_rf.pkl"

    @property
    def metadata_path(self) -> Path:
        return self.model_dir / "model_metadata.json"


settings = Settings()
