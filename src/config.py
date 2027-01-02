"""Centralized configuration loaded from environment variables."""
from __future__ import annotations

import logging
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
_log = logging.getLogger("soc.config")


def _strip_inline_comment(val: str) -> str:
    """Strip unquoted inline `# comment` from a .env value."""
    in_quote: str | None = None
    for i, ch in enumerate(val):
        if ch in ('"', "'") and (i == 0 or val[i - 1] != "\\"):
            if in_quote == ch:
                in_quote = None
            elif in_quote is None:
                in_quote = ch
        elif ch == "#" and in_quote is None and (i == 0 or val[i - 1].isspace()):
            return val[:i].rstrip()
    return val


def _load_dotenv(env_path: Path) -> None:
    """Load simple KEY=VALUE pairs from .env without corrupting values that contain quotes."""
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        else:
            val = _strip_inline_comment(val).strip()
        if key and key not in os.environ:
            os.environ[key] = val


_load_dotenv(BASE_DIR / ".env")


def _resolve_path(value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else (BASE_DIR / path)


def _env_int(name: str, default: int, min_val: int | None = None, max_val: int | None = None) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        v = int(raw)
    except ValueError:
        _log.warning("Invalid integer for %s=%r; using default %d", name, raw, default)
        return default
    if min_val is not None:
        v = max(min_val, v)
    if max_val is not None:
        v = min(max_val, v)
    return v


def _env_float(name: str, default: float, min_val: float | None = None, max_val: float | None = None) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        v = float(raw)
    except ValueError:
        _log.warning("Invalid float for %s=%r; using default %s", name, raw, default)
        return default
    if min_val is not None:
        v = max(min_val, v)
    if max_val is not None:
        v = min(max_val, v)
    return v


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw in {"1", "true", "yes", "on"}


_EPHEMERAL_SECRET = not os.environ.get("SECRET_KEY", "").strip()


@dataclass(frozen=True)
class Settings:
    base_dir: Path = BASE_DIR
    data_dir: Path = _resolve_path(os.environ.get("DATA_DIR", "data") or "data")
    model_dir: Path = _resolve_path(os.environ.get("MODEL_DIR", "models") or "models")
    db_path: Path = _resolve_path(os.environ.get("DB_PATH", "data/soc_alerts.db") or "data/soc_alerts.db")
    secret_key: str = os.environ.get("SECRET_KEY", "").strip() or secrets.token_hex(32)
    ephemeral_secret_key: bool = _EPHEMERAL_SECRET
    debug: bool = _env_bool("FLASK_DEBUG", False)
    host: str = os.environ.get("APP_HOST", "127.0.0.1").strip() or "127.0.0.1"
    port: int = _env_int("APP_PORT", 5000, 1, 65535)
    max_upload_bytes: int = _env_int("MAX_UPLOAD_MB", 16, 1, 128) * 1024 * 1024
    rate_limit_per_min: int = _env_int("RATE_LIMIT_PER_MIN", 120, 1, 100000)
    ingest_rate_limit_per_min: int = _env_int("INGEST_RATE_LIMIT_PER_MIN", 6000, 1, 1000000)
    auth_rate_limit_per_min: int = _env_int("AUTH_RATE_LIMIT_PER_MIN", 20, 1, 10000)
    log_level: str = (os.environ.get("LOG_LEVEL", "INFO").strip() or "INFO").upper()

    # --- Proxy, host, TLS & model integrity ---
    trusted_proxies: str = os.environ.get("TRUSTED_PROXIES", "").strip()
    trusted_proxy_hops: int = _env_int("TRUSTED_PROXY_HOPS", 0, 0, 10)
    trusted_hosts: tuple[str, ...] = tuple(
        h.strip().lower() for h in os.environ.get("TRUSTED_HOSTS", "").split(",") if h.strip()
    )
    public_base_url: str = os.environ.get("DASHBOARD_URL", "").strip().rstrip("/")
    session_cookie_secure: bool = _env_bool("SESSION_COOKIE_SECURE", False)
    enable_hsts: bool = _env_bool("ENABLE_HSTS", False)
    allow_query_api_key: bool = _env_bool("ALLOW_QUERY_API_KEY", False)
    allow_unverified_models: bool = _env_bool("ALLOW_UNVERIFIED_MODELS", False)
    offline_mode: bool = _env_bool("OFFLINE_MODE", False)
    n_jobs: int = _env_int("ML_N_JOBS", 2, 1, 16)

    # --- Authentication & optional RBAC ---
    dashboard_password: str = os.environ.get("DASHBOARD_PASSWORD", "")
    dashboard_users: str = os.environ.get("DASHBOARD_USERS", "")

    # --- Website traffic monitoring ---
    detection_profile: str = (os.environ.get("DETECTION_PROFILE", "balanced").strip() or "balanced").lower()
    ingest_queue_size: int = _env_int("INGEST_QUEUE_SIZE", 50000, 100, 1000000)
    store_benign_rate: float = _env_float("STORE_BENIGN_RATE", 1.0, 0.0, 1.0)
    max_benign_rows: int = _env_int("MAX_BENIGN_ROWS", 200000, 1000, 10000000)
    retention_days: int = _env_int("RETENTION_DAYS", 30, 1, 3650)
    flow_retention_days: int = _env_int("FLOW_RETENTION_DAYS", 90, 1, 3650)
    brute_force_per_min: int = _env_int("BRUTE_FORCE_PER_MIN", 10, 2, 10000)
    flood_per_min: int = _env_int("FLOOD_PER_MIN", 300, 10, 1000000)
    repeat_offender_threats: int = _env_int("REPEAT_OFFENDER_THREATS", 5, 2, 1000)
    ml_learning_requests: int = _env_int("ML_LEARNING_REQUESTS", 1000, 0, 1000000)
    honeypot_paths: tuple[str, ...] = tuple(
        x.strip().lower().rstrip("/")
        for x in os.environ.get("HONEYPOT_PATHS", "/admin-backup,/.internal/debug,/private-api/export").split(",")
        if x.strip()
    )
    stuffing_users: int = _env_int("STUFFING_USERS_PER_5MIN", 8, 2, 10000)
    enum_ids: int = _env_int("ENUM_IDS_PER_MIN", 25, 3, 100000)
    scraper_paths: int = _env_int("SCRAPER_PATHS_PER_MIN", 40, 5, 100000)
    scan_distinct_404: int = _env_int("SCAN_DISTINCT_404", 20, 3, 100000)
    # Comma-separated IPs/CIDRs that are explicitly allowed (never suggested for blocking)
    allowlist_ips: tuple[str, ...] = tuple(
        x.strip() for x in os.environ.get("BLOCK_ALLOWLIST", "").split(",") if x.strip()
    )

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
