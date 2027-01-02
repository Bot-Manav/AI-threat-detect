"""Shared security utilities: proxy-aware IP resolution, CSRF, host/IP validation, model integrity."""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from werkzeug.security import check_password_hash

logger = logging.getLogger("soc.security")

CHECKSUMS_FILENAME = "checksums.json"
VALID_ROLES = frozenset({"admin", "analyst", "viewer"})
ROLE_RANK = {"viewer": 1, "analyst": 2, "admin": 3}

# Strict RFC-1123 hostname (optionally with wildcard prefix not allowed for configs)
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)
_SITE_NAME_RE = re.compile(r"^[\w .\-:/()]{1,80}$")

# ---------------------------------------------------------------------------
# Client IP & trusted proxy resolution
# ---------------------------------------------------------------------------

def parse_trusted_networks(raw: str) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """Parse a comma-separated list of IPs/CIDRs representing trusted reverse proxies."""
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for part in (raw or "").split(","):
        token = part.strip()
        if not token:
            continue
        try:
            nets.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            logger.warning("Ignoring invalid TRUSTED_PROXIES entry: %r", token)
    return tuple(nets)


def canonical_ip(value: str | None) -> str | None:
    """Validate and canonicalize an IPv4/IPv6 address (strips optional IPv4 :port or [v6]:port)."""
    if not value or not isinstance(value, str):
        return None
    s = value.strip()
    if not s or len(s) > 64:
        return None
    # Handle bracketed IPv6 with port, e.g. [2001:db8::1]:443
    if s.startswith("["):
        end = s.find("]")
        if end == -1:
            return None
        s = s[1:end]
    # Handle IPv4 with port, e.g. 1.2.3.4:54321 (only one colon)
    elif s.count(":") == 1 and "." in s:
        s = s.split(":", 1)[0]
    try:
        addr = ipaddress.ip_address(s)
    except ValueError:
        return None
    # Unwrap IPv4-mapped IPv6 addresses to IPv4 so reputation/rate-limits match consistently
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return addr.compressed


def is_ip_in_networks(
    ip_str: str | None,
    networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...],
) -> bool:
    if not ip_str or not networks:
        return False
    canon = canonical_ip(ip_str)
    if not canon:
        return False
    addr = ipaddress.ip_address(canon)
    return any(addr in net for net in networks)


def resolve_client_ip(
    peer_ip: str | None,
    headers: dict[str, Any] | Any,
    trusted_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (),
    trust_hops: int = 0,
) -> str:
    """Resolve real client IP safely without blindly trusting leftmost X-Forwarded-For.

    Rules:
    - If `peer_ip` is NOT inside `trusted_networks`, ignore forwarded headers completely.
    - When `peer_ip` IS trusted, walk `X-Forwarded-For` from RIGHT to LEFT skipping entries
      that belong to `trusted_networks` (or up to `trust_hops` hops if provided). The first
      untrusted valid IP is returned.
    - Falls back to `X-Real-IP` only when the peer is trusted and XFF is absent/empty.
    - Always returns a canonical IP string or `"unknown"` (or canonical peer IP).
    """
    peer = canonical_ip(peer_ip)
    if not peer or not trusted_networks or not is_ip_in_networks(peer, trusted_networks):
        return peer or (str(peer_ip)[:45] if peer_ip else "unknown")

    def _get_hdr(name: str) -> str:
        if hasattr(headers, "get"):
            for k in (name, name.lower(), name.title()):
                v = headers.get(k)
                if v:
                    return str(v)
        return ""

    xff = _get_hdr("X-Forwarded-For")
    if xff:
        # Build chain from client -> ... -> nearest proxy -> peer
        parts = [p.strip() for p in xff.split(",") if p.strip()]
        # Walk right-to-left: skip trusted proxies, return the first untrusted valid IP
        skipped = 0
        for token in reversed(parts):
            cand = canonical_ip(token)
            if not cand:
                continue
            if is_ip_in_networks(cand, trusted_networks):
                skipped += 1
                if trust_hops > 0 and skipped >= trust_hops:
                    continue
                continue
            return cand
        # If every entry was a valid trusted IP, return the leftmost valid one
        for token in parts:
            cand = canonical_ip(token)
            if cand:
                return cand

    xri = _get_hdr("X-Real-IP")
    if xri:
        cand = canonical_ip(xri)
        if cand:
            return cand

    return peer


# ---------------------------------------------------------------------------
# Hostname, URL, IP/CIDR, and site-name validation
# ---------------------------------------------------------------------------

def validate_ip_or_cidr(value: str) -> tuple[str, bool] | None:
    """Validate an IPv4/IPv6 address or CIDR network. Returns (canonical_str, is_ipv6) or None."""
    if not isinstance(value, str):
        return None
    s = value.strip()
    if not s or len(s) > 64 or any(c in s for c in "\r\n\t ;|'\"`$&<>\\"):
        return None
    try:
        if "/" in s:
            net = ipaddress.ip_network(s, strict=False)
            return str(net), net.version == 6
        addr = ipaddress.ip_address(s)
        return addr.compressed, addr.version == 6
    except ValueError:
        return None


def validate_hostname(value: str | None) -> str | None:
    """Validate a hostname/domain suitable for nginx `server_name` or Host checks."""
    if not value or not isinstance(value, str):
        return None
    h = value.strip().lower().rstrip(".")
    if not h or h == "localhost":
        return h or None
    # Allow bracketed or bare IP literals too
    try:
        addr = ipaddress.ip_address(h.strip("[]"))
        return f"[{addr.compressed}]" if addr.version == 6 else addr.compressed
    except ValueError:
        pass
    if not _HOSTNAME_RE.match(h):
        return None
    return h


def validate_base_url(value: str | None, trusted_hosts: tuple[str, ...] = ()) -> str | None:
    """Validate an http/https base URL with no path/query/fragment/injection characters."""
    if not value or not isinstance(value, str):
        return None
    raw = value.strip().rstrip("/")
    if not raw or any(c in raw for c in "\r\n\t ;|'\"`$&<>\\"):
        return None
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https"):
        return None
    host = validate_hostname(parsed.hostname)
    if not host:
        return None
    if parsed.username or parsed.password:
        return None
    if parsed.query or parsed.fragment:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if trusted_hosts:
        allowed = {h.strip().lower() for h in trusted_hosts if h.strip()}
        host_with_port = f"{host}:{port}" if port else host
        if host not in allowed and host_with_port not in allowed:
            return None
    origin = f"{parsed.scheme}://{host}" + (f":{port}" if port else "")
    return origin


def validate_site_name(name: str | None) -> str | None:
    if not name or not isinstance(name, str):
        return None
    clean = name.strip()
    if not _SITE_NAME_RE.match(clean):
        return None
    return clean


def escape_like(value: str) -> str:
    """Escape SQLite LIKE wildcards (%, _, \\) using backslash as ESCAPE char."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


# ---------------------------------------------------------------------------
# CSRF protection (per-session token + Origin/Referer same-origin check)
# ---------------------------------------------------------------------------

def get_or_create_csrf_token(session_obj: Any) -> str:
    token = session_obj.get("csrf_token")
    if not token or not isinstance(token, str) or len(token) < 32:
        token = secrets.token_urlsafe(32)
        session_obj["csrf_token"] = token
    return token


def _origin_matches_host(origin_or_referer: str, req_host: str, trusted_hosts: tuple[str, ...] = ()) -> bool:
    if not origin_or_referer:
        return True
    try:
        parsed = urlparse(origin_or_referer)
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False
    netloc = parsed.netloc.lower()
    expected = (req_host or "").lower()
    if netloc == expected:
        return True
    if trusted_hosts:
        allowed = {h.strip().lower() for h in trusted_hosts if h.strip()}
        if netloc in allowed or (parsed.hostname or "").lower() in allowed:
            return True
    return False


def verify_csrf_request(req: Any, session_obj: Any, trusted_hosts: tuple[str, ...] = ()) -> tuple[bool, str]:
    """Verify state-changing dashboard requests.

    Defense-in-depth:
    1. If `Origin` or `Referer` is present, enforce same-origin host match.
    2. If `X-CSRF-Token` (or form field `csrf_token`) is supplied, validate it in constant time
       against `session["csrf_token"]`. An invalid/mismatched token is ALWAYS rejected.
    3. If `session` already contains a `csrf_token`, require the matching token.
    4. Otherwise (stateless non-browser API client with no session cookie and same-origin/no Origin),
       accept `X-Requested-With: soc-dashboard` as a secondary check.
    """
    origin = req.headers.get("Origin", "")
    referer = req.headers.get("Referer", "")
    if origin and not _origin_matches_host(origin, req.host, trusted_hosts):
        return False, "Cross-origin request rejected."
    if not origin and referer and not _origin_matches_host(referer, req.host, trusted_hosts):
        return False, "Cross-origin referer rejected."

    provided_token = (
        req.headers.get("X-CSRF-Token")
        or (req.form.get("csrf_token") if req.form else None)
        or ""
    ).strip()
    expected_token = session_obj.get("csrf_token")

    if provided_token:
        if not expected_token or not isinstance(expected_token, str):
            return False, "Missing session CSRF token."
        if not hmac.compare_digest(provided_token.encode("utf-8"), expected_token.encode("utf-8")):
            return False, "Invalid CSRF token."
        return True, ""

    if expected_token:
        # Session cookie has an issued CSRF token — browser MUST present it!
        return False, "Missing CSRF token header."

    if req.headers.get("X-Requested-With") == "soc-dashboard":
        return True, ""

    return False, "Missing CSRF token or X-Requested-With header."


# ---------------------------------------------------------------------------
# Optional RBAC user parsing (DASHBOARD_USERS)
# ---------------------------------------------------------------------------

def parse_dashboard_users(raw: str) -> dict[str, dict[str, Any]]:
    """Parse DASHBOARD_USERS='alice:admin:scrypt:32768:8:1$...:*;bob:analyst:secret:1,2'.

    Format per semicolon-separated entry:
        username:role:password_or_hash[:allowed_site_ids_csv_or_*]
    Handles Werkzeug hashes (`scrypt:...` and `pbkdf2:...`) that contain colons inside the hash.
    """
    users: dict[str, dict[str, Any]] = {}
    for entry in (raw or "").split(";"):
        entry = entry.strip()
        if not entry:
            continue
        parts = entry.split(":", 2)
        if len(parts) < 3:
            logger.warning("Ignoring malformed DASHBOARD_USERS entry for %r", parts[0])
            continue
        username = parts[0].strip()
        role = parts[1].strip().lower()
        rest = parts[2].strip()
        # Extract optional trailing :site_ids_or_* while preserving colons inside scrypt:/pbkdf2: hashes
        if rest.startswith(("scrypt:", "pbkdf2:")):
            # Look for final colon after the last '$' (hash digest never contains ':')
            last_dollar = rest.rfind("$")
            last_colon = rest.rfind(":")
            if last_colon > last_dollar:
                secret_spec = rest[:last_colon].strip()
                sites_spec = rest[last_colon + 1:].strip()
            else:
                secret_spec = rest
                sites_spec = "*"
        elif ":" in rest:
            secret_spec, sites_spec = rest.rsplit(":", 1)
            secret_spec, sites_spec = secret_spec.strip(), sites_spec.strip()
        else:
            secret_spec, sites_spec = rest, "*"
        if not username or role not in ROLE_RANK or not secret_spec:
            logger.warning("Ignoring invalid DASHBOARD_USERS entry for %r", username)
            continue
        allowed_sites: frozenset[int] | None
        if not sites_spec or sites_spec == "*":
            allowed_sites = None
        else:
            sids: set[int] = set()
            for tok in sites_spec.split(","):
                tok = tok.strip()
                if tok.isdigit():
                    sids.add(int(tok))
            allowed_sites = frozenset(sids)
        users[username] = {
            "username": username,
            "role": role,
            "secret": secret_spec,
            "is_hash": secret_spec.startswith(("scrypt:", "pbkdf2:")),
            "sites": allowed_sites,
        }
    return users


def verify_user_password(user_rec: dict[str, Any], candidate_pw: str) -> bool:
    """Verify password safely (UTF-8 encoded constant-time compare or Werkzeug hash)."""
    if not isinstance(candidate_pw, str):
        return False
    if user_rec.get("is_hash"):
        try:
            return bool(check_password_hash(user_rec["secret"], candidate_pw))
        except Exception:
            return False
    return hmac.compare_digest(
        candidate_pw.encode("utf-8"),
        str(user_rec["secret"]).encode("utf-8"),
    )


def has_role(user_role: str | None, min_role: str) -> bool:
    if not user_role:
        return False
    return ROLE_RANK.get(user_role, 0) >= ROLE_RANK.get(min_role, 99)


def can_access_site(user_info: dict[str, Any] | None, site_id: int | None) -> bool:
    if not user_info:
        return True
    allowed = user_info.get("sites")
    if allowed is None:
        return True
    if site_id is None:
        return False
    return int(site_id) in allowed


# ---------------------------------------------------------------------------
# Model artifact integrity (SHA-256 manifest + atomic writes)
# ---------------------------------------------------------------------------

def compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def load_checksum_manifest(model_dir: Path) -> dict[str, str]:
    manifest_path = model_dir / CHECKSUMS_FILENAME
    if not manifest_path.exists():
        return {}
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {str(k): str(v).lower() for k, v in data.items() if isinstance(v, str)}
    except Exception as exc:
        logger.error("Failed reading model checksum manifest %s: %s", manifest_path, exc)
    return {}


def update_model_checksum(artifact_path: Path, model_dir: Path | None = None) -> str:
    """Atomically record SHA-256 for a newly trained model artifact in checksums.json."""
    target_dir = model_dir or artifact_path.parent
    manifest_path = target_dir / CHECKSUMS_FILENAME
    manifest = load_checksum_manifest(target_dir)
    digest = compute_sha256(artifact_path)
    manifest[artifact_path.name] = digest
    atomic_write_text(manifest_path, json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return digest


def verify_model_integrity(
    artifact_path: Path,
    model_dir: Path | None = None,
    allow_unverified: bool = False,
) -> tuple[bool, str]:
    """Verify SHA-256 of a model artifact against models/checksums.json before joblib.load().

    Note: A local SHA-256 manifest catches accidental corruption and unauthorized swaps ONLY
    when the manifest file itself is protected by OS write permissions (or signed externally).
    """
    if not artifact_path.exists():
        return False, f"Model artifact missing: {artifact_path.name}"
    target_dir = model_dir or artifact_path.parent
    manifest = load_checksum_manifest(target_dir)
    expected = manifest.get(artifact_path.name)
    if not expected:
        if allow_unverified:
            logger.warning("Loading unverified model artifact %s (ALLOW_UNVERIFIED_MODELS=true).", artifact_path.name)
            return True, "unverified-allowed"
        return False, (
            f"No trusted SHA-256 entry for {artifact_path.name} in {CHECKSUMS_FILENAME}. "
            "Re-run training or set ALLOW_UNVERIFIED_MODELS=true for local development."
        )
    actual = compute_sha256(artifact_path)
    if not hmac.compare_digest(actual.lower().encode("ascii"), expected.lower().encode("ascii")):
        return False, f"SHA-256 mismatch for {artifact_path.name} (expected {expected[:12]}..., got {actual[:12]}...)."
    return True, "verified"


def atomic_write_text(path: Path, content: str, encoding: str = "utf-8") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding=encoding) as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def atomic_joblib_dump(obj: Any, path: Path, compress: int = 3) -> None:
    import joblib

    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        joblib.dump(obj, tmp_path, compress=compress)
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
