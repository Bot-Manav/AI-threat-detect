"""HTTP event model, parameter extraction, log-line parsing and privacy redaction."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterator
from urllib.parse import parse_qsl, urlencode, urlsplit

from src.config import settings
from src.security import canonical_ip, parse_trusted_networks, resolve_client_ip

MAX_BODY_INSPECT = 64 * 1024
MAX_FIELD_STORE = 2048

# Headers whose *values* can carry attacks (Shellshock, Log4Shell, header injection)
INSPECT_HEADERS = (
    "user-agent", "referer", "x-forwarded-for", "x-forwarded-host", "x-real-ip", "x-api-version",
    "cookie", "accept", "accept-language", "accept-encoding", "origin", "content-type",
    "x-requested-with", "x-forwarded-proto", "authorization", "x-original-url", "x-rewrite-url",
    "client-ip", "true-client-ip", "forwarded", "via", "x-wap-profile", "referrer",
    "x-middleware-subrequest", "host", "upgrade", "http2-settings", "transfer-encoding", "te",
    "x-host", "x-forwarded-server", "x-forwarded-scheme", "x-http-host-override",
    "x-http-method-override", "x-method-override", "x-original-method", "destination",
    "soapaction", "x-rps-cat", "x-silock-transaction", "metadata-flavor", "metadata",
    "next-action", "x-custom-ip-authorization",
)

REDACT_HEADERS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token",
    "x-csrf-token", "x-xsrf-token", "x-access-token", "x-session-id", "x-sid", "x-user-id",
    "x-jwt", "x-id-token", "x-refresh-token", "x-secret", "x-signature",
    "referer", "referrer", "x-original-url", "x-rewrite-url", "forwarded",
}

SENSITIVE_PARAM = re.compile(
    r"(pass(word|wd)?|pwd|secret|token|jwt|bearer|auth|session|sid|csrf|xsrf|"
    r"api[_-]?key|reset[_-]?code|otp|pin|credential|card|cc[_-]?num|cvv|cvc|iban|ssn|"
    r"e[-_]?mail|phone|mobile|dob|refresh|private|nonce|salt|sig(nature)?|"
    r"(?:^|[_\-.])(?:code|key|mail|first_?name|last_?name|full_?name|address)(?:$|[_\-.]))",
    re.I,
)

# Value-based redaction for tokens/PII appearing inside arbitrary params or URLs
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b")
_BEARER_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/=]{12,}")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,120}\.[A-Za-z]{2,12}\b")
_SENSITIVE_QUERY_PAIR_RE = re.compile(
    r"([?&])([^=&\s]+)=([^&\s#]*)",
)

_METHOD_RE = re.compile(r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE|CONNECT|PROPFIND|[A-Z]{3,10})$")


def redact_value_text(value: str) -> str:
    """Mask JWTs, Bearer tokens, and email addresses appearing inside free-form text."""
    if not value:
        return value
    out = _JWT_RE.sub("[jwt-redacted]", value)
    out = _BEARER_RE.sub("Bearer [redacted]", out)
    out = _EMAIL_RE.sub("[email-redacted]", out)
    return out


def redact_path_for_storage(path: str, max_len: int = 500) -> str:
    if not path:
        return "/"
    return redact_value_text(path)[:max_len]


def redact_url_for_storage(path: str, query: str, keep_query_names: set[str] | None = None,
                           max_len: int = 1000) -> str:
    """Return a storage-safe URL with sensitive query parameters, JWTs, and emails redacted."""
    safe_path = redact_path_for_storage(path, max_len=min(500, max_len))
    if not query:
        return safe_path[:max_len]
    keep = keep_query_names or set()

    def _rep_pair(m: re.Match[str]) -> str:
        sep, k, v = m.group(1), m.group(2), m.group(3)
        if SENSITIVE_PARAM.search(k) and k not in keep:
            return f"{sep}{k}=[redacted]"
        return f"{sep}{k}={redact_value_text(v)}"

    rebuilt_q = _SENSITIVE_QUERY_PAIR_RE.sub(_rep_pair, "?" + query)
    return (safe_path + rebuilt_q)[:max_len]


@dataclass
class HttpEvent:
    method: str = "GET"
    path: str = "/"                    # raw (still percent-encoded), no query string
    query: str = ""                    # raw query string without '?'
    headers: dict[str, str] = field(default_factory=dict)   # lower-cased names
    body: str = ""
    client_ip: str | None = None
    host: str | None = None
    ts: float | None = None            # epoch seconds
    status: int | None = None          # response status if the feed supplies it
    bytes_out: int | None = None
    site: str | None = None
    proto: str = "HTTP/1.1"
    source: str = "api"

    @property
    def user_agent(self) -> str:
        return self.headers.get("user-agent", "")

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "").split(";")[0].strip().lower()

    @property
    def url(self) -> str:
        return self.path + ("?" + self.query if self.query else "")

    # ---- inspection targets -------------------------------------------------
    def query_params(self) -> list[tuple[str, str]]:
        return _safe_qsl(self.query)

    def body_params(self) -> list[tuple[str, str]]:
        body = self.body[:MAX_BODY_INSPECT]
        if not body:
            return []
        ctype = self.content_type
        if "json" in ctype or body.lstrip().startswith(("{", "[")):
            try:
                return list(_flatten_json(json.loads(body)))
            except (ValueError, RecursionError):
                pass
        if "multipart" in ctype:
            return _multipart_fields(body)
        if "x-www-form-urlencoded" in ctype or (("=" in body) and ("\n" not in body.strip()) and "<" not in body[:1]):
            return _safe_qsl(body)
        return [("body", body)]

    def inspection_targets(self) -> Iterator[tuple[str, str, str]]:
        """Yield (location, name, raw_value) for every attacker-controlled surface."""
        yield ("path", "", self.path)
        for k, v in self.query_params():
            yield ("query", k, v)
        for k, v in self.body_params():
            yield ("body", k, v)
        for name in INSPECT_HEADERS:
            val = self.headers.get(name)
            if val:
                yield ("header", name, val)

    def content_params(self) -> list[tuple[str, str, str]]:
        """Surfaces used by the ML model (no host/UA/cookie: avoids dataset artefacts)."""
        out: list[tuple[str, str, str]] = [("path", "", self.path)]
        out += [("query", k, v) for k, v in self.query_params()]
        out += [("body", k, v) for k, v in self.body_params()]
        return out


def _safe_qsl(s: str) -> list[tuple[str, str]]:
    if not s:
        return []
    try:
        return parse_qsl(s, keep_blank_values=True, encoding="latin-1", errors="replace", max_num_fields=200)
    except ValueError:
        # Exceeded max_num_fields: split defensively without dropping into an unredacted blob
        parts = s.split("&", 200)[:200]
        out: list[tuple[str, str]] = []
        for p in parts:
            k, sep, v = p.partition("=")
            out.append((k or "query_overflow", v if sep else ""))
        return out


def _flatten_json(node: Any, prefix: str = "", depth: int = 0) -> Iterator[tuple[str, str]]:
    if depth > 8:
        return
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _flatten_json(v, f"{prefix}.{k}" if prefix else str(k), depth + 1)
            # keys can carry NoSQL operators ($ne, $gt, $where)
            if isinstance(k, str) and k.startswith("$"):
                yield (f"{prefix}.{k}" if prefix else k, k)
    elif isinstance(node, list):
        for i, v in enumerate(node[:200]):
            yield from _flatten_json(v, f"{prefix}[{i}]", depth + 1)
    elif node is not None:
        yield (prefix or "json", str(node))


def _multipart_fields(body: str) -> list[tuple[str, str]]:
    fields: list[tuple[str, str]] = []
    for part in re.split(r"\r?\n--[^\r\n]+", "\n" + body):
        m = re.search(r'name="([^"]*)"(?:; filename="([^"]*)")?', part)
        if not m:
            continue
        value = part.split("\r\n\r\n", 1)[-1] if "\r\n\r\n" in part else part.split("\n\n", 1)[-1]
        fields.append((m.group(1), value.strip()))
        if m.group(2):
            fields.append(("filename", m.group(2)))
    return fields or [("body", body)]


# --------------------------------------------------------------------------- #
# Construction helpers
# --------------------------------------------------------------------------- #
def split_url(target: str) -> tuple[str, str, str | None]:
    """Split a request-target (relative or absolute) into (path, query, host)."""
    target = target.strip()
    host = None
    if "://" in target[:12]:
        sp = urlsplit(target)
        host = sp.netloc or None
        path = sp.path or "/"
        query = sp.query
        if sp.fragment:
            path = f"{path}#{sp.fragment}"
    else:
        path, _, query = target.partition("?")
        path = path or "/"
    return path, query, host


def _resolve_event_ip(peer_ip: str | None, headers: dict[str, str]) -> str | None:
    trusted = parse_trusted_networks(settings.trusted_proxies)
    if peer_ip:
        resolved = resolve_client_ip(peer_ip, headers, trusted, trust_hops=settings.trusted_proxy_hops)
        return canonical_ip(resolved) or str(peer_ip)[:64]
    # No peer IP given: never blindly trust spoofable X-Forwarded-For/X-Real-IP
    return None


def from_dict(d: dict[str, Any], source: str = "api") -> HttpEvent:
    """Build an event from the public JSON ingest schema (see docs/INTEGRATION.md)."""
    headers = {str(k).lower(): str(v) for k, v in (d.get("headers") or {}).items()}
    method = str(d.get("method") or "GET").upper()
    if not _METHOD_RE.match(method):
        method = "GET"
    if "url" in d or "uri" in d or "request_uri" in d:
        target = str(d.get("url") or d.get("uri") or d.get("request_uri"))
        path, query, host_from_url = split_url(target)
    else:
        path = str(d.get("path") or "/")
        query = str(d.get("query") or d.get("query_string") or "").lstrip("?")
        host_from_url = None
    ts = d.get("ts") or d.get("timestamp")
    if isinstance(ts, str):
        ts = _parse_ts(ts)
    body = d.get("body") or ""
    if not isinstance(body, str):
        body = json.dumps(body)
    raw_ip = d.get("client_ip") or d.get("ip") or d.get("remote_addr")
    if raw_ip is not None:
        raw_ip_s = str(raw_ip).strip()
        # Handle comma-separated XFF accidentally passed as client_ip only via trusted resolution
        ip = _resolve_event_ip(raw_ip_s, headers) if "," not in raw_ip_s else None
    else:
        ip = None
    return HttpEvent(
        method=method, path=path, query=query, headers=headers, body=body[:MAX_BODY_INSPECT],
        client_ip=ip,
        host=str(d.get("host") or host_from_url or headers.get("host") or "") or None,
        ts=float(ts) if ts else None,
        status=_to_int(d.get("status")), bytes_out=_to_int(d.get("bytes_out") or d.get("bytes")),
        site=d.get("site"), proto=str(d.get("protocol") or d.get("proto") or "HTTP/1.1"), source=source,
    )


def _to_int(v: Any) -> int | None:
    try:
        return int(v) if v not in (None, "", "-") else None
    except (TypeError, ValueError):
        return None


def _parse_ts(s: str) -> float | None:
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%d %H:%M:%S"):
        try:
            dt = datetime.strptime(s, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


# nginx / Apache "combined" (optionally with trailing X-Forwarded-For or request-time)
_COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Za-z]+) (?P<target>\S+)(?: (?P<proto>HTTP/[\d.]+))?" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-)'
    r'(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?'
    r'(?: "(?P<xff>[^"]*)")?'
)


def parse_log_line(line: str, source: str = "log") -> HttpEvent | None:
    """Parse one nginx/Apache combined-format line (or an nginx JSON log line)."""
    line = line.strip()
    if not line:
        return None
    if line.startswith("{"):
        try:
            return from_dict(_normalise_json_log(json.loads(line)), source=source)
        except ValueError:
            return None
    m = _COMBINED.match(line)
    if not m:
        return None
    path, query, _ = split_url(m.group("target"))
    headers: dict[str, str] = {}
    if m.group("ua") and m.group("ua") != "-":
        headers["user-agent"] = m.group("ua")
    if m.group("referer") and m.group("referer") != "-":
        headers["referer"] = m.group("referer")
    peer_ip = m.group("ip")
    xff = (m.group("xff") or "").strip()
    if xff and xff != "-":
        headers["x-forwarded-for"] = xff
    # Only trust forwarded headers when the TCP peer is in TRUSTED_PROXIES
    ip = _resolve_event_ip(peer_ip, headers)
    return HttpEvent(
        method=m.group("method").upper(), path=path, query=query, headers=headers,
        client_ip=ip, ts=_parse_ts(m.group("ts")), status=_to_int(m.group("status")),
        bytes_out=_to_int(m.group("bytes")), proto=m.group("proto") or "HTTP/1.1", source=source,
    )


def _normalise_json_log(d: dict[str, Any]) -> dict[str, Any]:
    """Map common nginx/Caddy/Traefik JSON log keys onto the ingest schema."""
    def pick(*keys: str) -> Any:
        for k in keys:
            if d.get(k) not in (None, ""):
                return d[k]
        return None
    req = d.get("request")
    method, target = pick("method", "request_method", "RequestMethod"), pick("uri", "request_uri", "RequestPath", "url")
    hdrs = dict(d.get("headers") or {})
    if isinstance(req, str) and " " in req:           # "GET /x HTTP/1.1"
        parts = req.split()
        method, target = method or parts[0], target or parts[1]
    elif isinstance(req, dict):                        # Caddy
        method = method or req.get("method")
        target = target or req.get("uri")
        hdrs = {k.lower(): (v[0] if isinstance(v, list) else v) for k, v in (req.get("headers") or {}).items()}
    if pick("http_user_agent", "user_agent"):
        hdrs["user-agent"] = pick("http_user_agent", "user_agent")
    if pick("http_referer", "referer"):
        hdrs["referer"] = pick("http_referer", "referer")
    xff = pick("http_x_forwarded_for")
    if xff:
        hdrs["x-forwarded-for"] = str(xff)
    # Prefer peer IP fields; strip port from Traefik ClientAddr; never blindly use XFF
    raw_peer = pick("remote_addr", "client_ip", "ClientAddr", "remote_ip")
    client_ip = canonical_ip(str(raw_peer)) if raw_peer else None
    return {
        "method": method, "url": target,
        "client_ip": client_ip,
        "status": pick("status", "DownstreamStatus"), "bytes": pick("body_bytes_sent", "bytes_sent", "size"),
        "ts": pick("time_iso8601", "time_local", "ts", "time", "@timestamp"),
        "headers": hdrs,
        "host": pick("host", "http_host", "RequestHost"),
    }


# --------------------------------------------------------------------------- #
# Privacy: what we persist
# --------------------------------------------------------------------------- #
def _mask_kv_fallback(raw: str) -> str:
    """Safely redact key=value pairs and PII tokens in an unparseable/overflow body."""
    if not raw:
        return ""
    masked = re.sub(
        r"(?i)((?:pass(?:word|wd)?|pwd|secret|token|jwt|api[_-]?key|session|sid|otp|cvv|email)\s*[\"']?\s*[:=]\s*[\"']?)([^&,\s\"'}]+)",
        r"\1[redacted]",
        raw,
    )
    return redact_value_text(masked)[:MAX_FIELD_STORE]


def redact_for_storage(
    ev: HttpEvent,
    keep_names: set[str] | None = None,
    keep_targets: set[tuple[str, str]] | None = None,
) -> dict[str, Any]:
    """Return a storage-safe view: secrets masked, sizes capped.

    Scoring always runs on the *raw* event (a SQLi payload in a ``password`` field is
    still SQLi). Only what we persist is masked. Use `keep_targets={(location, name)}`
    so a signature hit in a query param never unmasks an unrelated body field of the
    same name. Legacy `keep_names` is supported only as a fallback when `keep_targets` is None.
    """
    legacy_keep = keep_names or set()

    def _is_kept(loc: str, k: str) -> bool:
        if keep_targets is not None:
            return (loc, k) in keep_targets
        return k in legacy_keep

    def mask_params(loc: str, pairs: list[tuple[str, str]]) -> list[list[str]]:
        out = []
        for k, v in pairs[:60]:
            if k in ("body", "query") and len(pairs) == 1:
                out.append([k, _mask_kv_fallback(v)])
            elif SENSITIVE_PARAM.search(k) and not _is_kept(loc, k):
                out.append([k, "[redacted]"])
            else:
                out.append([k, redact_value_text(v)[:MAX_FIELD_STORE]])
        return out

    headers = {}
    for k, v in ev.headers.items():
        headers[k] = "[redacted]" if k in REDACT_HEADERS else redact_value_text(v)[:512]
    return {
        "method": ev.method,
        "path": redact_path_for_storage(ev.path, MAX_FIELD_STORE),
        "host": ev.host,
        "query_params": mask_params("query", ev.query_params()),
        "body_params": mask_params("body", ev.body_params()) if ev.body else [],
        "headers": headers,
        "status": ev.status,
        "bytes_out": ev.bytes_out,
        "body_bytes": len(ev.body),
    }
