"""Stateful per-client behaviour detection over a bounded sliding window.

Request content alone cannot reveal brute force, floods or slow scans: those are properties of a
*stream* from one source. This engine keeps a bounded, in-memory window per (site, client IP) and
emits a finding (once per cooldown) when a threshold is crossed. Response status codes make
detection sharper when the feed supplies them (nginx logs / mirror-with-log), but are optional.
"""
from __future__ import annotations

import hashlib
import re
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from urllib.parse import unquote

from src.config import settings
from src.security import canonical_ip

WINDOW_S = 60
COOLDOWN_S = 300
MAX_TRACKED = 50_000
IDLE_TTL_S = 900
_MAX_REQS = 5000
_MAX_USERS = 2000
_MAX_IDS = 2000
_MAX_BOT_PATHS = 2000
_MAX_THREATS = 500

LOGIN_PATH = re.compile(
    r"(?:^|/)(?:wp-login\.php|xmlrpc\.php|login|signin|sign-in|log-in|auth|authenticate|"
    r"session|sessions|token|oauth/token|admin/login|user/login|account/login|"
    r"api/(?:v\d+/)?(?:login|auth|token))(?:/|$|\.)",
    re.I,
)
_MATRIX_PARAM_RE = re.compile(r";[^/]*")
_MULTI_SLASH_RE = re.compile(r"/{2,}")


def _normalize_path(path: str) -> str:
    if not path:
        return "/"
    decoded = unquote(path[:512])
    cleaned = _MATRIX_PARAM_RE.sub("", decoded)
    cleaned = _MULTI_SLASH_RE.sub("/", cleaned)
    return cleaned[:256]


def _hash_user(user: str) -> str:
    """Store a salted-free short digest of username so PII isn't held plaintext in memory."""
    return hashlib.sha256(user.strip().lower()[:128].encode("utf-8")).hexdigest()[:16]


@dataclass
class Finding:
    category: str
    severity: str
    risk: float          # 0-100
    title: str
    detail: str


@dataclass
class _IpState:
    reqs: deque = field(default_factory=lambda: deque(maxlen=_MAX_REQS))
    users: deque = field(default_factory=lambda: deque(maxlen=_MAX_USERS))
    ids: deque = field(default_factory=lambda: deque(maxlen=_MAX_IDS))
    bot_paths: deque = field(default_factory=lambda: deque(maxlen=_MAX_BOT_PATHS))
    last_alert: dict[str, float] = field(default_factory=dict)
    threat_ts: deque = field(default_factory=lambda: deque(maxlen=_MAX_THREATS))
    last_seen: float = 0.0


class BehaviorEngine:
    def __init__(self, max_tracked: int = MAX_TRACKED) -> None:
        self.max_tracked = max(100, int(max_tracked))
        self._state: "OrderedDict[tuple[str, str], _IpState]" = OrderedDict()
        self._lock = threading.Lock()
        self._last_sweep = time.time()

    def _sweep_idle(self, wall_now: float) -> None:
        if wall_now - self._last_sweep < 60.0 and len(self._state) < self.max_tracked:
            return
        self._last_sweep = wall_now
        cutoff = wall_now - IDLE_TTL_S
        stale = [k for k, st in self._state.items() if st.last_seen < cutoff]
        for k in stale:
            self._state.pop(k, None)

    @staticmethod
    def _prune_deque(dq: deque, cutoff: float) -> None:
        # Handle both in-order and slightly out-of-order log timestamps safely
        if not dq:
            return
        if dq[0][0] < cutoff and dq[-1][0] >= cutoff:
            # Fast path when ordered
            while dq and dq[0][0] < cutoff:
                dq.popleft()
        elif any(item[0] < cutoff for item in dq):
            kept = [item for item in dq if item[0] >= cutoff]
            dq.clear()
            dq.extend(kept)

    def observe(
        self,
        site: str,
        ip: str | None,
        method: str,
        path: str,
        status: int | None,
        flagged: bool,
        ts: float | None = None,
        user: str | None = None,
        id_key: tuple[str, str] | None = None,
        bot: bool = False,
    ) -> list[Finding]:
        if not ip:
            return []
        canon = canonical_ip(ip) or ip.strip()[:64]
        wall_now = time.time()
        raw_now = wall_now if ts is None else float(ts)
        # Prevent future timestamps from poisoning alert cooldowns and window eviction
        now = min(raw_now, wall_now + 5.0)
        norm_path = _normalize_path(path)
        key = (site, canon)

        with self._lock:
            self._sweep_idle(wall_now)
            st = self._state.get(key)
            if st is None:
                st = _IpState(last_seen=now)
                self._state[key] = st
                while len(self._state) > self.max_tracked:
                    self._state.popitem(last=False)
            else:
                self._state.move_to_end(key)
            st.last_seen = max(st.last_seen, now)

            is_login_post = method in ("POST", "PUT", "PATCH") and bool(LOGIN_PATH.search(norm_path))
            st.reqs.append((now, norm_path, status, is_login_post, flagged))
            if user and is_login_post:
                st.users.append((now, _hash_user(user)))
            if id_key:
                st.ids.append((now, str(id_key[0])[:128], str(id_key[1])[:64]))
            if bot:
                st.bot_paths.append((now, norm_path))
            if flagged:
                st.threat_ts.append((now,))

            self._prune_deque(st.users, now - 300)
            self._prune_deque(st.ids, now - WINDOW_S)
            self._prune_deque(st.bot_paths, now - WINDOW_S)
            self._prune_deque(st.reqs, now - WINDOW_S)
            self._prune_deque(st.threat_ts, now - 600)
            return self._evaluate(st, canon, now)

    def _cool(self, st: _IpState, kind: str, now: float) -> bool:
        last = st.last_alert.get(kind, 0.0)
        if now >= last and now - last < COOLDOWN_S:
            return False
        st.last_alert[kind] = now
        return True

    def _evaluate(self, st: _IpState, ip: str, now: float) -> list[Finding]:
        out: list[Finding] = []
        n = len(st.reqs)
        logins = [r for r in st.reqs if r[3]]
        if len(logins) >= settings.brute_force_per_min:
            fails = sum(1 for r in logins if r[2] in (401, 403, 422, 429))
            sev, risk = ("HIGH", 82.0) if len(logins) < 3 * settings.brute_force_per_min else ("CRITICAL", 92.0)
            if fails >= len(logins) * 0.6:
                risk = min(risk + 4, 99.0)
            if self._cool(st, "bf", now):
                status_note = f", {fails} rejected (401/403/422/429)" if fails > 0 else ""
                out.append(Finding(
                    "Brute Force", sev, risk,
                    f"Possible credential brute force from {ip}",
                    f"{len(logins)} login-style requests in {WINDOW_S}s{status_note}",
                ))
        if n >= settings.flood_per_min:
            sev, risk = ("HIGH", 78.0) if n < 3 * settings.flood_per_min else ("CRITICAL", 90.0)
            if self._cool(st, "flood", now):
                out.append(Finding(
                    "Request Flood", sev, risk,
                    f"High request rate from {ip}",
                    f"{n} requests in the last {WINDOW_S}s (threshold {settings.flood_per_min})",
                ))
        not_found = {r[1] for r in st.reqs if r[2] == 404}
        distinct = {r[1] for r in st.reqs}
        scan_by_status = len(not_found) >= settings.scan_distinct_404
        scan_by_paths = n >= 60 and len(distinct) / n > 0.85 and all(r[2] is None for r in st.reqs)
        if (scan_by_status or scan_by_paths) and self._cool(st, "scan", now):
            out.append(Finding(
                "Recon / Scanner", "MEDIUM", 62.0,
                f"Forced browsing / scanning from {ip}",
                f"{len(not_found) if scan_by_status else len(distinct)} distinct "
                f"{'404 paths' if scan_by_status else 'paths'} in {WINDOW_S}s",
            ))
        distinct_users = {u for _, u in st.users}
        if len(distinct_users) >= settings.stuffing_users and self._cool(st, "stuffing", now):
            out.append(Finding(
                "Credential Stuffing", "HIGH", 86.0,
                f"Credential stuffing pattern from {ip}",
                f"{len(distinct_users)} different usernames tried on login endpoints in 5 minutes "
                "(brute force hits one account many times; stuffing tries many accounts with leaked passwords).",
            ))
        by_tpl: dict[str, set[str]] = {}
        for _, tpl, i in st.ids:
            by_tpl.setdefault(tpl, set()).add(i)
        worst = max(by_tpl.items(), key=lambda kv: len(kv[1]), default=None)
        if worst and len(worst[1]) >= settings.enum_ids and self._cool(st, "enum", now):
            sev, risk = ("HIGH", 76.0) if len(worst[1]) < 4 * settings.enum_ids else ("CRITICAL", 88.0)
            out.append(Finding(
                "API Abuse", sev, risk,
                f"Object-ID enumeration from {ip}",
                f"{len(worst[1])} different IDs requested on {worst[0]} in {WINDOW_S}s: possible BOLA/IDOR data harvesting.",
            ))
        bot_distinct = {p for _, p in st.bot_paths}
        if len(bot_distinct) >= settings.scraper_paths and self._cool(st, "scraper", now):
            out.append(Finding(
                "Scraper / Bot", "MEDIUM", 55.0,
                f"Automated crawling from {ip}",
                f"{len(bot_distinct)} distinct paths in {WINDOW_S}s with an automation-style user agent.",
            ))
        if len(st.threat_ts) >= settings.repeat_offender_threats and self._cool(st, "repeat", now):
            out.append(Finding(
                "Repeat Offender", "HIGH", 80.0,
                f"{ip} triggered {len(st.threat_ts)} threat alerts in 10 minutes",
                "Persistent attacker: consider reviewing and blocking at the edge.",
            ))
        return out
