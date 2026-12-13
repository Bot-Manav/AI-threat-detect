"""Stateful per-client behaviour detection over a sliding window.

Request content alone cannot reveal brute force, floods or slow scans: those are properties of a
*stream* from one source. This engine keeps a bounded, in-memory window per (site, client IP) and
emits a finding (once per cooldown) when a threshold is crossed. Response status codes make
detection sharper when the feed supplies them (nginx logs / mirror-with-log), but are optional.
"""
from __future__ import annotations

import re
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field

from src.config import settings

WINDOW_S = 60
COOLDOWN_S = 300
MAX_TRACKED = 50_000
LOGIN_PATH = re.compile(r"(?:^|/)(?:wp-login\.php|xmlrpc\.php|login|signin|sign-in|log-in|auth|authenticate|session|sessions|token|oauth/token|admin/login|user/login|account/login|api/(?:v\d+/)?(?:login|auth|token))(?:/|$|\.)", re.I)


@dataclass
class Finding:
    category: str
    severity: str
    risk: float          # 0-100
    title: str
    detail: str


@dataclass
class _IpState:
    reqs: deque = field(default_factory=deque)          # (ts, path, status, is_login_post, flagged)
    last_alert: dict[str, float] = field(default_factory=dict)
    threat_ts: deque = field(default_factory=deque)


class BehaviorEngine:
    def __init__(self) -> None:
        self._state: "OrderedDict[tuple[str, str], _IpState]" = OrderedDict()
        self._lock = threading.Lock()

    def observe(self, site: str, ip: str | None, method: str, path: str, status: int | None,
                flagged: bool, ts: float | None = None) -> list[Finding]:
        if not ip:
            return []
        now = ts or time.time()
        key = (site, ip)
        with self._lock:
            st = self._state.get(key)
            if st is None:
                st = self._state[key] = _IpState()
                if len(self._state) > MAX_TRACKED:
                    self._state.popitem(last=False)
            else:
                self._state.move_to_end(key)
            is_login_post = method in ("POST", "PUT") and bool(LOGIN_PATH.search(path))
            st.reqs.append((now, path, status, is_login_post, flagged))
            cutoff = now - WINDOW_S
            while st.reqs and st.reqs[0][0] < cutoff:
                st.reqs.popleft()
            if flagged:
                st.threat_ts.append(now)
            while st.threat_ts and st.threat_ts[0] < now - 600:
                st.threat_ts.popleft()
            return self._evaluate(st, ip, now)

    def _cool(self, st: _IpState, kind: str, now: float) -> bool:
        last = st.last_alert.get(kind, 0.0)
        if now - last < COOLDOWN_S:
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
                risk += 4
            if self._cool(st, "bf", now):
                out.append(Finding("Brute Force", sev, risk, f"Possible credential brute force from {ip}",
                                   f"{len(logins)} login-style requests in {WINDOW_S}s" + (f", {fails} rejected (401/403)" if any(r[2] for r in logins) else "")))
        if n >= settings.flood_per_min:
            sev, risk = ("HIGH", 78.0) if n < 3 * settings.flood_per_min else ("CRITICAL", 90.0)
            if self._cool(st, "flood", now):
                out.append(Finding("Request Flood", sev, risk, f"High request rate from {ip}",
                                   f"{n} requests in the last {WINDOW_S}s (threshold {settings.flood_per_min})"))
        not_found = {r[1] for r in st.reqs if r[2] == 404}
        distinct = {r[1] for r in st.reqs}
        scan_by_status = len(not_found) >= settings.scan_distinct_404
        scan_by_paths = n >= 60 and len(distinct) / n > 0.85 and all(r[2] is None for r in st.reqs)
        if (scan_by_status or scan_by_paths) and self._cool(st, "scan", now):
            out.append(Finding("Recon / Scanner", "MEDIUM", 62.0, f"Forced browsing / scanning from {ip}",
                               f"{len(not_found) if scan_by_status else len(distinct)} distinct "
                               f"{'404 paths' if scan_by_status else 'paths'} in {WINDOW_S}s"))
        if len(st.threat_ts) >= 5 and self._cool(st, "repeat", now):
            out.append(Finding("Repeat Offender", "HIGH", 80.0, f"{ip} triggered {len(st.threat_ts)} threat alerts in 10 minutes",
                               "Persistent attacker: consider blocking at the edge."))
        return out
