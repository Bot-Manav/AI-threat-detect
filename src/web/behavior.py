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
    users: deque = field(default_factory=deque)         # (ts, username) on login-style POSTs, 5 min window
    ids: deque = field(default_factory=deque)           # (ts, path template, id) for ID-in-URL requests, 60 s window
    bot_paths: deque = field(default_factory=deque)     # (ts, path) from automation-like user agents, 60 s window
    last_alert: dict[str, float] = field(default_factory=dict)
    threat_ts: deque = field(default_factory=deque)


class BehaviorEngine:
    def __init__(self) -> None:
        self._state: "OrderedDict[tuple[str, str], _IpState]" = OrderedDict()
        self._lock = threading.Lock()

    def observe(self, site: str, ip: str | None, method: str, path: str, status: int | None,
                flagged: bool, ts: float | None = None, user: str | None = None,
                id_key: tuple[str, str] | None = None, bot: bool = False) -> list[Finding]:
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
            if user and is_login_post:
                st.users.append((now, user.lower()[:80]))
            if id_key:
                st.ids.append((now, id_key[0], id_key[1]))
            if bot:
                st.bot_paths.append((now, path))
            while st.users and st.users[0][0] < now - 300:
                st.users.popleft()
            for dq in (st.ids, st.bot_paths):
                while dq and dq[0][0] < now - WINDOW_S:
                    dq.popleft()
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
        distinct_users = {u for _, u in st.users}
        if len(distinct_users) >= settings.stuffing_users and self._cool(st, "stuffing", now):
            out.append(Finding("Credential Stuffing", "HIGH", 86.0, f"Credential stuffing pattern from {ip}",
                               f"{len(distinct_users)} different usernames tried on login endpoints in 5 minutes "
                               "(brute force hits one account many times; stuffing tries many accounts with leaked passwords)."))
        by_tpl: dict[str, set[str]] = {}
        for _, tpl, i in st.ids:
            by_tpl.setdefault(tpl, set()).add(i)
        worst = max(by_tpl.items(), key=lambda kv: len(kv[1]), default=None)
        if worst and len(worst[1]) >= settings.enum_ids and self._cool(st, "enum", now):
            sev, risk = ("HIGH", 76.0) if len(worst[1]) < 4 * settings.enum_ids else ("CRITICAL", 88.0)
            out.append(Finding("API Abuse", sev, risk, f"Object-ID enumeration from {ip}",
                               f"{len(worst[1])} different IDs requested on {worst[0]} in {WINDOW_S}s: possible BOLA/IDOR data harvesting."))
        if len({p for _, p in st.bot_paths}) >= settings.scraper_paths and self._cool(st, "scraper", now):
            out.append(Finding("Scraper / Bot", "MEDIUM", 55.0, f"Automated crawling from {ip}",
                               f"{len({p for _, p in st.bot_paths})} distinct paths in {WINDOW_S}s with an automation-style user agent."))
        if len(st.threat_ts) >= 5 and self._cool(st, "repeat", now):
            out.append(Finding("Repeat Offender", "HIGH", 80.0, f"{ip} triggered {len(st.threat_ts)} threat alerts in 10 minutes",
                               "Persistent attacker: consider blocking at the edge."))
        return out
