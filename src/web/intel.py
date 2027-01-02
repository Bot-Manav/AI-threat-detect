"""IP intelligence: offline geo-location + reputation, with an optional AbuseIPDB lookup.

Offline sources (downloaded by `scripts/fetch_datasets.py --only intel`, compiled to data/intel/):
  * DB-IP Lite country (CC BY 4.0, "IP geolocation by DB-IP") -> country per IPv4 range
  * IPsum (count = number of independent blocklists naming the IP), FireHOL level1, Tor exit list

Lookups are in-memory (binary search over merged disjoint intervals) and cost microseconds, so they
run on every request. Everything degrades gracefully: with no data files, `lookup()` returns an
"unknown" record. AbuseIPDB (optional `ABUSEIPDB_KEY`) is only called when an analyst requests it.
Note: Country geolocation is approximate (VPN, Tor, CDN, proxy, and NAT egress IPs reflect the
provider's location, not necessarily the originating actor).
"""
from __future__ import annotations

import bisect
import ipaddress
import json
import logging
import os
import threading
import time
import urllib.request
from collections import OrderedDict
from functools import lru_cache
from pathlib import Path
from typing import Any

import numpy as np

from src.config import settings
from src.security import canonical_ip

log = logging.getLogger("soc.intel")

_MAX_ABUSE_CACHE = 5000
_ABUSE_TTL_S = 86400
_ABUSE_NEG_TTL_S = 300
_MAX_ABUSE_RESPONSE_BYTES = 64 * 1024


def _merge_intervals(intervals: list[tuple[int, int]]) -> tuple[list[int], list[int]]:
    """Merge overlapping/nested/adjacent [start, end] integer intervals into sorted disjoint lists."""
    if not intervals:
        return [], []
    intervals.sort()
    merged_starts = [intervals[0][0]]
    merged_ends = [intervals[0][1]]
    for s, e in intervals[1:]:
        if s <= merged_ends[-1] + 1:
            if e > merged_ends[-1]:
                merged_ends[-1] = e
        else:
            merged_starts.append(s)
            merged_ends.append(e)
    return merged_starts, merged_ends


class IpIntel:
    def __init__(self, base: Path | None = None) -> None:
        self.dir = base or settings.data_dir / "intel"
        self.countries: dict[str, dict[str, Any]] = {}
        self.starts = self.ends = self.codes = None
        self.ipsum: dict[str, int] = {}
        self.fh_starts: list[int] = []
        self.fh_ends: list[int] = []
        self.fh6_starts: list[int] = []
        self.fh6_ends: list[int] = []
        self.tor: set[str] = set()
        self.feed_meta: dict[str, dict[str, Any]] = {}
        self._abuse_cache: OrderedDict[str, tuple[float, float, dict[str, Any]]] = OrderedDict()
        self._abuse_calls: list[float] = []
        self._lock = threading.Lock()
        self._load()

    # ------------------------------------------------------------------ loading
    def _record_meta(self, name: str, path: Path, count: int) -> None:
        try:
            st = path.stat()
            self.feed_meta[name] = {
                "loaded": True,
                "entries": count,
                "updated_at": st.st_mtime,
                "age_days": round(max(0.0, (time.time() - st.st_mtime) / 86400.0), 1),
                "size_bytes": st.st_size,
            }
        except OSError:
            self.feed_meta[name] = {"loaded": False, "entries": 0}

    def _load(self) -> None:
        countries_path = self.dir / "countries.json"
        try:
            self.countries = json.loads(countries_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.countries = {}
        geo = self.dir / "geo_v4.npz"
        if geo.exists():
            try:
                with np.load(geo, allow_pickle=False) as z:
                    self.starts = np.array(z["starts"])
                    self.ends = np.array(z["ends"])
                    self.codes = np.array(z["codes"])
                self._record_meta("geo_v4", geo, int(len(self.starts)))
            except Exception as exc:
                log.warning("could not load %s: %s", geo.name, exc)
                self.starts = self.ends = self.codes = None
                self.feed_meta["geo_v4"] = {"loaded": False, "entries": 0, "error": type(exc).__name__}
        for name, fn in (
            ("ipsum_min2.tsv", self._load_ipsum),
            ("firehol_level1.netset", self._load_firehol),
            ("tor_exit.txt", self._load_tor),
        ):
            f = self.dir / name
            if f.exists():
                try:
                    cnt = fn(f.read_text(encoding="utf-8", errors="replace").splitlines())
                    self._record_meta(name, f, cnt)
                except Exception as exc:  # corrupt feed must never stop the app
                    log.warning("could not load %s: %s", name, exc)
                    self.feed_meta[name] = {"loaded": False, "entries": 0, "error": type(exc).__name__}
        log.info(
            "IP intel: geo=%s ipsum=%d firehol_v4=%d firehol_v6=%d tor=%d",
            "yes" if self.starts is not None else "no",
            len(self.ipsum), len(self.fh_starts), len(self.fh6_starts), len(self.tor),
        )

    def _load_ipsum(self, lines: list[str]) -> int:
        loaded = 0
        for ln in lines:
            raw_line = ln.strip()
            if not raw_line or raw_line.startswith("#"):
                continue
            ip, _, n = raw_line.partition("\t")
            if n.strip().isdigit():
                canon = canonical_ip(ip)
                if canon:
                    self.ipsum[canon] = int(n.strip())
                    loaded += 1
        return loaded

    def _load_firehol(self, lines: list[str]) -> int:
        v4_nets: list[tuple[int, int]] = []
        v6_nets: list[tuple[int, int]] = []
        for ln in lines:
            tok = ln.strip().split("#", 1)[0].strip()
            if not tok:
                continue
            try:
                n = ipaddress.ip_network(tok, strict=False)
            except ValueError:
                continue
            if n.version == 4:
                v4_nets.append((int(n.network_address), int(n.broadcast_address)))
            else:
                v6_nets.append((int(n.network_address), int(n.broadcast_address)))
        self.fh_starts, self.fh_ends = _merge_intervals(v4_nets)
        self.fh6_starts, self.fh6_ends = _merge_intervals(v6_nets)
        return len(self.fh_starts) + len(self.fh6_starts)

    def _load_tor(self, lines: list[str]) -> int:
        out: set[str] = set()
        for ln in lines:
            tok = ln.strip()
            if not tok or tok.startswith("#"):
                continue
            canon = canonical_ip(tok)
            if canon:
                out.add(canon)
        self.tor = out
        return len(out)

    @property
    def has_geo(self) -> bool:
        return self.starts is not None

    @property
    def has_reputation(self) -> bool:
        return bool(self.ipsum or self.fh_starts or self.fh6_starts or self.tor)

    def feed_status(self) -> dict[str, Any]:
        return {k: dict(v) for k, v in self.feed_meta.items()}

    _DEMO = ("RU", "CN", "US", "BR", "IN", "DE", "NL", "VN", "KR", "TR")

    def _demo_geo(self, addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
        if addr.version == 4 and addr.packed[:3] in (b"\xcb\x00\x71", b"\xc6\x33\x64", b"\xc0\x00\x02"):
            return self._DEMO[addr.packed[3] % len(self._DEMO)]
        return None

    # ------------------------------------------------------------------ lookup
    def lookup(self, ip: str | None) -> dict[str, Any]:
        """Return a fresh mutable copy of the cached intel record (safe across threads)."""
        canon = canonical_ip(ip) if ip else None
        cached = self._lookup(canon or (ip or ""))
        out = dict(cached)
        out["reasons"] = list(cached.get("reasons", ()))
        return out

    @lru_cache(maxsize=20000)
    def _lookup(self, ip: str) -> dict[str, Any]:
        out: dict[str, Any] = {
            "ip": ip or None,
            "country": None,
            "country_name": None,
            "lat": None,
            "lon": None,
            "geo_precision": "approximate-country",
            "reputation": "unknown",
            "reasons": (),
            "listed_count": 0,
            "tor": False,
            "private": False,
            "enrichment_only": True,
        }
        if not ip:
            return out
        reasons: list[str] = []
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return out
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        canon = addr.compressed
        out["ip"] = canon

        demo = self._demo_geo(addr)
        if demo:  # RFC 5737 documentation ranges: never real hosts
            c = self.countries.get(demo, {})
            out.update(
                country=demo,
                country_name=c.get("name", demo),
                lat=c.get("lat"),
                lon=c.get("lon"),
                demo=True,
                geo_precision="demo",
            )
            reasons.append("documentation address: country is demo data")
            out["reasons"] = tuple(reasons)
            return out
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_multicast:
            out["private"] = True
            reasons.append("private/reserved address")
            out["reasons"] = tuple(reasons)
            return out

        n = int(addr)
        if addr.version == 4:
            if self.starts is not None:
                i = int(np.searchsorted(self.starts, n, side="right")) - 1
                if i >= 0 and n <= int(self.ends[i]):
                    cc = str(self.codes[i]).upper()
                    c = self.countries.get(cc, {})
                    out.update(country=cc, country_name=c.get("name", cc), lat=c.get("lat"), lon=c.get("lon"))
            if self.fh_starts:
                j = bisect.bisect_right(self.fh_starts, n) - 1
                if j >= 0 and n <= self.fh_ends[j]:
                    reasons.append("listed in FireHOL level1 (known attacker / hijacked range)")
                    out["firehol"] = True
        else:
            if self.fh6_starts:
                j = bisect.bisect_right(self.fh6_starts, n) - 1
                if j >= 0 and n <= self.fh6_ends[j]:
                    reasons.append("listed in FireHOL level1 (known attacker / hijacked IPv6 range)")
                    out["firehol"] = True

        cnt = self.ipsum.get(canon, 0)
        if cnt:
            out["listed_count"] = cnt
            reasons.append(f"named by {cnt} public blocklists (IPsum)")
        if canon in self.tor:
            out["tor"] = True
            reasons.append("Tor exit node")

        if out.get("firehol") or cnt >= 5:
            out["reputation"] = "malicious"
        elif cnt >= 2 or out["tor"]:
            out["reputation"] = "suspicious"
        elif (addr.version == 4 and (self.ipsum or self.fh_starts)) or (addr.version == 6 and self.fh6_starts):
            out["reputation"] = "no reports"
        else:
            out["reputation"] = "unknown"
        out["reasons"] = tuple(reasons)
        return out

    # ------------------------------------------------------------------ AbuseIPDB (optional, analyst-triggered)
    @property
    def abuseipdb_enabled(self) -> bool:
        return bool(os.environ.get("ABUSEIPDB_KEY"))

    def _evict_abuse_cache(self, now: float) -> None:
        expired = [k for k, (ts, ttl, _) in self._abuse_cache.items() if now - ts >= ttl]
        for k in expired:
            self._abuse_cache.pop(k, None)
        while len(self._abuse_cache) >= _MAX_ABUSE_CACHE:
            self._abuse_cache.popitem(last=False)

    def abuseipdb(self, ip: str) -> dict[str, Any] | None:
        key = os.environ.get("ABUSEIPDB_KEY")
        if not key:
            return None
        canon = canonical_ip(ip)
        if not canon:
            return {"error": "invalid IP address"}
        addr = ipaddress.ip_address(canon)
        if addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_link_local:
            return None
        now = time.time()
        with self._lock:
            self._evict_abuse_cache(now)
            hit = self._abuse_cache.get(canon)
            if hit and now - hit[0] < hit[1]:
                self._abuse_cache.move_to_end(canon)
                return dict(hit[2])
            self._abuse_calls = [t for t in self._abuse_calls if now - t < _ABUSE_TTL_S]
            if len(self._abuse_calls) >= 900:  # stay below free tier (1000/day)
                return {"error": "daily AbuseIPDB quota nearly used"}
            call_ts = now
            self._abuse_calls.append(call_ts)
        req = urllib.request.Request(
            f"https://api.abuseipdb.com/api/v2/check?ipAddress={addr}&maxAgeInDays=90",
            headers={"Key": key, "Accept": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=4) as r:
                raw = r.read(_MAX_ABUSE_RESPONSE_BYTES + 1)
                if len(raw) > _MAX_ABUSE_RESPONSE_BYTES:
                    raise ValueError("AbuseIPDB response too large")
                d = json.loads(raw.decode("utf-8"))["data"]
            res = {
                "score": d.get("abuseConfidenceScore"),
                "reports": d.get("totalReports"),
                "isp": d.get("isp"),
                "usage": d.get("usageType"),
                "last_reported": d.get("lastReportedAt"),
            }
            ttl = _ABUSE_TTL_S
        except Exception as exc:
            log.warning("AbuseIPDB lookup failed: %s", type(exc).__name__)
            with self._lock:
                # Roll back quota slot on transient error and cache failure briefly to prevent thrashing
                if call_ts in self._abuse_calls:
                    self._abuse_calls.remove(call_ts)
                self._evict_abuse_cache(now)
                self._abuse_cache[canon] = (now, _ABUSE_NEG_TTL_S, {"error": "lookup failed"})
            return {"error": "lookup failed"}
        with self._lock:
            self._evict_abuse_cache(now)
            self._abuse_cache[canon] = (now, ttl, res)
        return dict(res)


_INSTANCE: IpIntel | None = None
_ILOCK = threading.Lock()


def get_intel() -> IpIntel:
    global _INSTANCE
    with _ILOCK:
        if _INSTANCE is None:
            _INSTANCE = IpIntel()
        return _INSTANCE
