"""IP intelligence: offline geo-location + reputation, with an optional AbuseIPDB lookup.

Offline sources (downloaded by `scripts/fetch_datasets.py --only intel`, compiled to data/intel/):
  * DB-IP Lite country (CC BY 4.0, "IP geolocation by DB-IP") -> country per IPv4 range
  * IPsum (count = number of independent blocklists naming the IP), FireHOL level1, Tor exit list

Lookups are in-memory (binary search) and cost microseconds, so they run on every request. Everything
degrades gracefully: with no data files, `lookup()` simply returns an "unknown" record.
AbuseIPDB (needs a free key in ABUSEIPDB_KEY) is only called when an analyst opens an IP, never per request.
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
from functools import lru_cache
from pathlib import Path
from typing import Any

import numpy as np

from src.config import settings

log = logging.getLogger("soc.intel")
_COUNTRIES_FILE = Path(__file__).parent / "data" / "countries.json"


class IpIntel:
    def __init__(self, base: Path | None = None) -> None:
        self.dir = base or settings.data_dir / "intel"
        self.countries: dict[str, dict[str, Any]] = {}
        self.starts = self.ends = self.codes = None
        self.ipsum: dict[str, int] = {}
        self.fh_starts: list[int] = []
        self.fh_ends: list[int] = []
        self.tor: set[str] = set()
        self._abuse_cache: dict[str, tuple[float, dict]] = {}
        self._abuse_calls: list[float] = []
        self._lock = threading.Lock()
        self._load()

    # ------------------------------------------------------------------ loading
    def _load(self) -> None:
        try:
            self.countries = json.loads(_COUNTRIES_FILE.read_text(encoding="utf-8"))
        except OSError:
            self.countries = {}
        geo = self.dir / "geo_v4.npz"
        if geo.exists():
            z = np.load(geo, allow_pickle=False)
            self.starts, self.ends, self.codes = z["starts"], z["ends"], z["codes"]
        for name, fn in (("ipsum_min2.tsv", self._load_ipsum), ("firehol_level1.netset", self._load_firehol), ("tor_exit.txt", self._load_tor)):
            f = self.dir / name
            if f.exists():
                try:
                    fn(f.read_text(encoding="utf-8", errors="replace").splitlines())
                except Exception as exc:  # corrupt feed must never stop the app
                    log.warning("could not load %s: %s", name, exc)
        log.info("IP intel: geo=%s ipsum=%d firehol=%d tor=%d", "yes" if self.starts is not None else "no",
                 len(self.ipsum), len(self.fh_starts), len(self.tor))

    def _load_ipsum(self, lines: list[str]) -> None:
        for ln in lines:
            ip, _, n = ln.partition("\t")
            if n.isdigit():
                self.ipsum[ip] = int(n)

    def _load_firehol(self, lines: list[str]) -> None:
        nets = []
        for ln in lines:
            try:
                n = ipaddress.ip_network(ln.strip(), strict=False)
            except ValueError:
                continue
            if n.version == 4:
                nets.append((int(n.network_address), int(n.broadcast_address)))
        nets.sort()
        self.fh_starts = [a for a, _ in nets]
        self.fh_ends = [b for _, b in nets]

    def _load_tor(self, lines: list[str]) -> None:
        self.tor = {ln.strip() for ln in lines if ln.strip()}

    @property
    def has_geo(self) -> bool:
        return self.starts is not None

    _DEMO = ("RU", "CN", "US", "BR", "IN", "DE", "NL", "VN", "KR", "TR")

    def _demo_geo(self, addr) -> str | None:
        if addr.version == 4 and addr.packed[:3] in (b"\xcb\x00\x71", b"\xc6\x33\x64", b"\xc0\x00\x02"):   # 203.0.113/24, 198.51.100/24, 192.0.2/24
            return self._DEMO[addr.packed[3] % len(self._DEMO)]
        return None

    # ------------------------------------------------------------------ lookup
    def lookup(self, ip: str | None) -> dict[str, Any]:
        return dict(self._lookup(ip))

    @lru_cache(maxsize=20000)
    def _lookup(self, ip: str | None) -> dict[str, Any]:
        out: dict[str, Any] = {"ip": ip, "country": None, "country_name": None, "lat": None, "lon": None,
                               "reputation": "unknown", "reasons": [], "listed_count": 0, "tor": False, "private": False}
        if not ip:
            return out
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return out
        demo = self._demo_geo(addr)
        if demo:                                   # RFC 5737 documentation ranges: can never be real hosts
            c = self.countries.get(demo, {})
            out.update(country=demo, country_name=c.get("name", demo), lat=c.get("lat"), lon=c.get("lon"), demo=True)
            out["reasons"].append("documentation address: country is demo data")
            return out
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
            out["private"] = True
            out["reasons"].append("private/reserved address")
            return out
        if addr.version == 4:
            n = int(addr)
            if self.starts is not None:
                i = int(np.searchsorted(self.starts, n, side="right")) - 1
                if i >= 0 and n <= int(self.ends[i]):
                    cc = str(self.codes[i]).upper()
                    c = self.countries.get(cc, {})
                    out.update(country=cc, country_name=c.get("name", cc), lat=c.get("lat"), lon=c.get("lon"))
            if self.fh_starts:
                j = bisect.bisect_right(self.fh_starts, n) - 1
                if j >= 0 and n <= self.fh_ends[j]:
                    out["reasons"].append("listed in FireHOL level1 (known attacker / hijacked range)")
                    out["firehol"] = True
        cnt = self.ipsum.get(ip, 0)
        if cnt:
            out["listed_count"] = cnt
            out["reasons"].append(f"named by {cnt} public blocklists (IPsum)")
        if ip in self.tor:
            out["tor"] = True
            out["reasons"].append("Tor exit node")
        if out.get("firehol") or cnt >= 5:
            out["reputation"] = "malicious"
        elif cnt >= 2 or out["tor"]:
            out["reputation"] = "suspicious"
        elif self.starts is not None or self.ipsum:
            out["reputation"] = "no reports"
        return out

    # ------------------------------------------------------------------ AbuseIPDB (optional, analyst-triggered)
    @property
    def abuseipdb_enabled(self) -> bool:
        return bool(os.environ.get("ABUSEIPDB_KEY"))

    def abuseipdb(self, ip: str) -> dict[str, Any] | None:
        key = os.environ.get("ABUSEIPDB_KEY")
        if not key:
            return None
        addr = ipaddress.ip_address(ip)          # raises for non-IPs: nothing else ever reaches the URL
        if addr.is_private or addr.is_loopback or addr.is_reserved:
            return None
        now = time.time()
        with self._lock:
            hit = self._abuse_cache.get(ip)
            if hit and now - hit[0] < 86400:
                return hit[1]
            self._abuse_calls = [t for t in self._abuse_calls if now - t < 86400]
            if len(self._abuse_calls) >= 900:     # stay below the free tier (1000/day)
                return {"error": "daily AbuseIPDB quota nearly used"}
            self._abuse_calls.append(now)
        req = urllib.request.Request(f"https://api.abuseipdb.com/api/v2/check?ipAddress={addr}&maxAgeInDays=90",
                                     headers={"Key": key, "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=4) as r:
                d = json.loads(r.read().decode("utf-8"))["data"]
            res = {"score": d.get("abuseConfidenceScore"), "reports": d.get("totalReports"), "isp": d.get("isp"),
                   "usage": d.get("usageType"), "last_reported": d.get("lastReportedAt")}
        except Exception as exc:
            log.warning("AbuseIPDB lookup failed: %s", type(exc).__name__)
            return {"error": "lookup failed"}
        with self._lock:
            self._abuse_cache[ip] = (now, res)
        return res


_INSTANCE: IpIntel | None = None
_ILOCK = threading.Lock()


def get_intel() -> IpIntel:
    global _INSTANCE
    with _ILOCK:
        if _INSTANCE is None:
            _INSTANCE = IpIntel()
        return _INSTANCE
