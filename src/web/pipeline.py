"""Out-of-band ingest pipeline: accept fast, score in batches, never slow the monitored site.

submit() only enqueues (microseconds) and sheds load when the queue is full instead of blocking the
caller. A single worker thread scores batches (vectorised ML), runs the behaviour engine, applies the
per-site threshold calibration and writes to SQLite in one transaction.
"""
from __future__ import annotations

import json
import re
import logging
import queue
import random
import threading
import time
from collections import defaultdict, deque
from typing import Any

import numpy as np

from src.config import settings
from src.web import storage_web as sw
from src.web.behavior import BehaviorEngine
from src.web.intel import get_intel
from src.web.notify import get_notifier
from src.web.detector import PLAYBOOKS, get_detector
from src.web.http_event import HttpEvent, redact_for_storage

log = logging.getLogger("pipeline")
BATCH = 256
RESERVOIR = 4000
_USER_FIELD = re.compile(r"^(?:user(?:name)?|email|login|uid|account|identifier|log|usr|handle)$", re.I)
_ID_SEG = re.compile(r"/(\d{1,12}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?=/|$)", re.I)
_ID_PARAM = re.compile(r"^(?:id|uid|user_?id|account_?id|order_?id|invoice_?id|doc(?:ument)?_?id|file_?id)$", re.I)
_BOT_UA = re.compile(r"scrapy|python-requests|python-urllib|aiohttp|go-http-client|curl/|wget/|libwww|httpclient|okhttp|java/\d|node-fetch|axios/|headlesschrome|phantomjs|selenium|puppeteer|playwright|mechanize|colly|httpx", re.I)


def _behaviour_hints(ev: HttpEvent) -> tuple[str | None, tuple[str, str] | None, bool]:
    """Cheap per-request facts the behaviour engine needs: login username, object-ID in URL, automation UA."""
    user = next((v for _, k, v in ev.inspection_targets() if k and _USER_FIELD.match(k) and v), None) if ev.method in ("POST", "PUT") else None
    id_key = None
    m = _ID_SEG.search(ev.path)
    if m:
        id_key = (_ID_SEG.sub("/{id}", ev.path), m.group(1))
    else:
        for k, v in ev.query_params():
            if _ID_PARAM.match(k) and v.isdigit():
                id_key = (ev.path + "?" + k + "={id}", v)
                break
    return user, id_key, bool(_BOT_UA.search(ev.headers.get("user-agent", "")))


class IngestPipeline:
    def __init__(self) -> None:
        self.q: "queue.Queue[tuple[dict[str, Any], HttpEvent]]" = queue.Queue(maxsize=settings.ingest_queue_size)
        self.behavior = BehaviorEngine()
        self.processed = 0
        self.dropped = 0
        self.errors = 0
        self.avg_ms = 0.0
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._baseline: dict[int, deque] = defaultdict(lambda: deque(maxlen=RESERVOIR))
        self._baseline_seen: dict[int, int] = defaultdict(int)
        self._cal: dict[int, int] = {}
        self._last_purge = 0.0

    # ---- lifecycle -------------------------------------------------------
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        sw.init_web_db()
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="ingest-worker", daemon=True)
        self._thread.start()

    def stop(self, drain: bool = True, timeout: float = 10.0) -> None:
        if drain:
            end = time.time() + timeout
            while not self.q.empty() and time.time() < end:
                time.sleep(0.05)
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)

    def stats(self) -> dict[str, Any]:
        return {"queue_depth": self.q.qsize(), "queue_capacity": self.q.maxsize, "processed": self.processed,
                "dropped": self.dropped, "errors": self.errors, "avg_score_ms": round(self.avg_ms, 3),
                "model": get_detector().version, "profile": get_detector().profile_name}

    # ---- producer side ---------------------------------------------------
    def submit(self, site: dict[str, Any], events: list[HttpEvent]) -> tuple[int, int]:
        ok = dropped = 0
        for ev in events:
            try:
                self.q.put_nowait((site, ev))
                ok += 1
            except queue.Full:
                dropped += 1
        self.dropped += dropped
        return ok, dropped

    # ---- worker ----------------------------------------------------------
    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                batch = [self.q.get(timeout=0.4)]
            except queue.Empty:
                continue
            while len(batch) < BATCH:
                try:
                    batch.append(self.q.get_nowait())
                except queue.Empty:
                    break
            try:
                self._process(batch)
            except Exception:  # noqa: BLE001 - one bad batch must not kill monitoring
                self.errors += len(batch)
                log.exception("batch failed")

    def process_sync(self, site: dict[str, Any], events: list[HttpEvent]) -> list[dict[str, Any]]:
        """Score + store immediately (used by tests and the 'send test' button)."""
        return self._process([(site, e) for e in events])

    def _process(self, batch: list[tuple[dict[str, Any], HttpEvent]]) -> list[dict[str, Any]]:
        t0 = time.perf_counter()
        det = get_detector()
        events = [e for _, e in batch]
        verdicts = det.analyze(events, [self._site_threshold(s) for s, _ in batch])
        rows: list[dict[str, Any]] = []
        minutes: dict[tuple[int, int], list[int]] = defaultdict(lambda: [0, 0, 0])
        now = time.time()
        low_cut = det.profile["low"] * 100
        for (site, ev), v in zip(batch, verdicts):
            sid = site["id"]
            ts = ev.ts if ev.ts and abs(now - ev.ts) < 7 * 86400 else now
            m = minutes[(sid, int(ts // 60))]
            m[0] += 1
            m[1] += int(v.is_threat)
            m[2] += int(v.severity in ("HIGH", "CRITICAL"))
            if v.sig_score == 0.0 and det.ready:
                self._baseline[sid].append(v.ml_prob)
                self._baseline_seen[sid] += 1
            keep = v.risk >= low_cut or random.random() < settings.store_benign_rate
            if keep:
                rows.append(self._row(site, ev, v, ts))
            user, id_key, bot = _behaviour_hints(ev)
            for f in self.behavior.observe(str(sid), ev.client_ip, ev.method, ev.path, ev.status, v.is_threat, ts,
                                           user=user, id_key=id_key, bot=bot):
                rows.append(self._behavior_row(site, ev, f, ts))
                m[1] += 1
                m[2] += int(f.severity in ("HIGH", "CRITICAL"))
        sw.insert_events(rows)
        names = {site["id"]: site["name"] for site, _ in batch}
        notifier = get_notifier()
        for r in rows:
            notifier.submit(r, names.get(r["site_id"], "site"), r.get("country"))
        sw.bump_minutes(minutes)
        sw.link_incidents()
        self._since_trim = getattr(self, "_since_trim", 0) + len(rows)
        if self._since_trim >= 2000:
            self._since_trim = 0
            sw.trim_benign(settings.max_benign_rows)
        self._maybe_calibrate(batch, det)
        self.processed += len(batch)
        ms = (time.perf_counter() - t0) * 1000 / max(len(batch), 1)
        self.avg_ms = ms if not self.avg_ms else 0.9 * self.avg_ms + 0.1 * ms
        if now - self._last_purge > 3600:
            self._last_purge = now
            try:
                sw.purge(settings.retention_days)
            except Exception:  # noqa: BLE001
                log.exception("purge failed")
        return rows

    @staticmethod
    def _site_threshold(site: dict[str, Any]) -> float | None:
        """None -> global threshold. During learning mode return >1 so ML cannot alert on an unseen site."""
        if site.get("ml_threshold"):
            return site["ml_threshold"]
        return 1.01 if settings.ml_learning_requests > 0 else None

    def _row(self, site: dict[str, Any], ev: HttpEvent, v, ts: float) -> dict[str, Any]:
        keep_names = {h["param"].replace("(name)", "") for h in v.hits if h.get("param")}
        ii = get_intel().lookup(ev.client_ip)
        return {"country": ii["country"], "rep": ii["reputation"], "ts": ts, "site_id": site["id"], "client_ip": ev.client_ip, "method": ev.method, "host": ev.host,
                "path": ev.path[:500], "url": ev.url[:1000], "risk": v.risk, "severity": v.severity, "is_threat": int(v.is_threat),
                "category": v.category, "ml_prob": v.ml_prob, "sig_score": v.sig_score, "kind": "request", "status_code": ev.status,
                "summary": v.summary, "owasp": v.owasp, "mitre": v.mitre, "hits_json": json.dumps(v.hits),
                "ngrams_json": json.dumps(v.ngrams), "request_json": json.dumps(redact_for_storage(ev, keep_names)), "source": ev.source}

    def _behavior_row(self, site: dict[str, Any], ev: HttpEvent, f, ts: float) -> dict[str, Any]:
        return {"ts": ts, "site_id": site["id"], "client_ip": ev.client_ip, "method": "-", "host": ev.host, "path": "(behaviour)",
                "url": f"{f.category} from {ev.client_ip}", "risk": f.risk, "severity": f.severity, "is_threat": 1, "category": f.category,
                "country": get_intel().lookup(ev.client_ip)["country"], "rep": get_intel().lookup(ev.client_ip)["reputation"],
                "ml_prob": 0.0, "sig_score": 0.0, "kind": "behavior", "status_code": None, "summary": f"{f.title}. {f.detail}",
                "owasp": {"Brute Force": "A07:2021 Identification and Authentication Failures", "Credential Stuffing": "A07:2021 Identification and Authentication Failures",
                          "API Abuse": "API1:2023 Broken Object Level Authorization"}.get(f.category, ""),
                "mitre": {"Brute Force": "T1110", "Request Flood": "T1499", "Recon / Scanner": "T1595", "Credential Stuffing": "T1110.004",
                          "API Abuse": "T1213", "Scraper / Bot": "T1595.002", "Repeat Offender": "T1595"}.get(f.category, ""),
                "hits_json": json.dumps([]), "ngrams_json": json.dumps([]),
                "request_json": json.dumps({"playbook": PLAYBOOKS.get(f.category, [])}), "source": "behavior"}

    def _maybe_calibrate(self, batch, det) -> None:
        """Per-site ML threshold = high quantile of that site's own signature-clean score distribution.
        Needs `ml_learning_requests` clean samples first (learning mode); then refreshed every 500 more."""
        need = max(settings.ml_learning_requests, 1)
        for sid in {s["id"] for s, _ in batch}:
            samples = self._baseline[sid]
            seen = self._baseline_seen[sid]
            if len(samples) < min(need, RESERVOIR) or (seen // 500) == self._cal.get(sid, -1) and sid in self._cal:
                continue
            self._cal[sid] = seen // 500
            thr = float(np.quantile(np.fromiter(samples, float), det.profile["thr_q"]))
            thr = round(min(0.985, max(thr, det.ml_threshold(None))), 4)
            sw.set_site_threshold(sid, thr, seen)
            for s, _ in batch:
                if s["id"] == sid:
                    s["ml_threshold"] = thr


_PIPELINE: IngestPipeline | None = None


def get_pipeline() -> IngestPipeline:
    global _PIPELINE
    if _PIPELINE is None:
        _PIPELINE = IngestPipeline()
    return _PIPELINE
