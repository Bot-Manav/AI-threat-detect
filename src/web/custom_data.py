"""Analyst-collected web training data persistence and background model retraining.

Stores analyst-submitted samples in `<data_dir>/web/analyst_custom/analyst_data.jsonl`
so they sit directly inside the repository's `data/web/` section without being truncated
by FWAF's 25k-line cap or overwritten when third-party corpora are re-fetched.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import logging
import re
import secrets
import threading
import time
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus

from src.config import settings
from src.security import atomic_write_text
from src.web.datasets import Labelled
from src.web.http_event import HttpEvent, parse_log_line, split_url

log = logging.getLogger("soc.custom_data")

CUSTOM_SUBDIR = Path("web") / "analyst_custom"
CUSTOM_FILENAME = "analyst_data.jsonl"

ALLOWED_METHODS = ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")
ALLOWED_FAMILIES = (
    "normal",
    "sqli",
    "xss",
    "path",
    "cmdi",
    "ssrf",
    "ssti",
    "nosql",
    "ldap",
    "xpath",
    "ssi",
    "crlf",
    "xxe",
    "anomalous",
    "other",
)
_FAMILY_SET = frozenset(ALLOWED_FAMILIES)
_METHOD_SET = frozenset(ALLOWED_METHODS)
_ENTRY_ID_RE = re.compile(r"^[0-9a-f]{12}$")

MAX_URL_LEN = 2000
MAX_BODY_LEN = 8192
MAX_HEADER_LEN = 512
MAX_NOTE_LEN = 300
MAX_BULK_LINES = 5000
MAX_UPLOAD_BYTES = 2 * 1024 * 1024
ALLOWED_UPLOAD_EXTS = frozenset({".txt", ".csv", ".jsonl", ".ndjson"})

_FILE_LOCK = threading.Lock()


def custom_data_path(data_dir: Path | None = None) -> Path:
    root = (data_dir or settings.data_dir).resolve()
    target = (root / CUSTOM_SUBDIR / CUSTOM_FILENAME).resolve()
    if root not in target.parents:
        raise ValueError("Resolved custom data path escapes DATA_DIR.")
    return target


def custom_data_display_path(data_dir: Path | None = None) -> str:
    p = custom_data_path(data_dir)
    try:
        return str(p.relative_to(settings.base_dir)).replace("\\", "/")
    except ValueError:
        return str(p).replace("\\", "/")


def _clean_text(value: Any, max_len: int, strip_newlines: bool = True) -> str:
    if value is None:
        return ""
    s = str(value).replace("\x00", "")
    if strip_newlines:
        s = s.replace("\r", " ").replace("\n", " ")
    return s.strip()[:max_len]


def _normalize_label(raw: Any) -> int:
    if isinstance(raw, bool):
        return 1 if raw else 0
    if isinstance(raw, (int, float)) and raw in (0, 1):
        return int(raw)
    s = str(raw if raw is not None else "").strip().lower()
    if s in {"1", "malicious", "attack", "anom", "anomalous", "threat", "bad", "true"}:
        return 1
    if s in {"0", "benign", "normal", "norm", "clean", "good", "false"}:
        return 0
    raise ValueError("Label must be malicious (1) or benign (0).")


def _normalize_family(raw: Any, label: int) -> str:
    if label == 0:
        return "normal"
    s = str(raw if raw is not None else "").strip().lower()
    aliases = {
        "path-traversal": "path",
        "path_traversal": "path",
        "pathtransversal": "path",
        "lfi": "path",
        "rce": "cmdi",
        "oscommanding": "cmdi",
        "sqlinjection": "sqli",
        "ldapinjection": "ldap",
        "xpathinjection": "xpath",
        "header_injection": "crlf",
        "norm": "normal",
        "anom": "anomalous",
        "malicious": "anomalous",
    }
    s = aliases.get(s, s)
    if not s or s == "normal":
        return "anomalous"
    if s not in _FAMILY_SET:
        raise ValueError(f"Unsupported attack family: {s!r}.")
    return s


def _entry_sig(method: str, url: str, body: str, label: int, family: str, user_agent: str) -> str:
    h = hashlib.sha256()
    h.update(f"{label}\x1f{family}\x1f{method}\x1f{url}\x1f{body}\x1f{user_agent}".encode("utf-8", "replace"))
    return h.hexdigest()[:24]


def validate_entry(raw: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("Entry must be a JSON object.")
    label = _normalize_label(raw.get("label"))
    family = _normalize_family(raw.get("family") or raw.get("attack_type"), label)

    method = _clean_text(raw.get("method") or "GET", 10).upper()
    if method not in _METHOD_SET:
        raise ValueError(f"Unsupported HTTP method: {method!r}.")

    raw_url = raw.get("url")
    if raw_url is None or str(raw_url).strip() == "":
        path = _clean_text(raw.get("path") or "", MAX_URL_LEN)
        query = _clean_text(raw.get("query") or "", MAX_URL_LEN).lstrip("?")
        if not path:
            raise ValueError("URL or path is required.")
        if not path.startswith(("/", "http://", "https://")):
            path = "/" + path
        url = f"{path}?{query}" if query else path
    else:
        url = _clean_text(raw_url, MAX_URL_LEN)
        if not url:
            raise ValueError("URL is required.")
        if not url.startswith(("/", "http://", "https://")):
            url = "/" + url

    body = _clean_text(raw.get("body") or "", MAX_BODY_LEN, strip_newlines=False)
    content_type = _clean_text(raw.get("content_type") or "", MAX_HEADER_LEN)
    user_agent = _clean_text(raw.get("user_agent") or "", MAX_HEADER_LEN)
    note = _clean_text(raw.get("note") or "", MAX_NOTE_LEN)
    added_by = _clean_text(raw.get("added_by") or "analyst", 80) or "analyst"

    if body and not content_type:
        content_type = "application/x-www-form-urlencoded"

    headers: dict[str, str] = {}
    if content_type:
        headers["content-type"] = content_type
    if user_agent:
        headers["user-agent"] = user_agent

    # Also validate URL splitting cleanly
    split_url(url)

    return {
        "id": secrets.token_hex(6),
        "ts": round(time.time(), 3),
        "label": label,
        "family": family,
        "method": method,
        "url": url,
        "body": body,
        "headers": headers,
        "note": note,
        "added_by": added_by,
        "sig": _entry_sig(method, url, body, label, family, user_agent),
    }


def _record_to_event(rec: dict[str, Any]) -> HttpEvent:
    path, query, host = split_url(rec.get("url") or "/")
    headers = dict(rec.get("headers") or {})
    return HttpEvent(
        method=rec.get("method", "GET"),
        path=path,
        query=query,
        headers=headers,
        body=rec.get("body", ""),
        host=host or headers.get("host"),
        ts=float(rec["ts"]) if rec.get("ts") else None,
        source="analyst_custom",
    )


def _read_all_unlocked(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    out: list[dict[str, Any]] = []
    for raw_ln in path.read_text(encoding="utf-8", errors="replace").splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        try:
            obj = json.loads(ln)
            if isinstance(obj, dict) and obj.get("url"):
                out.append(obj)
        except ValueError:
            continue
    return out


def _write_all_unlocked(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = "".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n" for r in rows)
    atomic_write_text(path, text)


def load_labelled_custom(data_dir: Path | None = None) -> list[Labelled]:
    """Load all analyst-collected samples as Labelled objects for training."""
    path = custom_data_path(data_dir)
    with _FILE_LOCK:
        rows = _read_all_unlocked(path)
    out: list[Labelled] = []
    for r in rows:
        try:
            lbl = 1 if int(r.get("label", 0)) == 1 else 0
            fam = str(r.get("family") or ("normal" if lbl == 0 else "anomalous"))
            out.append(Labelled(_record_to_event(r), lbl, fam, "analyst_custom"))
        except (TypeError, ValueError):
            continue
    return out


def add_entries(entries: list[dict[str, Any]], actor: str = "analyst",
                data_dir: Path | None = None) -> dict[str, Any]:
    """Validate, deduplicate, and atomically append entries to analyst_data.jsonl."""
    path = custom_data_path(data_dir)
    if not entries:
        raise ValueError("No valid entries provided.")
    if len(entries) > MAX_BULK_LINES:
        raise ValueError(f"Maximum {MAX_BULK_LINES} entries per submission.")
    normalized = [validate_entry({**e, "added_by": actor}) for e in entries]
    with _FILE_LOCK:
        existing = _read_all_unlocked(path)
        seen = {r.get("sig") for r in existing if r.get("sig")}
        added_rows: list[dict[str, Any]] = []
        duplicates = 0
        for row in normalized:
            if row["sig"] in seen:
                duplicates += 1
                continue
            seen.add(row["sig"])
            added_rows.append(row)
        if added_rows:
            _write_all_unlocked(path, existing + added_rows)
    return {
        "added": len(added_rows),
        "duplicates": duplicates,
        "entries": added_rows[:20],
        "path": custom_data_display_path(data_dir),
    }


def delete_entry(entry_id: str, data_dir: Path | None = None) -> bool:
    if not _ENTRY_ID_RE.match(entry_id or ""):
        raise ValueError("Invalid entry ID.")
    path = custom_data_path(data_dir)
    with _FILE_LOCK:
        rows = _read_all_unlocked(path)
        kept = [r for r in rows if r.get("id") != entry_id]
        if len(kept) == len(rows):
            return False
        _write_all_unlocked(path, kept)
    return True


def custom_stats(data_dir: Path | None = None, last_trained_at: str | None = None,
                 trained_custom_count: int | None = None) -> dict[str, Any]:
    path = custom_data_path(data_dir)
    with _FILE_LOCK:
        rows = _read_all_unlocked(path)
    mal = sum(1 for r in rows if int(r.get("label", 0)) == 1)
    ben = len(rows) - mal
    fam_counts = dict(Counter(str(r.get("family") or "other") for r in rows).most_common())
    latest_ts = max((float(r.get("ts") or 0) for r in rows), default=None)

    pending = 0
    if trained_custom_count is None:
        pending = len(rows)
    else:
        pending = max(0, len(rows) - int(trained_custom_count))
        if last_trained_at and pending == 0 and latest_ts:
            try:
                from datetime import datetime, timezone
                trained_ts = datetime.strptime(last_trained_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
                newer = sum(1 for r in rows if float(r.get("ts") or 0) > trained_ts)
                pending = max(pending, newer)
            except ValueError:
                pass

    return {
        "total": len(rows),
        "malicious": mal,
        "benign": ben,
        "by_family": fam_counts,
        "latest_ts": latest_ts,
        "pending_retrain": pending,
        "path": custom_data_display_path(data_dir),
    }


def list_entries(data_dir: Path | None = None, label: str | None = None, family: str | None = None,
                 q: str | None = None, limit: int = 200, offset: int = 0) -> dict[str, Any]:
    path = custom_data_path(data_dir)
    with _FILE_LOCK:
        rows = _read_all_unlocked(path)
    rows.reverse()  # newest first
    filtered: list[dict[str, Any]] = []
    q_low = (q or "").strip().lower()
    for r in rows:
        if label in ("0", "benign") and int(r.get("label", 0)) != 0:
            continue
        if label in ("1", "malicious") and int(r.get("label", 0)) != 1:
            continue
        if family and str(r.get("family") or "") != family:
            continue
        if q_low:
            hay = " ".join((
                str(r.get("url") or ""),
                str(r.get("body") or ""),
                str(r.get("family") or ""),
                str(r.get("note") or ""),
                str(r.get("method") or ""),
            )).lower()
            if q_low not in hay:
                continue
        filtered.append(r)
    safe_limit = max(1, min(int(limit), 500))
    safe_offset = max(0, int(offset))
    page = filtered[safe_offset:safe_offset + safe_limit]
    return {"entries": page, "total_filtered": len(filtered), "total": len(rows)}


def export_jsonl(data_dir: Path | None = None) -> str:
    path = custom_data_path(data_dir)
    with _FILE_LOCK:
        if not path.exists():
            return ""
        return path.read_text(encoding="utf-8", errors="replace")


def parse_bulk_text(text: str, default_label: int = 1, default_family: str = "anomalous",
                    default_method: str = "GET", default_note: str = "",
                    fmt: str = "auto") -> tuple[list[dict[str, Any]], int]:
    """Parse newline-separated URLs/queries, combined HTTP access logs, JSONL, or CSV rows.

    Returns (entries, skipped_count).
    """
    lbl = _normalize_label(default_label)
    fam = _normalize_family(default_family, lbl)
    method = _clean_text(default_method or "GET", 10).upper()
    if method not in _METHOD_SET:
        method = "GET"

    lines = text.splitlines()
    if len(lines) > MAX_BULK_LINES:
        raise ValueError(f"Bulk input exceeds {MAX_BULK_LINES} lines.")

    entries: list[dict[str, Any]] = []
    skipped = 0

    if fmt == "csv":
        reader = csv.DictReader(io.StringIO(text))
        for i, row in enumerate(reader):
            if i >= MAX_BULK_LINES:
                break
            try:
                raw_url = row.get("url") or row.get("uri") or row.get("path")
                if not raw_url:
                    payload = (row.get("payload") or "").strip()
                    if not payload:
                        skipped += 1
                        continue
                    raw_url = f"/param?p={quote_plus(payload[:600])}"
                row_lbl = _normalize_label(row["label"]) if row.get("label") not in (None, "") else lbl
                row_fam = _normalize_family(row.get("family") or row.get("attack_type") or fam, row_lbl)
                entries.append({
                    "label": row_lbl,
                    "family": row_fam,
                    "method": (row.get("method") or method).strip().upper(),
                    "url": raw_url,
                    "body": row.get("body") or "",
                    "user_agent": row.get("user_agent") or "",
                    "note": row.get("note") or default_note,
                })
            except ValueError:
                skipped += 1
        return entries, skipped

    for raw_ln in lines:
        ln = raw_ln.strip()
        if not ln or ln.startswith("#"):
            continue
        if ln.startswith("{") and fmt in ("auto", "jsonl"):
            try:
                obj = json.loads(ln)
                if not isinstance(obj, dict):
                    skipped += 1
                    continue
                entries.append({
                    "label": obj.get("label", lbl),
                    "family": obj.get("family") or obj.get("attack_type") or fam,
                    "method": obj.get("method") or method,
                    "url": obj.get("url") or obj.get("uri") or obj.get("path"),
                    "query": obj.get("query") or "",
                    "body": obj.get("body") or "",
                    "content_type": obj.get("content_type") or "",
                    "user_agent": obj.get("user_agent") or (obj.get("headers") or {}).get("user-agent", ""),
                    "note": obj.get("note") or default_note,
                })
                continue
            except ValueError:
                skipped += 1
                continue

        # Combined nginx/Apache access log line
        parsed = parse_log_line(ln, source="analyst_custom") if fmt in ("auto", "log") and '"' in ln else None
        if parsed is not None:
            url = parsed.path + (f"?{parsed.query}" if parsed.query else "")
            entries.append({
                "label": lbl,
                "family": fam,
                "method": parsed.method if parsed.method in _METHOD_SET else method,
                "url": url,
                "body": parsed.body or "",
                "user_agent": parsed.headers.get("user-agent", ""),
                "note": default_note,
            })
            continue

        # Plain FWAF-style URL / path / query line
        entries.append({
            "label": lbl,
            "family": fam,
            "method": method,
            "url": ln if ln.startswith(("/", "http://", "https://")) else "/" + ln,
            "note": default_note,
        })

    return entries, skipped


def score_entries(entries: list[dict[str, Any]], detector) -> list[dict[str, Any]]:
    """Run the active detector over stored analyst entries without persisting them as alerts."""
    if not entries:
        return []
    events = [_record_to_event(r) for r in entries]
    verdicts = detector.analyze(events, explain=False)
    scored: list[dict[str, Any]] = []
    for r, v in zip(entries, verdicts):
        scored.append({
            "id": r.get("id"),
            "risk": v.risk,
            "severity": v.severity,
            "is_threat": v.is_threat,
            "category": v.category,
            "ml_prob": v.ml_prob,
            "sig_score": v.sig_score,
            "summary": v.summary,
            "matches_label": bool(v.is_threat) == bool(int(r.get("label", 0)) == 1),
        })
    return scored


# ---------------------------------------------------------------------------
# Background single-flight model retraining manager
# ---------------------------------------------------------------------------

class RetrainManager:
    """Runs web model retraining in a background daemon thread and hot-reloads the detector."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._state = "idle"  # idle | running | succeeded | failed
        self._started_at: float | None = None
        self._finished_at: float | None = None
        self._elapsed_s: float | None = None
        self._error: str | None = None
        self._message: str = "Ready to re-train."
        self._triggered_by: str | None = None
        self._include_feedback: bool = True
        self._include_extra: bool = True
        self._result: dict[str, Any] | None = None

    def start(self, include_feedback: bool = True, include_extra: bool = True,
              actor: str = "analyst") -> tuple[bool, str]:
        with self._lock:
            if self._state == "running":
                return False, "A re-training job is already running."
            self._state = "running"
            self._started_at = time.time()
            self._finished_at = None
            self._elapsed_s = None
            self._error = None
            self._result = None
            self._triggered_by = actor
            self._include_feedback = bool(include_feedback)
            self._include_extra = bool(include_extra)
            self._message = "Loading datasets and analyst-collected samples…"

        t = threading.Thread(
            target=self._run_job,
            args=(bool(include_feedback), bool(include_extra), actor),
            name="soc-web-retrain",
            daemon=True,
        )
        t.start()
        return True, "Re-training started."

    def _run_job(self, include_feedback: bool, include_extra: bool, actor: str) -> None:
        from src.web import storage_web as sw
        from src.web import train_web
        from src.web.detector import get_detector, reset_detector

        t0 = time.time()
        try:
            sw.log_activity("retrain", f"{actor} started web model re-training", None)
            with self._lock:
                self._message = "Fitting vectorizer, text classifier, and LightGBM stacker…"
            meta = train_web.run(
                evaluate=False,
                use_feedback=include_feedback,
                include_extra=include_extra,
            )
            with self._lock:
                self._message = "Reloading live threat detector…"
            reset_detector()
            det = get_detector()
            elapsed = round(time.time() - t0, 2)
            custom_n = int((meta.get("sources") or {}).get("analyst_custom", 0))
            val = meta.get("validation_in_distribution") or {}
            summary = {
                "version": meta.get("version"),
                "trained_at": meta.get("trained_at"),
                "rows": meta.get("rows"),
                "sources": meta.get("sources"),
                "analyst_custom_rows": custom_n,
                "feedback_rows": int((meta.get("sources") or {}).get("feedback", 0)),
                "validation": val,
                "detector_ready": det.ready,
                "artifact_sha256": str(meta.get("artifact_sha256") or "")[:12],
            }
            with self._lock:
                self._state = "succeeded"
                self._finished_at = time.time()
                self._elapsed_s = elapsed
                self._result = summary
                self._message = (
                    f"Model v{summary['version']} re-trained on {summary['rows']:,} requests "
                    f"({custom_n:,} custom) in {elapsed:.1f}s and activated."
                )
            sw.log_activity(
                "retrain",
                f"Model re-trained ({summary['rows']:,} rows, {custom_n:,} custom, AUC {val.get('auc', '?')}) in {elapsed:.1f}s",
                None,
            )
        except Exception as exc:  # noqa: BLE001
            elapsed = round(time.time() - t0, 2)
            log.exception("Background web model re-training failed")
            err_msg = f"{type(exc).__name__}: {str(exc)[:240]}"
            with self._lock:
                self._state = "failed"
                self._finished_at = time.time()
                self._elapsed_s = elapsed
                self._error = err_msg
                self._message = f"Re-training failed after {elapsed:.1f}s."
            sw.log_activity("retrain", f"Model re-training failed: {type(exc).__name__}", None)

    def status(self) -> dict[str, Any]:
        with self._lock:
            now = time.time()
            running_for = round(now - self._started_at, 1) if self._state == "running" and self._started_at else None
            return {
                "state": self._state,
                "started_at": self._started_at,
                "finished_at": self._finished_at,
                "elapsed_s": self._elapsed_s if self._state != "running" else running_for,
                "error": self._error,
                "message": self._message,
                "triggered_by": self._triggered_by,
                "include_feedback": self._include_feedback,
                "include_extra": self._include_extra,
                "result": self._result,
            }


_RETRAIN_MANAGER: RetrainManager | None = None
_RM_LOCK = threading.Lock()


def get_retrain_manager() -> RetrainManager:
    global _RETRAIN_MANAGER
    if _RETRAIN_MANAGER is None:
        with _RM_LOCK:
            if _RETRAIN_MANAGER is None:
                _RETRAIN_MANAGER = RetrainManager()
    return _RETRAIN_MANAGER
