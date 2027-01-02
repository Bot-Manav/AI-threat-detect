"""SQLite persistence layer for alert triage, history, and analytics."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from src.config import settings
from src.security import escape_like

VALID_STATUSES = ("open", "investigating", "resolved", "false_positive")

_DB_LOCK = threading.RLock()
_DEFAULT_DB: Path | None = None
_WAL_INITIALIZED: set[str] = set()
_BUSY_RETRIES = 4


def set_default_db(path: Path | None) -> None:
    """Point every storage helper (incl. website-traffic tables) at one database file."""
    global _DEFAULT_DB
    with _DB_LOCK:
        _DEFAULT_DB = path


def get_default_db() -> Path:
    with _DB_LOCK:
        return _DEFAULT_DB or settings.db_path


def _open_connection(db_path: Path | None = None) -> sqlite3.Connection:
    target = db_path or get_default_db()
    target.parent.mkdir(parents=True, exist_ok=True)
    key = str(target.resolve())
    conn = sqlite3.connect(str(target), timeout=15.0, isolation_level="DEFERRED")
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=15000;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    if key not in _WAL_INITIALIZED:
        with _DB_LOCK:
            if key not in _WAL_INITIALIZED:
                for attempt in range(_BUSY_RETRIES):
                    try:
                        conn.execute("PRAGMA journal_mode=WAL;")
                        _WAL_INITIALIZED.add(key)
                        break
                    except sqlite3.OperationalError as exc:
                        if "locked" not in str(exc).lower() or attempt == _BUSY_RETRIES - 1:
                            raise
                        time.sleep(0.05 * (attempt + 1))
    return conn


@contextmanager
def _connect(db_path: Path | None = None) -> Iterator[sqlite3.Connection]:
    """Open a SQLite connection, commit on success, rollback on error, and ALWAYS close."""
    conn = _open_connection(db_path)
    try:
        yield conn
        if conn.in_transaction:
            conn.commit()
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()


def run_with_retry(fn, retries: int = _BUSY_RETRIES):
    """Execute a SQLite write callable with bounded backoff on transient lock errors."""
    for attempt in range(retries):
        try:
            return fn()
        except sqlite3.OperationalError as exc:
            if "locked" not in str(exc).lower() and "busy" not in str(exc).lower():
                raise
            if attempt == retries - 1:
                raise
            time.sleep(0.05 * (2 ** attempt))


def init_db(db_path: Path | None = None) -> None:
    target = db_path or get_default_db()
    with _DB_LOCK:
        _WAL_INITIALIZED.discard(str(target.resolve()))
    with _connect(target) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                source TEXT NOT NULL,
                prediction INTEGER NOT NULL,
                risk_score REAL NOT NULL,
                severity TEXT NOT NULL,
                attack_category TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                latency_ms REAL NOT NULL,
                summary TEXT NOT NULL,
                protocol_type TEXT NOT NULL,
                service TEXT NOT NULL,
                flag TEXT NOT NULL,
                src_bytes REAL NOT NULL,
                dst_bytes REAL NOT NULL,
                payload_json TEXT NOT NULL,
                explanation_json TEXT NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_pred ON alerts(prediction)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_category ON alerts(attack_category)")


def save_alert(result: dict[str, Any], source: str = "manual", db_path: Path | None = None) -> int:
    now_iso = datetime.now(timezone.utc).isoformat()
    norm_in = result.get("normalized_input", {})
    status = "open" if result["prediction"] == 1 else "resolved"

    explanation_blob = {
        "summary": result.get("summary", ""),
        "top_factors": result.get("top_factors", []),
        "ioc_findings": result.get("ioc_findings", []),
        "mitigation": result.get("mitigation", []),
        "model_votes": result.get("model_votes", {}),
        "confidence": result.get("confidence", 0.0),
        "probability": result.get("probability", 0.0),
        "threshold": result.get("threshold", 0.5),
    }

    def _op() -> int:
        with _connect(db_path) as conn:
            cur = conn.execute(
                """
                INSERT INTO alerts (
                    created_at, source, prediction, risk_score, severity,
                    attack_category, status, latency_ms, summary,
                    protocol_type, service, flag, src_bytes, dst_bytes,
                    payload_json, explanation_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now_iso,
                    source,
                    int(result["prediction"]),
                    float(result["risk_score"]),
                    str(result["severity"]),
                    str(result["attack_category"]),
                    status,
                    float(result.get("latency_ms", 0.0)),
                    str(result.get("summary", "")),
                    str(norm_in.get("protocol_type", "tcp")),
                    str(norm_in.get("service", "http")),
                    str(norm_in.get("flag", "SF")),
                    float(norm_in.get("src_bytes", 0.0)),
                    float(norm_in.get("dst_bytes", 0.0)),
                    json.dumps(norm_in),
                    json.dumps(explanation_blob),
                ),
            )
            return int(cur.lastrowid)

    return run_with_retry(_op)


def save_batch_alerts(flows: list[dict[str, Any]], max_persist: int = 100, db_path: Path | None = None) -> int:
    """Persist prioritized threats (and top normal samples) from a batch CSV triage."""
    now_iso = datetime.now(timezone.utc).isoformat()
    to_save = flows[:max_persist]
    rows = []
    for flow in to_save:
        inp = flow["input"]
        pred = int(flow["prediction"])
        status = "open" if pred == 1 else "resolved"
        ioc_list = flow.get("ioc_findings") or [flow["ioc_summary"]]
        summary = f"Batch triage: {flow['attack_category']} ({flow['risk_score']}% risk) — {flow['ioc_summary']}"
        expl = {
            "summary": summary,
            "top_factors": [],
            "ioc_findings": list(ioc_list),
            "mitigation": [],
            "model_votes": {},
            "confidence": round(flow["probability"] if pred == 1 else 1.0 - flow["probability"], 4),
            "probability": flow["probability"],
        }
        rows.append((
            now_iso, "batch", pred, float(flow["risk_score"]), str(flow["severity"]),
            str(flow["attack_category"]), status, float(flow.get("latency_ms", 0.0)), summary,
            str(inp.get("protocol_type", "tcp")), str(inp.get("service", "http")),
            str(inp.get("flag", "SF")), float(inp.get("src_bytes", 0.0)),
            float(inp.get("dst_bytes", 0.0)), json.dumps(inp), json.dumps(expl),
        ))

    def _op() -> int:
        with _connect(db_path) as conn:
            conn.executemany(
                """
                INSERT INTO alerts (
                    created_at, source, prediction, risk_score, severity,
                    attack_category, status, latency_ms, summary,
                    protocol_type, service, flag, src_bytes, dst_bytes,
                    payload_json, explanation_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
            return len(rows)

    return run_with_retry(_op)


def _deserialize_row(row: sqlite3.Row) -> dict[str, Any]:
    item = dict(row)
    item["input"] = json.loads(item.pop("payload_json"))
    item["explanation"] = json.loads(item.pop("explanation_json"))
    return item


def list_alerts(
    severity: str | None = None,
    status: str | None = None,
    category: str | None = None,
    query: str | None = None,
    limit: int = 100,
    offset: int = 0,
    db_path: Path | None = None,
) -> tuple[list[dict[str, Any]], int]:
    clauses: list[str] = []
    params: list[Any] = []

    if severity and severity.upper() in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        clauses.append("severity = ?")
        params.append(severity.upper())
    if status and status.lower() in VALID_STATUSES:
        clauses.append("status = ?")
        params.append(status.lower())
    if category and category != "ALL":
        clauses.append("attack_category = ?")
        params.append(category)
    if query:
        trimmed = query.strip()[:100]
        if trimmed:
            like = f"%{escape_like(trimmed)}%"
            clauses.append(
                "(service LIKE ? ESCAPE '\\' OR protocol_type LIKE ? ESCAPE '\\' "
                "OR flag LIKE ? ESCAPE '\\' OR summary LIKE ? ESCAPE '\\')"
            )
            params.extend([like, like, like, like])

    safe_limit = max(1, min(int(limit), 500))
    safe_offset = max(0, int(offset))
    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""

    with _connect(db_path) as conn:
        total = int(conn.execute(f"SELECT COUNT(*) FROM alerts {where_sql}", params).fetchone()[0])
        rows = conn.execute(
            f"""
            SELECT * FROM alerts {where_sql}
            ORDER BY id DESC
            LIMIT ? OFFSET ?
            """,
            [*params, safe_limit, safe_offset],
        ).fetchall()

    return [_deserialize_row(r) for r in rows], total


def get_alert(alert_id: int, db_path: Path | None = None) -> dict[str, Any] | None:
    with _connect(db_path) as conn:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    return _deserialize_row(row) if row else None


def get_latest_alert(db_path: Path | None = None) -> dict[str, Any] | None:
    with _connect(db_path) as conn:
        row = conn.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 1").fetchone()
    return _deserialize_row(row) if row else None


def update_alert_status(alert_id: int, status: str, db_path: Path | None = None) -> bool:
    clean_status = status.strip().lower()
    if clean_status not in VALID_STATUSES:
        raise ValueError(f"Invalid status '{status}'. Must be one of {VALID_STATUSES}")

    def _op() -> bool:
        with _connect(db_path) as conn:
            cur = conn.execute("UPDATE alerts SET status = ? WHERE id = ?", (clean_status, alert_id))
            return cur.rowcount > 0

    return run_with_retry(_op)


def delete_alert(alert_id: int, db_path: Path | None = None) -> bool:
    def _op() -> bool:
        with _connect(db_path) as conn:
            cur = conn.execute("DELETE FROM alerts WHERE id = ?", (alert_id,))
            return cur.rowcount > 0

    return run_with_retry(_op)


def purge_old_alerts(days: int = 90, chunk_size: int = 5000, db_path: Path | None = None) -> int:
    """Delete flow alerts older than `days` in bounded chunks to avoid long write locks."""
    cutoff = (datetime.now(timezone.utc) - timedelta(days=max(1, int(days)))).isoformat()
    deleted_total = 0
    while True:
        def _op() -> int:
            with _connect(db_path) as conn:
                cur = conn.execute(
                    "DELETE FROM alerts WHERE id IN (SELECT id FROM alerts WHERE created_at < ? LIMIT ?)",
                    (cutoff, chunk_size),
                )
                return int(cur.rowcount)

        removed = run_with_retry(_op)
        deleted_total += removed
        if removed < chunk_size:
            break
    return deleted_total


def get_analytics_summary(db_path: Path | None = None) -> dict[str, Any]:
    with _connect(db_path) as conn:
        totals = conn.execute(
            """
            SELECT
                COUNT(*) AS total_events,
                COALESCE(SUM(CASE WHEN prediction = 1 THEN 1 ELSE 0 END), 0) AS total_threats,
                COALESCE(SUM(CASE WHEN status = 'open' AND prediction = 1 THEN 1 ELSE 0 END), 0) AS open_threats,
                COALESCE(AVG(risk_score), 0.0) AS avg_risk_score,
                COALESCE(AVG(NULLIF(latency_ms, 0)), 0.0) AS avg_latency_ms
            FROM alerts
            """
        ).fetchone()

        sev_rows = conn.execute(
            "SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity"
        ).fetchall()
        cat_rows = conn.execute(
            "SELECT attack_category, COUNT(*) AS cnt FROM alerts GROUP BY attack_category ORDER BY cnt DESC"
        ).fetchall()
        recent_rows = conn.execute(
            """
            SELECT id, created_at, risk_score, prediction, severity, attack_category, service
            FROM alerts
            ORDER BY id DESC
            LIMIT 30
            """
        ).fetchall()

    recent_chronological = [dict(r) for r in reversed(recent_rows)]
    severity_dist = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for r in sev_rows:
        severity_dist[r["severity"]] = int(r["cnt"])

    category_dist = {r["attack_category"]: int(r["cnt"]) for r in cat_rows}

    return {
        "total_events": int(totals["total_events"]),
        "total_threats": int(totals["total_threats"]),
        "open_threats": int(totals["open_threats"]),
        "avg_risk_score": round(float(totals["avg_risk_score"]), 2),
        "avg_latency_ms": round(float(totals["avg_latency_ms"]), 2),
        "severity_distribution": severity_dist,
        "category_distribution": category_dist,
        "timeline": recent_chronological,
    }
