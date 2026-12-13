"""SQLite persistence layer for alert triage, history, and analytics."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.config import settings

VALID_STATUSES = ("open", "investigating", "resolved", "false_positive")


_DEFAULT_DB: Path | None = None


def set_default_db(path: Path | None) -> None:
    """Point every storage helper (incl. website-traffic tables) at one database file."""
    global _DEFAULT_DB
    _DEFAULT_DB = path


def _connect(db_path: Path | None = None) -> sqlite3.Connection:
    target = db_path or _DEFAULT_DB or settings.db_path
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_db(db_path: Path | None = None) -> None:
    with _connect(db_path) as conn:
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
        conn.commit()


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
        conn.commit()
        return int(cur.lastrowid)


def save_batch_alerts(flows: list[dict[str, Any]], max_persist: int = 100, db_path: Path | None = None) -> int:
    """Persist prioritized threats (and top normal samples) from a batch CSV triage."""
    now_iso = datetime.now(timezone.utc).isoformat()
    to_save = flows[:max_persist]
    rows = []
    for flow in to_save:
        inp = flow["input"]
        pred = int(flow["prediction"])
        status = "open" if pred == 1 else "resolved"
        summary = f"Batch triage: {flow['attack_category']} ({flow['risk_score']}% risk) — {flow['ioc_summary']}"
        expl = {
            "summary": summary,
            "top_factors": [],
            "ioc_findings": [flow["ioc_summary"]],
            "mitigation": [],
            "model_votes": {},
            "confidence": round(flow["probability"] if pred == 1 else 1.0 - flow["probability"], 4),
            "probability": flow["probability"],
        }
        rows.append((
            now_iso, "batch", pred, float(flow["risk_score"]), str(flow["severity"]),
            str(flow["attack_category"]), status, 0.0, summary,
            str(inp.get("protocol_type", "tcp")), str(inp.get("service", "http")),
            str(inp.get("flag", "SF")), float(inp.get("src_bytes", 0.0)),
            float(inp.get("dst_bytes", 0.0)), json.dumps(inp), json.dumps(expl),
        ))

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
        conn.commit()
    return len(rows)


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
        like = f"%{query.strip()}%"
        clauses.append("(service LIKE ? OR protocol_type LIKE ? OR flag LIKE ? OR summary LIKE ?)")
        params.extend([like, like, like, like])

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""

    with _connect(db_path) as conn:
        total = int(conn.execute(f"SELECT COUNT(*) FROM alerts {where_sql}", params).fetchone()[0])
        rows = conn.execute(
            f"""
            SELECT * FROM alerts {where_sql}
            ORDER BY id DESC
            LIMIT ? OFFSET ?
            """,
            [*params, limit, offset],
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
    with _connect(db_path) as conn:
        cur = conn.execute("UPDATE alerts SET status = ? WHERE id = ?", (clean_status, alert_id))
        conn.commit()
        return cur.rowcount > 0


def delete_alert(alert_id: int, db_path: Path | None = None) -> bool:
    with _connect(db_path) as conn:
        cur = conn.execute("DELETE FROM alerts WHERE id = ?", (alert_id,))
        conn.commit()
        return cur.rowcount > 0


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
