"""SQLite persistence for website traffic events, sites, blocklist and analyst feedback."""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from typing import Any

from src.config import settings
from src.security import escape_like
from src.storage import _connect, init_db, run_with_retry
from src.web.http_event import redact_value_text

EVENT_STATUSES = {"open", "investigating", "resolved", "false_positive"}
SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SCHEMA_VERSION = 4

_INCIDENT_LOCK = threading.Lock()


@contextmanager
def db():
    with _connect() as conn:
        yield conn


def init_web_db() -> None:
    init_db()
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS schema_meta (
            key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS sites (
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, domain TEXT NOT NULL,
            key_hash TEXT NOT NULL UNIQUE, key_prefix TEXT NOT NULL, created_at REAL NOT NULL,
            ml_threshold REAL, baseline_n INTEGER DEFAULT 0, active INTEGER DEFAULT 1);
        CREATE TABLE IF NOT EXISTS web_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, site_id INTEGER NOT NULL,
            client_ip TEXT, method TEXT, host TEXT, path TEXT, url TEXT,
            risk REAL, severity TEXT, is_threat INTEGER, category TEXT, ml_prob REAL, sig_score REAL,
            kind TEXT DEFAULT 'request', status_code INTEGER, summary TEXT, owasp TEXT, mitre TEXT,
            hits_json TEXT, ngrams_json TEXT, request_json TEXT, source TEXT,
            status TEXT DEFAULT 'open', note TEXT DEFAULT '', feedback TEXT, updated_at REAL);
        CREATE INDEX IF NOT EXISTS ix_we_ts ON web_events(ts);
        CREATE INDEX IF NOT EXISTS ix_we_site_ts ON web_events(site_id, ts);
        CREATE INDEX IF NOT EXISTS ix_we_site_threat_ts ON web_events(site_id, is_threat, ts);
        CREATE INDEX IF NOT EXISTS ix_we_ip ON web_events(client_ip);
        CREATE INDEX IF NOT EXISTS ix_we_threat ON web_events(is_threat, ts);
        CREATE INDEX IF NOT EXISTS ix_we_is_threat_id ON web_events(is_threat, id);
        CREATE TABLE IF NOT EXISTS web_minutes (
            site_id INTEGER NOT NULL, minute INTEGER NOT NULL, total INTEGER DEFAULT 0, flagged INTEGER DEFAULT 0,
            high INTEGER DEFAULT 0, behavior INTEGER DEFAULT 0, PRIMARY KEY (site_id, minute));
        CREATE TABLE IF NOT EXISTS blocklist (
            id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL, site_id INTEGER, reason TEXT,
            created_at REAL NOT NULL, expires_at REAL, active INTEGER DEFAULT 1);
        CREATE UNIQUE INDEX IF NOT EXISTS ux_block ON blocklist(ip, IFNULL(site_id, 0)) WHERE active = 1;
        CREATE TABLE IF NOT EXISTS activity (
            id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, kind TEXT NOT NULL, text TEXT NOT NULL,
            site_id INTEGER, ref_id INTEGER);
        CREATE INDEX IF NOT EXISTS ix_act_ts ON activity(ts);
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT, site_id INTEGER NOT NULL, client_ip TEXT NOT NULL, title TEXT, severity TEXT,
            status TEXT DEFAULT 'open', first_seen REAL NOT NULL, last_seen REAL NOT NULL, event_count INTEGER DEFAULT 0,
            max_risk REAL DEFAULT 0, categories_json TEXT DEFAULT '[]', note TEXT DEFAULT '', created_at REAL NOT NULL, updated_at REAL NOT NULL);
        CREATE INDEX IF NOT EXISTS ix_inc_status ON incidents(status, last_seen);
        CREATE INDEX IF NOT EXISTS ix_inc_ip ON incidents(site_id, client_ip, last_seen);
        """)
        cols = {r["name"] for r in c.execute("PRAGMA table_info(web_events)")}
        for col in ("country TEXT", "rep TEXT", "incident_id INTEGER"):
            if col.split()[0] not in cols:
                c.execute(f"ALTER TABLE web_events ADD COLUMN {col}")
        wm_cols = {r["name"] for r in c.execute("PRAGMA table_info(web_minutes)")}
        if "behavior" not in wm_cols:
            c.execute("ALTER TABLE web_minutes ADD COLUMN behavior INTEGER DEFAULT 0")
        c.execute("CREATE INDEX IF NOT EXISTS ix_we_country ON web_events(country, ts)")
        c.execute("CREATE INDEX IF NOT EXISTS ix_we_incident ON web_events(incident_id)")
        c.execute("CREATE INDEX IF NOT EXISTS ix_we_feedback ON web_events(feedback) WHERE feedback IS NOT NULL")
        c.execute(
            "CREATE INDEX IF NOT EXISTS ix_we_unlinked_threat ON web_events(id) "
            "WHERE incident_id IS NULL AND is_threat=1 AND client_ip IS NOT NULL"
        )
        c.execute(
            "INSERT INTO schema_meta(key, value, updated_at) VALUES ('web_schema_version', ?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            (str(SCHEMA_VERSION), time.time()),
        )


# ------------------------------------------------------------------ sites ---
def _hash(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def create_site(name: str, domain: str) -> tuple[dict[str, Any], str]:
    key = "sk_" + secrets.token_urlsafe(32)
    def _op():
        with db() as c:
            cur = c.execute(
                "INSERT INTO sites(name, domain, key_hash, key_prefix, created_at) VALUES (?,?,?,?,?)",
                (name.strip()[:80], domain.strip().lower()[:200], _hash(key), key[:9], time.time()),
            )
            return int(cur.lastrowid)
    sid = run_with_retry(_op)
    return get_site(sid), key  # plaintext key shown once, never stored


def get_site(site_id: int) -> dict[str, Any] | None:
    with db() as c:
        r = c.execute(
            "SELECT id,name,domain,key_prefix,created_at,ml_threshold,baseline_n,active FROM sites WHERE id=?",
            (site_id,),
        ).fetchone()
    return dict(r) if r else None


def site_for_key(key: str | None) -> dict[str, Any] | None:
    if not key:
        return None
    h = _hash(key)
    with db() as c:
        r = c.execute(
            "SELECT id,name,domain,key_hash,ml_threshold,baseline_n,active FROM sites WHERE key_hash=?",
            (h,),
        ).fetchone()
    if r and r["active"] and hmac.compare_digest(r["key_hash"], h):
        d = dict(r)
        d.pop("key_hash")
        return d
    return None


def list_sites() -> list[dict[str, Any]]:
    with db() as c:
        rows = c.execute("""SELECT s.id,s.name,s.domain,s.key_prefix,s.created_at,s.ml_threshold,s.baseline_n,s.active,
            (SELECT COUNT(*) FROM web_events e WHERE e.site_id=s.id AND e.is_threat=1) AS threats,
            (SELECT IFNULL(SUM(total),0) FROM web_minutes m WHERE m.site_id=s.id) AS requests,
            (SELECT MAX(ts) FROM web_events e WHERE e.site_id=s.id) AS last_seen
            FROM sites s ORDER BY s.id""").fetchall()
    return [dict(r) for r in rows]


def set_site_threshold(site_id: int, thr: float, n: int) -> None:
    def _op():
        with db() as c:
            c.execute("UPDATE sites SET ml_threshold=?, baseline_n=? WHERE id=?", (float(thr), int(n), int(site_id)))
    run_with_retry(_op)


def delete_site(site_id: int) -> None:
    def _op():
        with db() as c:
            c.execute("UPDATE sites SET active=0 WHERE id=?", (int(site_id),))
    run_with_retry(_op)


# ----------------------------------------------------------------- events ---
def insert_events(rows: list[dict[str, Any]]) -> None:
    if not rows:
        return
    def _op():
        with db() as c:
            c.executemany("""INSERT INTO web_events(ts,site_id,client_ip,method,host,path,url,risk,severity,is_threat,category,
                ml_prob,sig_score,kind,status_code,summary,owasp,mitre,hits_json,ngrams_json,request_json,source,updated_at,country,rep)
                VALUES (:ts,:site_id,:client_ip,:method,:host,:path,:url,:risk,:severity,:is_threat,:category,:ml_prob,:sig_score,
                :kind,:status_code,:summary,:owasp,:mitre,:hits_json,:ngrams_json,:request_json,:source,:ts,:country,:rep)""", rows)
    run_with_retry(_op)


def bump_minutes(counts: dict[tuple[int, int], list[int]]) -> None:
    if not counts:
        return
    def _op():
        with db() as c:
            for (sid, minute), vals in counts.items():
                tot, flg, high = vals[0], vals[1], vals[2]
                beh = vals[3] if len(vals) > 3 else 0
                c.execute("""INSERT INTO web_minutes(site_id,minute,total,flagged,high,behavior) VALUES (?,?,?,?,?,?)
                    ON CONFLICT(site_id,minute) DO UPDATE SET
                        total=total+excluded.total,
                        flagged=flagged+excluded.flagged,
                        high=high+excluded.high,
                        behavior=behavior+excluded.behavior""",
                          (sid, minute, tot, flg, high, beh))
    run_with_retry(_op)


def _row(r: sqlite3.Row, full: bool = False) -> dict[str, Any]:
    d = dict(r)
    for k in ("hits_json", "ngrams_json", "request_json"):
        if k in d:
            if full:
                d[k[:-5]] = json.loads(d[k] or "null")
            d.pop(k)
    return d


def list_events(
    site_id: int | None = None,
    since_id: int = 0,
    min_severity: str | None = None,
    category: str | None = None,
    threats_only: bool = False,
    status: str | None = None,
    ip: str | None = None,
    q: str | None = None,
    limit: int = 100,
    before_id: int | None = None,
    verdict: str | None = None,
    since_ts: float | None = None,
    kind: str | None = None,
    ascending: bool = False,
) -> list[dict[str, Any]]:
    where, args = ["1=1"], []
    if kind in ("request", "behavior"):
        where.append("kind=?"); args.append(kind)
    if since_ts:
        where.append("ts>?"); args.append(since_ts)
    if verdict == "flagged":
        where.append("(is_threat=1 OR feedback='fn')")
    elif verdict == "clean":
        where.append("is_threat=0 AND IFNULL(feedback,'')<>'fn'")
    elif verdict == "missed":
        where.append("feedback='fn'")
    elif verdict == "reviewed":
        where.append("feedback IS NOT NULL")
    if site_id:
        where.append("site_id=?"); args.append(site_id)
    if since_id:
        where.append("id>?"); args.append(max(0, int(since_id)))
    if before_id:
        where.append("id<?"); args.append(max(0, int(before_id)))
    if threats_only:
        where.append("is_threat=1")
    if min_severity in SEV_ORDER:
        names = [k for k, v in SEV_ORDER.items() if v >= SEV_ORDER[min_severity]]
        where.append(f"severity IN ({','.join('?' * len(names))})"); args += names
    if category:
        where.append("category=?"); args.append(category)
    if status in EVENT_STATUSES:
        where.append("status=?"); args.append(status)
    if ip:
        where.append("client_ip=?"); args.append(ip)
    if q:
        safe_q = escape_like(q.strip()[:100])
        if safe_q:
            where.append("(url LIKE ? ESCAPE '\\' OR summary LIKE ? ESCAPE '\\')")
            args += [f"%{safe_q}%"] * 2
    safe_limit = max(1, min(int(limit), 500))
    order = "ASC" if ascending else "DESC"
    with db() as c:
        rows = c.execute(
            f"SELECT * FROM web_events WHERE {' AND '.join(where)} ORDER BY id {order} LIMIT ?",
            (*args, safe_limit),
        ).fetchall()
    return [_row(r) for r in rows]


def get_event(event_id: int) -> dict[str, Any] | None:
    with db() as c:
        r = c.execute("SELECT * FROM web_events WHERE id=?", (event_id,)).fetchone()
    return _row(r, full=True) if r else None


def update_event(event_id: int, status: str | None = None, note: str | None = None, feedback: str | None = None) -> bool:
    sets, args = ["updated_at=?"], [time.time()]
    if status is not None and status != "":
        if status not in EVENT_STATUSES:
            raise ValueError("invalid status")
        sets.append("status=?"); args.append(status)
        if status == "false_positive":
            sets.append("feedback='fp'")
    if note is not None:
        if not isinstance(note, str):
            raise ValueError("note must be a string")
        sets.append("note=?"); args.append(note[:2000])
    if feedback is not None:
        if feedback not in ("tp", "fp", "fn", ""):
            raise ValueError("invalid feedback")
        sets.append("feedback=?"); args.append(feedback or None)
    def _op():
        with db() as c:
            cur = c.execute(f"UPDATE web_events SET {', '.join(sets)} WHERE id=?", (*args, event_id))
            return cur.rowcount > 0
    return run_with_retry(_op)


def mark_event(event_id: int, verdict: str, actor: str = "analyst") -> dict[str, Any] | None:
    """Analyst verdict on one request. `attack` on a clean request -> MISS ('fn')."""
    if verdict not in ("attack", "benign", "clear"):
        raise ValueError("verdict must be attack, benign or clear")
    with db() as c:
        r = c.execute("SELECT id,is_threat,site_id,client_ip,method,url FROM web_events WHERE id=?", (event_id,)).fetchone()
        if not r:
            return None
        flagged = bool(r["is_threat"])
        fb = None if verdict == "clear" else ("tp" if flagged else "fn") if verdict == "attack" else ("fp" if flagged else None)
        sets, args = ["feedback=?", "updated_at=?"], [fb, time.time()]
        if fb == "fp":
            sets.append("status='false_positive'")
        elif fb in ("tp", "fn"):
            sets.append("status=CASE WHEN status IN ('resolved','false_positive') THEN 'open' ELSE status END")
        c.execute(f"UPDATE web_events SET {', '.join(sets)} WHERE id=?", (*args, event_id))
    label = {
        "tp": "confirmed an attack the AI caught",
        "fp": "marked a flagged request as a false alarm",
        "fn": "marked a request as an attack the AI MISSED",
        None: "cleared the analyst mark on a request",
    }[fb]
    safe_url = redact_value_text((r["url"] or "")[:70])
    log_activity("mark", f"{actor} {label}: {r['method']} {safe_url}", r["site_id"], event_id)
    return {"id": event_id, "feedback": fb, "was_flagged": flagged}


def ai_stats(site_id: int | None = None) -> dict[str, Any]:
    sc, sa = ("AND site_id=?", [site_id]) if site_id else ("", [])
    with db() as c:
        r = c.execute(f"""SELECT SUM(feedback='tp') tp, SUM(feedback='fp') fp, SUM(feedback='fn') fn,
            SUM(feedback='fn' AND ts>=?) fn_24h, COUNT(*) total FROM web_events WHERE feedback IS NOT NULL {sc}""",
                      (time.time() - 86400, *sa)).fetchone()
    tp, fp, fn = (r["tp"] or 0), (r["fp"] or 0), (r["fn"] or 0)
    return {
        "caught": tp, "false_alarms": fp, "missed": fn, "missed_24h": r["fn_24h"] or 0, "reviewed": tp + fp + fn,
        "miss_rate": round(fn / (tp + fn), 3) if (tp + fn) else None,
        "precision": round(tp / (tp + fp), 3) if (tp + fp) else None,
    }


def log_activity(kind: str, text: str, site_id: int | None = None, ref_id: int | None = None) -> None:
    try:
        def _op():
            with db() as c:
                c.execute(
                    "INSERT INTO activity(ts,kind,text,site_id,ref_id) VALUES (?,?,?,?,?)",
                    (time.time(), kind[:40], redact_value_text(text)[:300], site_id, ref_id),
                )
                c.execute("DELETE FROM activity WHERE id NOT IN (SELECT id FROM activity ORDER BY id DESC LIMIT 500)")
        run_with_retry(_op)
    except sqlite3.Error:
        pass


def list_activity(limit: int = 12, allowed_sites: frozenset[int] | None = None) -> list[dict[str, Any]]:
    safe_limit = max(1, min(int(limit), 100))
    with db() as c:
        if allowed_sites is not None:
            if not allowed_sites:
                return []
            ph = ",".join("?" * len(allowed_sites))
            rows = c.execute(
                f"SELECT * FROM activity WHERE site_id IN ({ph}) ORDER BY id DESC LIMIT ?",
                (*sorted(allowed_sites), safe_limit),
            ).fetchall()
        else:
            rows = c.execute("SELECT * FROM activity ORDER BY id DESC LIMIT ?", (safe_limit,)).fetchall()
    return [dict(r) for r in rows]


def count_before(ts: float, site_id: int | None = None) -> dict[str, int]:
    sc, sa = ("AND site_id=?", [site_id]) if site_id else ("", [])
    with db() as c:
        r = c.execute(f"SELECT COUNT(*) n, SUM(is_threat=1) flagged FROM web_events WHERE ts<=? {sc}", (ts, *sa)).fetchone()
    return {"requests": r["n"] or 0, "flagged": r["flagged"] or 0}


def trim_benign(cap: int, chunk_size: int = 2000) -> int:
    """Keep storage bounded: drop oldest clean unreviewed requests in chunks to limit lock duration."""
    total_deleted = 0
    with db() as c:
        n = c.execute("SELECT COUNT(*) FROM web_events WHERE is_threat=0").fetchone()[0]
        if n <= cap:
            return 0
        cut = c.execute("SELECT id FROM web_events WHERE is_threat=0 ORDER BY id DESC LIMIT 1 OFFSET ?", (cap,)).fetchone()
        if not cut:
            return 0
        cut_id = int(cut[0])
    while True:
        def _op() -> int:
            with db() as c:
                return int(c.execute(
                    "DELETE FROM web_events WHERE id IN ("
                    "SELECT id FROM web_events WHERE is_threat=0 AND feedback IS NULL AND kind='request' AND id<=? LIMIT ?)",
                    (cut_id, chunk_size),
                ).rowcount)
        removed = run_with_retry(_op)
        total_deleted += removed
        if removed < chunk_size:
            break
    return total_deleted


def bulk_update_ip(ip: str, status: str, site_id: int | None = None) -> int:
    def _op():
        with db() as c:
            if site_id is not None:
                return c.execute(
                    "UPDATE web_events SET status=?, updated_at=? WHERE client_ip=? AND site_id=? AND is_threat=1 AND status='open'",
                    (status, time.time(), ip, int(site_id)),
                ).rowcount
            return c.execute(
                "UPDATE web_events SET status=?, updated_at=? WHERE client_ip=? AND is_threat=1 AND status='open'",
                (status, time.time(), ip),
            ).rowcount
    return run_with_retry(_op)


# --------------------------------------------------------------- overview ---
def overview(site_id: int | None = None, minutes: int = 60, since_ts: float | None = None) -> dict[str, Any]:
    now = time.time()
    since_min = int(now // 60) - minutes
    if since_ts:
        since_min = max(since_min, int(since_ts // 60) + 1)
    sc, sa = ("AND site_id=?", [site_id]) if site_id else ("", [])
    with db() as c:
        mins = c.execute(
            f"SELECT minute,SUM(total) t,SUM(flagged) f,SUM(high) h,SUM(IFNULL(behavior,0)) b "
            f"FROM web_minutes WHERE minute>=? {sc} GROUP BY minute ORDER BY minute",
            (since_min, *sa),
        ).fetchall()
        day = max(now - 86400, since_ts or 0)
        k = c.execute(f"""SELECT COUNT(*) FILTER (WHERE is_threat=1) threats,
            COUNT(*) FILTER (WHERE is_threat=1 AND severity IN ('HIGH','CRITICAL')) high,
            COUNT(*) FILTER (WHERE is_threat=1 AND status='open') open_threats,
            COUNT(DISTINCT CASE WHEN is_threat=1 THEN client_ip END) attackers
            FROM web_events WHERE ts>=? {sc}""", (day, *sa)).fetchone()
        reqs24 = c.execute(
            f"SELECT IFNULL(SUM(total),0) FROM web_minutes WHERE minute>=? {sc}",
            (int(day // 60) + (1 if since_ts else 0), *sa),
        ).fetchone()[0]
        cats = c.execute(
            f"SELECT category,COUNT(*) n FROM web_events WHERE is_threat=1 AND ts>=? {sc} GROUP BY category ORDER BY n DESC LIMIT 12",
            (day, *sa),
        ).fetchall()
        paths = c.execute(
            f"SELECT path,COUNT(*) n FROM web_events WHERE is_threat=1 AND ts>=? AND kind='request' {sc} GROUP BY path ORDER BY n DESC LIMIT 8",
            (day, *sa),
        ).fetchall()
        sev = c.execute(
            f"SELECT severity,COUNT(*) n FROM web_events WHERE is_threat=1 AND ts>=? {sc} GROUP BY severity",
            (day, *sa),
        ).fetchall()
        # Bug #8 fix: filter blocked_ips by BOTH expires_at AND site_id
        if site_id is not None:
            blocked = c.execute(
                "SELECT COUNT(*) FROM blocklist WHERE active=1 AND (expires_at IS NULL OR expires_at>?) "
                "AND (site_id IS NULL OR site_id=?)",
                (now, int(site_id)),
            ).fetchone()[0]
        else:
            blocked = c.execute(
                "SELECT COUNT(*) FROM blocklist WHERE active=1 AND (expires_at IS NULL OR expires_at>?)",
                (now,),
            ).fetchone()[0]
        orig = c.execute(
            f"""SELECT country, COUNT(*) threats, COUNT(DISTINCT client_ip) ips,
            SUM(severity IN ('HIGH','CRITICAL')) high, MAX(ts) last_ts
            FROM web_events WHERE is_threat=1 AND country IS NOT NULL AND ts>=? {sc}
            GROUP BY country ORDER BY threats DESC LIMIT 40""",
            (day, *sa),
        ).fetchall()
    by_min = {r["minute"]: r for r in mins}
    series = []
    for m in range(since_min, int(now // 60) + 1):
        r = by_min.get(m)
        series.append({
            "t": m * 60,
            "total": r["t"] if r else 0,
            "flagged": r["f"] if r else 0,
            "high": r["h"] if r else 0,
            "behavior": r["b"] if r else 0,
        })
    last5 = sum(s["total"] for s in series[-5:]) / 5
    return {
        "kpi": {
            "requests_24h": reqs24, "threats_24h": k["threats"], "high_24h": k["high"],
            "open_threats": k["open_threats"], "attackers_24h": k["attackers"],
            "rpm": round(last5, 1), "blocked_ips": blocked,
        },
        "series": series, "categories": [dict(r) for r in cats], "top_paths": [dict(r) for r in paths],
        "severity": {r["severity"]: r["n"] for r in sev}, "origins": [dict(r) for r in orig],
    }


def attackers(site_id: int | None = None, hours: int = 24, limit: int = 50) -> list[dict[str, Any]]:
    now = time.time()
    sc, sa = ("AND site_id=?", [site_id]) if site_id else ("", [])
    safe_limit = max(1, min(int(limit), 500))
    with db() as c:
        rows = c.execute(f"""SELECT client_ip ip, COUNT(*) events, MAX(risk) max_risk, MIN(ts) first_seen, MAX(ts) last_seen,
            GROUP_CONCAT(DISTINCT category) cats, SUM(severity IN ('HIGH','CRITICAL')) high,
            SUM(status='open') open_n, COUNT(DISTINCT path) paths
            FROM web_events WHERE is_threat=1 AND client_ip IS NOT NULL AND ts>=? {sc}
            GROUP BY client_ip ORDER BY high DESC, events DESC LIMIT ?""",
                         (now - hours * 3600, *sa, safe_limit)).fetchall()
        if site_id is not None:
            blocked = {
                r["ip"] for r in c.execute(
                    "SELECT ip FROM blocklist WHERE active=1 AND (expires_at IS NULL OR expires_at>?) "
                    "AND (site_id IS NULL OR site_id=?)",
                    (now, int(site_id)),
                )
            }
        else:
            blocked = {
                r["ip"] for r in c.execute(
                    "SELECT ip FROM blocklist WHERE active=1 AND (expires_at IS NULL OR expires_at>?)",
                    (now,),
                )
            }
    out = []
    for r in rows:
        d = dict(r)
        d["blocked"] = d["ip"] in blocked
        d["cats"] = (d["cats"] or "").split(",")
        out.append(d)
    return out


# -------------------------------------------------------------- blocklist ---
class BlockError(ValueError):
    pass


def validate_blockable(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError as exc:
        raise BlockError("Not a valid IP address") from exc
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if addr.is_loopback or addr.is_private or addr.is_link_local or addr.is_multicast or addr.is_reserved or addr.is_unspecified:
        raise BlockError("Refusing to block a private/loopback/reserved address (likely your own proxy or office). "
                         "If this is a proxy, fix client-IP forwarding (X-Real-IP / X-Forwarded-For) instead.")
    for allow_entry in settings.allowlist_ips:
        try:
            net = ipaddress.ip_network(allow_entry, strict=False)
            if addr in net:
                raise BlockError(f"Address {addr} is in BLOCK_ALLOWLIST and cannot be blocked.")
        except ValueError:
            continue
    return addr.compressed


def add_block(ip: str, reason: str, site_id: int | None = None, hours: int | None = 24) -> dict[str, Any]:
    ip = validate_blockable(ip)
    if hours is not None and (hours <= 0 or hours > 24 * 365):
        raise BlockError("Block duration hours must be between 1 and 8760 (or omitted for permanent).")
    now = time.time()
    exp = now + hours * 3600 if hours else None
    def _op():
        with db() as c:
            if site_id is not None:
                exists = c.execute("SELECT 1 FROM sites WHERE id=? AND active=1", (int(site_id),)).fetchone()
                if not exists:
                    raise BlockError("Unknown or inactive site_id.")
            c.execute(
                "UPDATE blocklist SET active=0 WHERE ip=? AND IFNULL(site_id,0)=? AND active=1 "
                "AND expires_at IS NOT NULL AND expires_at<?",
                (ip, site_id or 0, now),
            )
            try:
                c.execute(
                    "INSERT INTO blocklist(ip,site_id,reason,created_at,expires_at) VALUES (?,?,?,?,?)",
                    (ip, site_id, reason[:300], now, exp),
                )
            except sqlite3.IntegrityError:
                c.execute(
                    "UPDATE blocklist SET reason=?, expires_at=? WHERE ip=? AND IFNULL(site_id,0)=? AND active=1",
                    (reason[:300], exp, ip, site_id or 0),
                )
    run_with_retry(_op)
    return {"ip": ip, "expires_at": exp, "site_id": site_id}


def remove_block(ip: str, site_id: int | None = None) -> int:
    def _op():
        with db() as c:
            if site_id is not None:
                return c.execute(
                    "UPDATE blocklist SET active=0 WHERE ip=? AND site_id=? AND active=1",
                    (ip, int(site_id)),
                ).rowcount
            return c.execute("UPDATE blocklist SET active=0 WHERE ip=? AND active=1", (ip,)).rowcount
    return run_with_retry(_op)


def list_blocks(site_id: int | None = None) -> list[dict[str, Any]]:
    """Bug #1 fix:
    - site_id is None  -> return ALL active non-expired blocks (global + every site).
    - site_id is set   -> return global blocks (site_id IS NULL) + blocks for that specific site ONLY.
    """
    now = time.time()
    with db() as c:
        if site_id is None:
            rows = c.execute(
                "SELECT * FROM blocklist WHERE active=1 AND (expires_at IS NULL OR expires_at>?) "
                "ORDER BY created_at DESC",
                (now,),
            ).fetchall()
        else:
            rows = c.execute(
                "SELECT * FROM blocklist WHERE active=1 AND (expires_at IS NULL OR expires_at>?) "
                "AND (site_id IS NULL OR site_id=?) ORDER BY created_at DESC",
                (now, int(site_id)),
            ).fetchall()
    return [dict(r) for r in rows]


# ------------------------------------------------------------------ misc ---
def feedback_rows(limit: int = 20000) -> list[dict[str, Any]]:
    safe_limit = max(1, min(int(limit), 100000))
    with db() as c:
        rows = c.execute(
            "SELECT id,category,feedback,request_json,status,kind FROM web_events "
            "WHERE feedback IN ('tp','fp','fn') ORDER BY id DESC LIMIT ?",
            (safe_limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def purge(retention_days: int, chunk_size: int = 5000) -> int:
    """Purge expired events, minute buckets, incidents, and blocklist rows in bounded chunks."""
    days = max(1, int(retention_days))
    cutoff = time.time() - days * 86400
    total_deleted = 0
    while True:
        def _op() -> int:
            with db() as c:
                return int(c.execute(
                    "DELETE FROM web_events WHERE id IN ("
                    "SELECT id FROM web_events WHERE ts<? AND status IN ('open','resolved','false_positive') "
                    "AND feedback IS NULL LIMIT ?)",
                    (cutoff, chunk_size),
                ).rowcount)
        removed = run_with_retry(_op)
        total_deleted += removed
        if removed < chunk_size:
            break
    def _cleanup_aux():
        with db() as c:
            c.execute("DELETE FROM web_minutes WHERE minute<?", (int(cutoff // 60),))
            c.execute("DELETE FROM incidents WHERE last_seen<? AND status IN ('resolved','false_positive')", (cutoff,))
            c.execute("UPDATE blocklist SET active=0 WHERE active=1 AND expires_at IS NOT NULL AND expires_at<?", (time.time(),))
    run_with_retry(_cleanup_aux)
    return total_deleted


# -------------------------------------------------------------- incidents ---
INCIDENT_GAP_S = 30 * 60
_SEV_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def link_incidents(max_batch: int = 3000) -> int:
    """Attach unlinked threat events to matching open incidents within ±INCIDENT_GAP_S."""
    now = time.time()
    linked = 0
    with _INCIDENT_LOCK:
        with db() as c:
            rows = c.execute(
                """SELECT id, site_id, client_ip, ts, severity, risk, category FROM web_events
                WHERE incident_id IS NULL AND is_threat=1 AND client_ip IS NOT NULL
                ORDER BY ts ASC, id ASC LIMIT ?""",
                (max_batch,),
            ).fetchall()
            linked = len(rows)
            groups: dict[tuple[int, str], list[sqlite3.Row]] = {}
            for r in rows:
                groups.setdefault((r["site_id"], r["client_ip"]), []).append(r)

            for (sid, ip), evs in groups.items():
                evs.sort(key=lambda x: (x["ts"], x["id"]))
                # Split intra-batch bursts whenever silence exceeds INCIDENT_GAP_S
                clusters: list[list[sqlite3.Row]] = []
                cur_cluster: list[sqlite3.Row] = []
                for e in evs:
                    if cur_cluster and (e["ts"] - cur_cluster[-1]["ts"]) > INCIDENT_GAP_S:
                        clusters.append(cur_cluster)
                        cur_cluster = [e]
                    else:
                        cur_cluster.append(e)
                if cur_cluster:
                    clusters.append(cur_cluster)

                for cluster in clusters:
                    first = cluster[0]["ts"]
                    last = cluster[-1]["ts"]
                    # Require overlap in BOTH directions so stale replays never join today's incident
                    inc = c.execute(
                        """SELECT * FROM incidents WHERE site_id=? AND client_ip=?
                        AND status IN ('open','investigating')
                        AND last_seen>=? AND first_seen<=?
                        ORDER BY last_seen DESC LIMIT 1""",
                        (sid, ip, first - INCIDENT_GAP_S, last + INCIDENT_GAP_S),
                    ).fetchone()
                    cats = json.loads(inc["categories_json"]) if inc else []
                    for e in cluster:
                        if e["category"] and e["category"] not in cats:
                            cats.append(e["category"])
                    sev = max(
                        [e["severity"] for e in cluster] + ([inc["severity"]] if inc else []),
                        key=lambda x: _SEV_RANK.get(x, 0),
                    )
                    mx = max([e["risk"] or 0 for e in cluster] + ([inc["max_risk"]] if inc else []))
                    title = (
                        f"{cats[0]} from {ip}"
                        if len(cats) == 1
                        else f"Multi-stage attack from {ip}: {' → '.join(cats[:4])}"
                    )
                    if inc:
                        iid = inc["id"]
                        c.execute(
                            """UPDATE incidents SET severity=?, first_seen=MIN(first_seen, ?), last_seen=MAX(last_seen, ?),
                            event_count=event_count+?, max_risk=?, categories_json=?, title=?, updated_at=? WHERE id=?""",
                            (sev, first, last, len(cluster), mx, json.dumps(cats), title, now, iid),
                        )
                    else:
                        iid = c.execute(
                            """INSERT INTO incidents(site_id,client_ip,title,severity,first_seen,last_seen,event_count,max_risk,categories_json,created_at,updated_at)
                            VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                            (sid, ip, title, sev, first, last, len(cluster), mx, json.dumps(cats), now, now),
                        ).lastrowid
                    c.executemany("UPDATE web_events SET incident_id=? WHERE id=?", [(iid, e["id"]) for e in cluster])
    return linked


def list_incidents(
    site_id: int | None = None,
    status: str | None = None,
    limit: int = 100,
    since_ts: float | None = None,
) -> list[dict[str, Any]]:
    where, args = ["1=1"], []
    if site_id:
        where.append("i.site_id=?"); args.append(site_id)
    if status:
        where.append("i.status=?"); args.append(status)
    if since_ts is not None:
        where.append("i.last_seen>=?"); args.append(float(since_ts))
    safe_limit = max(1, min(int(limit), 500))
    with db() as c:
        rows = c.execute(
            f"""SELECT i.*, s.name site_name FROM incidents i LEFT JOIN sites s ON s.id=i.site_id WHERE {' AND '.join(where)}
            ORDER BY CASE i.status WHEN 'open' THEN 0 WHEN 'investigating' THEN 1 ELSE 2 END,
                     CASE i.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END, i.last_seen DESC LIMIT ?""",
            (*args, safe_limit),
        ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["categories"] = json.loads(d.pop("categories_json") or "[]")
        out.append(d)
    return out


def get_incident(iid: int) -> dict[str, Any] | None:
    with db() as c:
        r = c.execute(
            "SELECT i.*, s.name site_name FROM incidents i LEFT JOIN sites s ON s.id=i.site_id WHERE i.id=?",
            (iid,),
        ).fetchone()
        if not r:
            return None
        evs = c.execute(
            """SELECT id, ts, severity, risk, category, method, url, summary, status, kind FROM web_events
            WHERE incident_id=? ORDER BY ts LIMIT 300""",
            (iid,),
        ).fetchall()
    d = dict(r)
    d["categories"] = json.loads(d.pop("categories_json") or "[]")
    d["events"] = [dict(e) for e in evs]
    return d


def update_incident(iid: int, status: str | None = None, note: str | None = None) -> bool:
    sets, args = ["updated_at=?"], [time.time()]
    if status is not None and status != "":
        if status not in EVENT_STATUSES:
            raise ValueError("invalid status")
        sets.append("status=?"); args.append(status)
    if note is not None:
        if not isinstance(note, str):
            raise ValueError("note must be a string")
        sets.append("note=?"); args.append(note[:2000])
    def _op():
        with db() as c:
            cur = c.execute(f"UPDATE incidents SET {', '.join(sets)} WHERE id=?", (*args, iid))
            if cur.rowcount and status:
                c.execute(
                    "UPDATE web_events SET status=?, updated_at=? WHERE incident_id=? AND status IN ('open','investigating')",
                    (status, time.time(), iid),
                )
                if status == "false_positive":
                    # Preserve explicit analyst TP/FN confirmations
                    c.execute(
                        "UPDATE web_events SET feedback='fp' WHERE incident_id=? AND (feedback IS NULL OR feedback='fp')",
                        (iid,),
                    )
            return cur.rowcount > 0
    return run_with_retry(_op)
