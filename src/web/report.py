"""Security report (PDF, JSON, CSV) for a site / all sites over a configurable time window."""
from __future__ import annotations

import csv
import io
import time
from datetime import datetime, timezone
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from src.web import storage_web as sw
from src.web.http_event import redact_path_for_storage
from src.web.intel import get_intel

INK, MUTED, ACCENT = colors.HexColor("#0F1B2D"), colors.HexColor("#55647C"), colors.HexColor("#2563EB")


def _esc(s: Any) -> str:
    return str(s if s is not None else "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _table(rows: list[list[Any]], widths: list[float], header: bool = True) -> Table:
    st = getSampleStyleSheet()["BodyText"]
    st = ParagraphStyle("c", parent=st, fontSize=8, leading=10)
    data = [[Paragraph(_esc(c), st) for c in r] for r in rows]
    t = Table(data, colWidths=widths, repeatRows=1 if header else 0)
    style = [
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#C3CDDF")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F4F6FA")]),
    ]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8EFFD"))]
    t.setStyle(TableStyle(style))
    return t


def _collect_report_data(site_id: int | None, hours: int = 24) -> dict[str, Any]:
    """Collect consistent statistics scoped to the exact requested `hours` window and `site_id`."""
    hours = max(1, min(int(hours), 24 * 30))
    now = time.time()
    since = now - hours * 3600
    site = sw.get_site(site_id) if site_id is not None else None
    if site_id is not None and site is None:
        scope = f"Unknown site #{site_id}"
    elif site:
        scope = f"{site['name']} ({site['domain']})"
    else:
        scope = "All sites"

    intel = get_intel()
    atk = sw.attackers(site_id, hours=hours, limit=15)
    # Filter incidents directly in SQL by `since_ts` so older open incidents cannot hide recent ones
    incs = sw.list_incidents(site_id, status=None, limit=15, since_ts=since)

    with sw.db() as c:
        sc, sa = ("AND site_id=?", [site_id]) if site_id is not None else ("", [])
        cats = c.execute(
            f"SELECT category,COUNT(*) n,MAX(risk) r FROM web_events WHERE is_threat=1 AND ts>=? {sc} "
            f"GROUP BY category ORDER BY n DESC LIMIT 12",
            (since, *sa),
        ).fetchall()
        sev = c.execute(
            f"SELECT severity,COUNT(*) n FROM web_events WHERE is_threat=1 AND ts>=? {sc} GROUP BY severity",
            (since, *sa),
        ).fetchall()
        paths = c.execute(
            f"SELECT path,COUNT(*) n FROM web_events WHERE is_threat=1 AND kind='request' AND ts>=? {sc} "
            f"GROUP BY path ORDER BY n DESC LIMIT 10",
            (since, *sa),
        ).fetchall()
        reqs = c.execute(
            f"SELECT IFNULL(SUM(total),0) FROM web_minutes WHERE minute>=? {sc}",
            (int(since // 60), *sa),
        ).fetchone()[0]
        beh_count = c.execute(
            f"SELECT COUNT(*) FROM web_events WHERE is_threat=1 AND kind='behavior' AND ts>=? {sc}",
            (since, *sa),
        ).fetchone()[0]
        req_threats = c.execute(
            f"SELECT COUNT(*) FROM web_events WHERE is_threat=1 AND kind='request' AND ts>=? {sc}",
            (since, *sa),
        ).fetchone()[0]
        threats = req_threats + beh_count
        # Bug #8 fix: unique attacker IPs computed for the FULL requested window (not hard-coded 24h)
        unique_attackers = c.execute(
            f"SELECT COUNT(DISTINCT client_ip) FROM web_events WHERE is_threat=1 AND client_ip IS NOT NULL AND ts>=? {sc}",
            (since, *sa),
        ).fetchone()[0]
        crit = c.execute(
            f"SELECT COUNT(*) FROM web_events WHERE is_threat=1 AND severity IN ('HIGH','CRITICAL') AND ts>=? {sc}",
            (since, *sa),
        ).fetchone()[0]
        origins = c.execute(
            f"SELECT country, COUNT(*) n FROM web_events WHERE is_threat=1 AND country IS NOT NULL AND ts>=? {sc} "
            f"GROUP BY country ORDER BY n DESC LIMIT 8",
            (since, *sa),
        ).fetchall()
        # Bug #8 fix: blocked_ips respects BOTH site_id AND expires_at
        if site_id is not None:
            blocked_ips = c.execute(
                "SELECT COUNT(*) FROM blocklist WHERE active=1 AND (expires_at IS NULL OR expires_at>?) "
                "AND (site_id IS NULL OR site_id=?)",
                (now, int(site_id)),
            ).fetchone()[0]
        else:
            blocked_ips = c.execute(
                "SELECT COUNT(*) FROM blocklist WHERE active=1 AND (expires_at IS NULL OR expires_at>?)",
                (now,),
            ).fetchone()[0]

    rate = min(100.0, (req_threats / reqs * 100.0)) if reqs else 0.0
    names = intel.countries
    enriched_atk = []
    for a in atk:
        info = intel.lookup(a["ip"])
        enriched_atk.append({
            "ip": a["ip"],
            "country": info["country_name"] or "-",
            "reputation": info["reputation"],
            "events": a["events"],
            "high": a["high"],
            "categories": a["cats"][:5],
            "blocked": bool(a["blocked"]),
        })

    return {
        "generated_at": datetime.fromtimestamp(now, timezone.utc).isoformat(),
        "scope": scope,
        "filters": {"site_id": site_id, "hours": hours},
        "window_start": datetime.fromtimestamp(since, timezone.utc).isoformat(),
        "window_end": datetime.fromtimestamp(now, timezone.utc).isoformat(),
        "summary": {
            "requests_inspected": int(reqs),
            "threats_flagged": int(threats),
            "request_threats": int(req_threats),
            "behavior_alerts": int(beh_count),
            "threat_rate_pct": round(rate, 2),
            "high_critical": int(crit),
            "unique_attackers": int(unique_attackers),
            "blocked_ips": int(blocked_ips),
        },
        "severity": {r["severity"]: int(r["n"]) for r in sev},
        "top_origins": [
            {"country_code": o["country"], "country_name": names.get(o["country"], {}).get("name", o["country"]), "events": int(o["n"])}
            for o in origins
        ],
        "categories": [{"category": r["category"], "events": int(r["n"]), "peak_risk": round(r["r"] or 0)} for r in cats],
        "incidents": [
            {"id": i["id"], "severity": i["severity"], "title": i["title"], "client_ip": i["client_ip"],
             "event_count": i["event_count"], "status": i["status"]}
            for i in incs
        ],
        "attackers": enriched_atk,
        "top_paths": [{"path": redact_path_for_storage(r["path"], 100), "events": int(r["n"])} for r in paths],
    }


def build_json(site_id: int | None, hours: int = 24) -> dict[str, Any]:
    return _collect_report_data(site_id, hours)


def build_csv(site_id: int | None, hours: int = 24) -> tuple[str, str]:
    data = _collect_report_data(site_id, hours)
    buf = io.StringIO()
    w = csv.writer(buf)

    def _safe_cell(val: Any) -> str:
        s = str(val if val is not None else "")
        return ("'" + s) if s and s[0] in ("=", "+", "-", "@", "\t", "\r") else s

    w.writerow(["section", "key", "value_1", "value_2", "value_3", "value_4"])
    w.writerow(["meta", "scope", _safe_cell(data["scope"]), data["filters"]["hours"], data["generated_at"], ""])
    for k, v in data["summary"].items():
        w.writerow(["summary", k, v, "", "", ""])
    for cat in data["categories"]:
        w.writerow(["category", _safe_cell(cat["category"]), cat["events"], cat["peak_risk"], "", ""])
    for a in data["attackers"]:
        w.writerow(["attacker", _safe_cell(a["ip"]), _safe_cell(a["country"]), a["reputation"], a["events"], "blocked" if a["blocked"] else "active"])
    for p in data["top_paths"]:
        w.writerow(["path", _safe_cell(p["path"]), p["events"], "", "", ""])
    name = f"soc-report-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M')}.csv"
    return buf.getvalue(), name


def build_pdf(site_id: int | None, hours: int = 24) -> tuple[bytes, str]:
    data = _collect_report_data(site_id, hours)
    s = data["summary"]
    sevmap = data["severity"]
    ss = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=ss["Title"], textColor=INK, fontSize=20, alignment=0, spaceAfter=2)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], textColor=ACCENT, fontSize=12, spaceBefore=12, spaceAfter=4)
    body = ParagraphStyle("b", parent=ss["BodyText"], textColor=INK, fontSize=9, leading=12)
    muted = ParagraphStyle("m", parent=body, textColor=MUTED, fontSize=8)

    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    el: list[Any] = [
        Paragraph("AI threat detect: security report", h1),
        Paragraph(f"Scope: {_esc(data['scope'])} · window: last {data['filters']['hours']} h · generated {stamp}", muted),
        Spacer(1, 8),
    ]
    el.append(Paragraph("Summary", h2))
    el.append(_table([
        ["Requests inspected", "Threats flagged", "High / critical", "Unique attacker IPs", "Blocked IPs"],
        [
            f"{s['requests_inspected']:,}",
            f"{s['threats_flagged']:,} ({s['threat_rate_pct']:.2f}% reqs, {s['behavior_alerts']:,} behav.)",
            f"{s['high_critical']:,}",
            f"{s['unique_attackers']:,}",
            f"{s['blocked_ips']:,}",
        ],
    ], [32 * mm, 50 * mm, 28 * mm, 34 * mm, 28 * mm]))
    el.append(Spacer(1, 4))
    el.append(Paragraph("Severity: " + (" · ".join(f"{k} {sevmap.get(k, 0)}" for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW")) or "no threats"), body))
    if data["top_origins"]:
        el.append(Paragraph(
            "Top approximate origins: " + ", ".join(f"{_esc(o['country_name'])} ({o['events']})" for o in data["top_origins"]),
            body,
        ))
    if data["categories"]:
        el.append(Paragraph("Attack categories", h2))
        el.append(_table(
            [["Category", "Events", "Peak risk"]] + [[r["category"], r["events"], r["peak_risk"]] for r in data["categories"]],
            [90 * mm, 30 * mm, 30 * mm],
        ))
    if data["incidents"]:
        el.append(Paragraph("Incidents (up to 15 shown)", h2))
        el.append(_table(
            [["#", "Severity", "Case", "Source", "Events", "Status"]]
            + [[i["id"], i["severity"], i["title"][:90], i["client_ip"], i["event_count"], i["status"].replace("_", " ")] for i in data["incidents"]],
            [10 * mm, 20 * mm, 78 * mm, 28 * mm, 14 * mm, 22 * mm],
        ))
    if data["attackers"]:
        el.append(Paragraph("Top attacker IPs", h2))
        rows = [["IP", "Country (approx.)", "Reputation", "Events", "High/Crit", "Categories", "Blocked"]]
        for a in data["attackers"]:
            rows.append([a["ip"], a["country"], a["reputation"], a["events"], a["high"], ", ".join(a["categories"][:3]), "yes" if a["blocked"] else "no"])
        el.append(_table(rows, [28 * mm, 26 * mm, 22 * mm, 13 * mm, 15 * mm, 48 * mm, 18 * mm]))
    if data["top_paths"]:
        el.append(Paragraph("Most targeted paths (redacted)", h2))
        el.append(_table([["Path", "Threats"]] + [[r["path"][:100], r["events"]] for r in data["top_paths"]], [140 * mm, 20 * mm]))

    el.append(Spacer(1, 10))
    el.append(Paragraph(
        "Notes: detection is passive (copies of requests); counts include only stored events (benign traffic may be sampled). "
        "Geolocation is approximate country-level only (VPN/Tor/CDN/NAT egress IPs reflect the provider, not necessarily the actor). "
        "Country data: IP geolocation by DB-IP (CC BY 4.0). Reputation uses public blocklists (IPsum, FireHOL, Tor exit list) as enrichment only. "
        "ML-only findings are capped at MEDIUM and should be reviewed by an analyst.",
        muted,
    ))

    buf = io.BytesIO()
    SimpleDocTemplate(
        buf, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=14 * mm, bottomMargin=14 * mm,
        title="AI threat detect security report", author="AI threat detect",
    ).build(el)
    name = f"soc-report-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M')}.pdf"
    return buf.getvalue(), name
