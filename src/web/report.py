"""Security report (PDF) for a site / all sites over a time window, built from stored events only."""
from __future__ import annotations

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
from src.web.intel import get_intel

INK, MUTED, ACCENT = colors.HexColor("#0F1B2D"), colors.HexColor("#55647C"), colors.HexColor("#2563EB")
SEV_COL = {"CRITICAL": "#C62839", "HIGH": "#C2610C", "MEDIUM": "#8A6A00", "LOW": "#1D6FD8"}


def _esc(s: Any) -> str:
    return str(s if s is not None else "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _table(rows: list[list[Any]], widths: list[float], header: bool = True) -> Table:
    st = getSampleStyleSheet()["BodyText"]
    st = ParagraphStyle("c", parent=st, fontSize=8, leading=10)
    data = [[Paragraph(_esc(c), st) for c in r] for r in rows]
    t = Table(data, colWidths=widths, repeatRows=1 if header else 0)
    style = [("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#C3CDDF")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
             ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F4F6FA")])]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8EFFD"))]
    t.setStyle(TableStyle(style))
    return t


def build_pdf(site_id: int | None, hours: int = 24) -> tuple[bytes, str]:
    hours = max(1, min(hours, 24 * 30))
    now = time.time()
    since = now - hours * 3600
    site = sw.get_site(site_id) if site_id else None
    scope = f"{site['name']} ({site['domain']})" if site else "All sites"
    ov = sw.overview(site_id, minutes=min(hours * 60, 1440))
    atk = sw.attackers(site_id, hours=hours, limit=15)
    intel = get_intel()
    incs = [i for i in sw.list_incidents(site_id, None, 200) if i["last_seen"] >= since][:15]
    with sw.db() as c:
        sc, sa = ("AND site_id=?", [site_id]) if site_id else ("", [])
        cats = c.execute(f"SELECT category,COUNT(*) n,MAX(risk) r FROM web_events WHERE is_threat=1 AND ts>=? {sc} GROUP BY category ORDER BY n DESC LIMIT 12", (since, *sa)).fetchall()
        sev = c.execute(f"SELECT severity,COUNT(*) n FROM web_events WHERE is_threat=1 AND ts>=? {sc} GROUP BY severity", (since, *sa)).fetchall()
        paths = c.execute(f"SELECT path,COUNT(*) n FROM web_events WHERE is_threat=1 AND kind='request' AND ts>=? {sc} GROUP BY path ORDER BY n DESC LIMIT 10", (since, *sa)).fetchall()
        reqs = c.execute(f"SELECT IFNULL(SUM(total),0) FROM web_minutes WHERE minute>=? {sc}", (int(since // 60), *sa)).fetchone()[0]
        threats = c.execute(f"SELECT COUNT(*) FROM web_events WHERE is_threat=1 AND ts>=? {sc}", (since, *sa)).fetchone()[0]
        origins = c.execute(f"SELECT country, COUNT(*) n FROM web_events WHERE is_threat=1 AND country IS NOT NULL AND ts>=? {sc} GROUP BY country ORDER BY n DESC LIMIT 8", (since, *sa)).fetchall()
        crit = c.execute(f"SELECT COUNT(*) FROM web_events WHERE severity IN ('HIGH','CRITICAL') AND ts>=? {sc}", (since, *sa)).fetchone()[0]
    sevmap = {r["severity"]: r["n"] for r in sev}

    ss = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=ss["Title"], textColor=INK, fontSize=20, alignment=0, spaceAfter=2)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], textColor=ACCENT, fontSize=12, spaceBefore=12, spaceAfter=4)
    body = ParagraphStyle("b", parent=ss["BodyText"], textColor=INK, fontSize=9, leading=12)
    muted = ParagraphStyle("m", parent=body, textColor=MUTED, fontSize=8)

    el: list[Any] = []
    stamp = datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    el += [Paragraph("AI threat detect: security report", h1), Paragraph(f"Scope: {_esc(scope)} · window: last {hours} h · generated {stamp}", muted), Spacer(1, 8)]

    rate = (threats / reqs * 100) if reqs else 0
    el.append(Paragraph("Summary", h2))
    el.append(_table([["Requests inspected", "Threats flagged", "High / critical", "Unique attacker IPs", "Blocked IPs"],
                      [f"{reqs:,}", f"{threats:,} ({rate:.2f}% of requests)", f"{crit:,}", f"{ov['kpi']['attackers_24h']:,}", f"{ov['kpi']['blocked_ips']:,}"]],
                     [34 * mm, 46 * mm, 30 * mm, 34 * mm, 28 * mm]))
    el.append(Spacer(1, 4))
    el.append(Paragraph("Severity: " + (" · ".join(f"{k} {sevmap.get(k, 0)}" for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW")) or "no threats"), body))
    if origins:
        names = intel.countries
        el.append(Paragraph("Top origins: " + ", ".join(f"{_esc(names.get(o['country'], {}).get('name', o['country']))} ({o['n']})" for o in origins), body))

    if cats:
        el.append(Paragraph("Attack categories", h2))
        el.append(_table([["Category", "Events", "Peak risk"]] + [[r["category"], r["n"], round(r["r"] or 0)] for r in cats], [90 * mm, 30 * mm, 30 * mm]))
    if incs:
        el.append(Paragraph("Incidents", h2))
        el.append(_table([["#", "Severity", "Case", "Source", "Events", "Status"]] +
                         [[i["id"], i["severity"], i["title"][:90], i["client_ip"], i["event_count"], i["status"].replace("_", " ")] for i in incs],
                         [10 * mm, 20 * mm, 78 * mm, 28 * mm, 14 * mm, 22 * mm]))
    if atk:
        el.append(Paragraph("Top attacker IPs", h2))
        rows = [["IP", "Country", "Reputation", "Events", "High/Crit", "Categories", "Blocked"]]
        for a in atk:
            i = intel.lookup(a["ip"])
            rows.append([a["ip"], i["country_name"] or "-", i["reputation"], a["events"], a["high"], ", ".join(a["cats"][:3]), "yes" if a["blocked"] else "no"])
        el.append(_table(rows, [28 * mm, 26 * mm, 22 * mm, 13 * mm, 15 * mm, 48 * mm, 18 * mm]))
    if paths:
        el.append(Paragraph("Most targeted paths", h2))
        el.append(_table([["Path", "Threats"]] + [[r["path"][:100], r["n"]] for r in paths], [140 * mm, 20 * mm]))

    el.append(Spacer(1, 10))
    el.append(Paragraph("Notes: detection is passive (copies of requests); counts include only stored events (benign traffic is sampled). "
                        "Country data: IP geolocation by DB-IP (CC BY 4.0). Reputation uses public blocklists (IPsum, FireHOL, Tor exit list). "
                        "ML-only findings are capped at MEDIUM and should be reviewed by an analyst.", muted))

    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=14 * mm, bottomMargin=14 * mm,
                      title="AI threat detect security report", author="AI threat detect").build(el)
    name = f"soc-report-{datetime.fromtimestamp(now, timezone.utc).strftime('%Y%m%d-%H%M')}.pdf"
    return buf.getvalue(), name
