"""Analyst feedback loop: turn True/False-positive clicks into training rows.

    python -m src.web.train_web --feedback

False positives teach the model what is *normal for your site*; true positives add real attacks that
signatures missed. Feedback rows are up-weighted x5 in training. Secrets were redacted at ingest, so
redacted fields are dropped rather than learned.
"""
from __future__ import annotations

import json
from urllib.parse import urlencode

from src.web import storage_web as sw
from src.web.datasets import Labelled
from src.web.http_event import HttpEvent

_CAT_TO_FAMILY = {
    "SQL Injection": "sqli", "Cross-Site Scripting": "xss", "Path Traversal": "path", "Command Injection": "cmdi",
    "LDAP Injection": "ldap", "XPath Injection": "xpath", "SSI Injection": "ssi", "Header Injection": "crlf",
    "XXE": "xxe", "Template Injection": "ssti",
}


def _event_from_stored(req: dict) -> HttpEvent:
    q = [(k, v) for k, v in req.get("query_params", []) if v != "[redacted]"]
    b = [(k, v) for k, v in req.get("body_params", []) if v != "[redacted]"]
    headers = {k: v for k, v in (req.get("headers") or {}).items() if v != "[redacted]" and k in ("content-type",)}
    if b:
        headers.setdefault("content-type", "application/x-www-form-urlencoded")
    return HttpEvent(method=req.get("method", "GET"), path=req.get("path", "/"), query=urlencode(q), headers=headers,
                     body=urlencode(b), host=req.get("host"), source="feedback")


def feedback_items() -> list[Labelled]:
    sw.init_web_db()
    out: list[Labelled] = []
    for r in sw.feedback_rows():
        try:
            req = json.loads(r["request_json"] or "{}")
        except ValueError:
            continue
        if not req.get("path"):
            continue
        ev = _event_from_stored(req)
        if r["feedback"] in ("tp", "fn"):          # fn = an attack the AI missed: the most valuable label there is
            out.append(Labelled(ev, 1, _CAT_TO_FAMILY.get(r["category"], "other"), "feedback"))
        else:
            out.append(Labelled(ev, 0, "normal", "feedback"))
    return out
