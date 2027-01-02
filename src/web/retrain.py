"""Analyst feedback loop: turn True/False-positive clicks into training rows.

    python -m src.web.train_web --feedback

False positives teach the model what is *normal for your site*; true positives/misses add real
attacks that signatures missed. Feedback rows are up-weighted x5 in training. Redacted fields
cannot be reconstructed, so missed-attack rows with no remaining signal are skipped rather than
injecting poisoned benign-looking labels.
"""
from __future__ import annotations

import json
import logging
from urllib.parse import urlencode

from src.web import storage_web as sw
from src.web.datasets import Labelled
from src.web.http_event import HttpEvent

log = logging.getLogger("soc.retrain")

_CAT_TO_FAMILY = {
    "SQL Injection": "sqli", "Cross-Site Scripting": "xss", "Path Traversal": "path", "Command Injection": "cmdi",
    "LDAP Injection": "ldap", "XPath Injection": "xpath", "SSI Injection": "ssi", "Header Injection": "crlf",
    "XXE": "xxe", "Template Injection": "ssti",
}

# Headers that commonly carry attack payloads and are safe (when unredacted) to retain for retraining
_KEEP_HEADERS = frozenset({
    "content-type", "user-agent", "accept", "accept-language", "accept-encoding",
    "x-middleware-subrequest", "x-forwarded-host", "x-api-version", "origin",
})


def _event_from_stored(req: dict) -> tuple[HttpEvent, bool]:
    raw_q = req.get("query_params", [])
    raw_b = req.get("body_params", [])
    raw_h = req.get("headers") or {}
    had_redaction = (
        any(v == "[redacted]" for _, v in raw_q)
        or any(v == "[redacted]" for _, v in raw_b)
        or any(v == "[redacted]" for v in raw_h.values())
    )
    q = [(k, v) for k, v in raw_q if v != "[redacted]"]
    b = [(k, v) for k, v in raw_b if v != "[redacted]"]
    headers = {k: v for k, v in raw_h.items() if v != "[redacted]" and k.lower() in _KEEP_HEADERS}
    if b:
        headers.setdefault("content-type", "application/x-www-form-urlencoded")
    ev = HttpEvent(
        method=req.get("method", "GET"),
        path=req.get("path", "/"),
        query=urlencode(q),
        headers=headers,
        body=urlencode(b),
        host=req.get("host"),
        source="feedback",
    )
    return ev, had_redaction


def feedback_items() -> list[Labelled]:
    sw.init_web_db()
    out: list[Labelled] = []
    skipped_redacted = 0
    for r in sw.feedback_rows():
        if r.get("kind") == "behavior":
            continue
        try:
            req = json.loads(r["request_json"] or "{}")
        except ValueError:
            continue
        if not req.get("path") or req.get("path") == "(behaviour)":
            continue
        ev, had_redaction = _event_from_stored(req)
        fb = r["feedback"]
        if fb in ("tp", "fn"):
            # Do not train a 5x-weight attack label on a request whose payload was stripped by redaction
            if had_redaction and not ev.query and not ev.body and not ev.headers.get("user-agent") and ev.path == "/":
                skipped_redacted += 1
                continue
            out.append(Labelled(ev, 1, _CAT_TO_FAMILY.get(r["category"], "other"), "feedback"))
        elif fb == "fp":
            out.append(Labelled(ev, 0, "normal", "feedback"))
    if skipped_redacted:
        log.warning("Skipped %d feedback attack row(s) with redacted-only content.", skipped_redacted)
    return out
