"""Alert notifications: push High/Critical findings to Telegram, Slack, Discord, a generic webhook or e-mail.

Configured only through environment variables (so secrets never sit in the database or the dashboard):
  NOTIFY_MIN_SEVERITY=HIGH            LOW | MEDIUM | HIGH | CRITICAL
  NOTIFY_DEDUPE_MIN=10                same attacker + category is announced once per N minutes
  NOTIFY_MAX_PER_HOUR=30              hard cap; extra alerts are counted and summarised in one digest message
  DASHBOARD_URL=http://127.0.0.1:5000 link added to messages
  TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID
  SLACK_WEBHOOK_URL / DISCORD_WEBHOOK_URL
  WEBHOOK_URL [+ WEBHOOK_SECRET]      JSON POST; if a secret is set the body is signed (X-SOC-Signature: sha256=<hmac>)
  SMTP_HOST SMTP_PORT SMTP_USER SMTP_PASSWORD SMTP_FROM SMTP_TO  (STARTTLS on 587, SSL on 465)

Sending happens on a background thread with short timeouts: a slow or broken channel can never delay detection.
Messages are plain text (no markup parsing), so attacker-controlled request data cannot inject formatting or links.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import queue
import smtplib
import ssl
import threading
import time
import urllib.parse
import urllib.request
from email.message import EmailMessage
from typing import Any

log = logging.getLogger("soc.notify")
RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def channels() -> dict[str, bool]:
    return {
        "telegram": bool(_env("TELEGRAM_BOT_TOKEN") and _env("TELEGRAM_CHAT_ID")),
        "slack": _env("SLACK_WEBHOOK_URL").startswith("https://"),
        "discord": _env("DISCORD_WEBHOOK_URL").startswith("https://"),
        "webhook": _env("WEBHOOK_URL").startswith(("https://", "http://")),
        "email": bool(_env("SMTP_HOST") and _env("SMTP_TO")),
    }


def _post_json(url: str, payload: dict[str, Any], headers: dict[str, str] | None = None) -> None:
    body = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", **(headers or {})}, method="POST")
    with urllib.request.urlopen(req, timeout=6) as r:
        r.read(256)


def format_message(ev: dict[str, Any], site_name: str, country: str | None, link: str) -> str:
    url = (ev.get("url") or "")[:140]
    lines = [f"[{ev['severity']}] {ev['category']} on {site_name}",
             f"Source: {ev.get('client_ip') or '?'}" + (f" ({country})" if country else ""),
             f"Risk: {round(ev['risk'])}/100" + (f" | {ev['mitre']}" if ev.get("mitre") else ""),
             f"Request: {url}" if ev.get("kind") != "behavior" else f"Behaviour: {(ev.get('summary') or '')[:180]}"]
    if link:
        lines.append(f"Open: {link}/traffic")
    return "\n".join(lines)


class Notifier:
    def __init__(self) -> None:
        self.q: queue.Queue[tuple[str, str]] = queue.Queue(maxsize=200)
        self.sent = 0
        self.failed = 0
        self.suppressed = 0
        self.last_error = ""
        self._seen: dict[tuple, float] = {}
        self._hour: list[float] = []
        self._digest = 0
        self._t: threading.Thread | None = None
        self._stop = threading.Event()
        self._lock = threading.Lock()

    # --------------------------------------------------------------- public
    def start(self) -> None:
        if self._t and self._t.is_alive():
            return
        self._stop.clear()
        self._t = threading.Thread(target=self._run, name="soc-notify", daemon=True)
        self._t.start()

    def submit(self, ev: dict[str, Any], site_name: str, country: str | None = None) -> bool:
        """Queue one alert if it passes severity, de-duplication and rate limits. Never blocks."""
        if not any(channels().values()):
            return False
        if RANK.get(ev.get("severity", ""), 0) < RANK.get(_env("NOTIFY_MIN_SEVERITY", "HIGH").upper(), 3) or not ev.get("is_threat"):
            return False
        now = time.time()
        key = (ev.get("client_ip"), ev.get("category"), ev.get("site_id"))
        with self._lock:
            if now - self._seen.get(key, 0) < int(_env("NOTIFY_DEDUPE_MIN", "10") or 10) * 60:
                self.suppressed += 1
                return False
            self._seen[key] = now
            if len(self._seen) > 5000:
                self._seen = {k: t for k, t in self._seen.items() if now - t < 3600}
            self._hour = [t for t in self._hour if now - t < 3600]
            if len(self._hour) >= int(_env("NOTIFY_MAX_PER_HOUR", "30") or 30):
                self._digest += 1
                self.suppressed += 1
                return False
            self._hour.append(now)
            digest, self._digest = self._digest, 0
        msgs = []
        if digest:
            msgs.append((f"{digest} further alerts were held back by the hourly cap. Review the dashboard.", "digest"))
        msgs.append((format_message(ev, site_name, country, _env("DASHBOARD_URL").rstrip("/")), ev["severity"]))
        for m in msgs:
            try:
                self.q.put_nowait(m)
            except queue.Full:
                self.suppressed += 1
        return True

    def send_test(self) -> dict[str, str]:
        """Synchronous test of every configured channel (used by the dashboard button)."""
        return self._deliver("[TEST] AI threat detect notification test. If you can read this, alerts will reach this channel.", "TEST")

    def stats(self) -> dict[str, Any]:
        return {"channels": channels(), "min_severity": _env("NOTIFY_MIN_SEVERITY", "HIGH").upper(), "sent": self.sent,
                "failed": self.failed, "suppressed": self.suppressed, "last_error": self.last_error}

    # --------------------------------------------------------------- internals
    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                text, sev = self.q.get(timeout=1)
            except queue.Empty:
                continue
            self._deliver(text, sev)

    def _deliver(self, text: str, sev: str) -> dict[str, str]:
        results: dict[str, str] = {}
        ch = channels()
        senders = {"telegram": self._telegram, "slack": self._slack, "discord": self._discord, "webhook": self._webhook, "email": self._email}
        for name, on in ch.items():
            if not on:
                continue
            try:
                senders[name](text, sev)
                results[name] = "ok"
                self.sent += 1
            except Exception as exc:
                results[name] = f"failed: {type(exc).__name__}"       # never echo URLs/tokens
                self.failed += 1
                self.last_error = f"{name}: {type(exc).__name__}"
                log.warning("notify %s failed: %s", name, type(exc).__name__)
        return results

    def _telegram(self, text: str, sev: str) -> None:
        token = _env("TELEGRAM_BOT_TOKEN")
        _post_json(f"https://api.telegram.org/bot{urllib.parse.quote(token, safe=':')}/sendMessage",
                   {"chat_id": _env("TELEGRAM_CHAT_ID"), "text": text[:3500], "disable_web_page_preview": True})

    def _slack(self, text: str, sev: str) -> None:
        _post_json(_env("SLACK_WEBHOOK_URL"), {"text": text[:3000]})

    def _discord(self, text: str, sev: str) -> None:
        _post_json(_env("DISCORD_WEBHOOK_URL"), {"content": text[:1900], "allowed_mentions": {"parse": []}})

    def _webhook(self, text: str, sev: str) -> None:
        payload = {"source": "sentinel-soc", "severity": sev, "text": text, "ts": int(time.time())}
        headers = {}
        secret = _env("WEBHOOK_SECRET")
        if secret:
            headers["X-SOC-Signature"] = "sha256=" + hmac.new(secret.encode(), json.dumps(payload).encode(), hashlib.sha256).hexdigest()
        _post_json(_env("WEBHOOK_URL"), payload, headers)

    def _email(self, text: str, sev: str) -> None:
        msg = EmailMessage()
        msg["Subject"] = f"[SOC {sev}] " + text.splitlines()[0][:120].replace("\r", " ")
        msg["From"] = _env("SMTP_FROM") or _env("SMTP_USER") or "soc@localhost"
        msg["To"] = _env("SMTP_TO")
        msg.set_content(text)
        host, port = _env("SMTP_HOST"), int(_env("SMTP_PORT", "587") or 587)
        ctx = ssl.create_default_context()
        if port == 465:
            with smtplib.SMTP_SSL(host, port, context=ctx, timeout=8) as s:
                self._smtp_send(s, msg)
        else:
            with smtplib.SMTP(host, port, timeout=8) as s:
                s.starttls(context=ctx)
                self._smtp_send(s, msg)

    @staticmethod
    def _smtp_send(s: smtplib.SMTP, msg: EmailMessage) -> None:
        if _env("SMTP_USER"):
            s.login(_env("SMTP_USER"), _env("SMTP_PASSWORD"))
        s.send_message(msg)


_N: Notifier | None = None


def get_notifier() -> Notifier:
    global _N
    if _N is None:
        _N = Notifier()
        _N.start()
    return _N
