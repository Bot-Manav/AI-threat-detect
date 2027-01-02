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

Sending happens on a background thread with short timeouts and bounded retries: a slow or broken
channel can never delay detection. Messages are plain text (no markup parsing), and URLs are redacted.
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

from src.web.http_event import redact_value_text

log = logging.getLogger("soc.notify")
RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_MAX_RETRIES = 2


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _env_int(name: str, default: int, min_val: int = 1, max_val: int = 100000) -> int:
    raw = _env(name, "")
    if not raw:
        return default
    try:
        return max(min_val, min(int(raw), max_val))
    except ValueError:
        return default


def channels() -> dict[str, bool]:
    wh = _env("WEBHOOK_URL")
    wh_ok = wh.startswith("https://") or (
        wh.startswith("http://") and _env("ALLOW_HTTP_WEBHOOK", "false").lower() in ("1", "true", "yes")
    )
    if wh.startswith("http://") and not wh_ok:
        log.warning("Ignoring plaintext HTTP WEBHOOK_URL; use https:// or set ALLOW_HTTP_WEBHOOK=true.")
    return {
        "telegram": bool(_env("TELEGRAM_BOT_TOKEN") and _env("TELEGRAM_CHAT_ID")),
        "slack": _env("SLACK_WEBHOOK_URL").startswith("https://"),
        "discord": _env("DISCORD_WEBHOOK_URL").startswith("https://"),
        "webhook": wh_ok,
        "email": bool(_env("SMTP_HOST") and _env("SMTP_TO")),
    }


def _post_json(url: str, raw_body: bytes, headers: dict[str, str] | None = None) -> None:
    req = urllib.request.Request(
        url, data=raw_body, headers={"Content-Type": "application/json", **(headers or {})}, method="POST"
    )
    with urllib.request.urlopen(req, timeout=6) as r:
        r.read(256)


def format_message(ev: dict[str, Any], site_name: str, country: str | None, link: str) -> str:
    safe_url = redact_value_text((ev.get("url") or "")[:140])
    lines = [
        f"[{ev['severity']}] {ev['category']} on {site_name}",
        f"Source: {ev.get('client_ip') or '?'}" + (f" ({country})" if country else ""),
        f"Risk: {round(ev['risk'])}/100" + (f" | {ev['mitre']}" if ev.get("mitre") else ""),
        f"Request: {safe_url}" if ev.get("kind") != "behavior" else f"Behaviour: {redact_value_text((ev.get('summary') or '')[:180])}",
    ]
    if link:
        lines.append(f"Open: {link}/traffic")
    return "\n".join(lines)


class Notifier:
    def __init__(self) -> None:
        self.q: queue.Queue[tuple[str, str]] = queue.Queue(maxsize=200)
        self.sent = 0
        self.failed = 0
        self.suppressed = 0
        self.dropped = 0
        self.last_error = ""
        self._seen: dict[tuple, float] = {}
        self._hour: list[float] = []
        self._digest = 0
        self._last_digest_ts = time.time()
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

    def stop(self, timeout: float = 2.0) -> None:
        self._flush_digest()
        self._stop.set()
        if self._t:
            self._t.join(timeout=timeout)

    def submit(self, ev: dict[str, Any], site_name: str, country: str | None = None) -> bool:
        """Queue one alert if it passes severity, de-duplication and rate limits. Never blocks."""
        if not any(channels().values()):
            return False
        min_sev = RANK.get(_env("NOTIFY_MIN_SEVERITY", "HIGH").upper(), 3)
        if RANK.get(ev.get("severity", ""), 0) < min_sev or not ev.get("is_threat"):
            return False
        now = time.time()
        dedupe_s = _env_int("NOTIFY_DEDUPE_MIN", 10, 0, 1440) * 60
        max_per_hour = _env_int("NOTIFY_MAX_PER_HOUR", 30, 1, 10000)
        key = (ev.get("client_ip"), ev.get("category"), ev.get("site_id"))

        with self._lock:
            if len(self._seen) > 5000:
                prune_window = max(3600, dedupe_s)
                self._seen = {k: t for k, t in self._seen.items() if now - t < prune_window}
            if now - self._seen.get(key, 0.0) < dedupe_s:
                self.suppressed += 1
                return False
            self._hour = [t for t in self._hour if now - t < 3600]
            if len(self._hour) >= max_per_hour:
                self._digest += 1
                self.suppressed += 1
                return False
            msg = (format_message(ev, site_name, country, _env("DASHBOARD_URL").rstrip("/")), ev["severity"])
            try:
                self.q.put_nowait(msg)
            except queue.Full:
                self.dropped += 1
                log.warning("Notification queue full; dropped alert (total dropped=%d)", self.dropped)
                return False
            # Record dedupe and hourly slot ONLY after successful enqueue
            self._seen[key] = now
            self._hour.append(now)
            digest = self._digest
            if digest:
                self._digest = 0
                self._last_digest_ts = now

        if digest:
            self._enqueue_digest(digest)
        return True

    def _enqueue_digest(self, count: int) -> None:
        try:
            self.q.put_nowait((f"{count} further alerts were held back by the hourly cap. Review the dashboard.", "digest"))
        except queue.Full:
            with self._lock:
                self._digest += count
                self.dropped += 1

    def _flush_digest(self) -> None:
        now = time.time()
        with self._lock:
            if not self._digest or (self._hour and len(self._hour) >= _env_int("NOTIFY_MAX_PER_HOUR", 30, 1, 10000) and now - self._last_digest_ts < 300):
                return
            count, self._digest = self._digest, 0
            self._last_digest_ts = now
        self._enqueue_digest(count)

    def send_test(self) -> dict[str, str]:
        """Bounded test of every configured channel (used by the dashboard button)."""
        return self._deliver(
            "[TEST] AI threat detect notification test. If you can read this, alerts will reach this channel.",
            "TEST",
            retries=0,
        )

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "channels": channels(),
                "min_severity": _env("NOTIFY_MIN_SEVERITY", "HIGH").upper(),
                "queue_depth": self.q.qsize(),
                "sent": self.sent,
                "failed": self.failed,
                "suppressed": self.suppressed,
                "dropped": self.dropped,
                "last_error": self.last_error,
            }

    # --------------------------------------------------------------- internals
    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                text, sev = self.q.get(timeout=1.0)
            except queue.Empty:
                self._flush_digest()
                continue
            self._deliver(text, sev, retries=_MAX_RETRIES)

    def _deliver(self, text: str, sev: str, retries: int = _MAX_RETRIES) -> dict[str, str]:
        results: dict[str, str] = {}
        ch = channels()
        senders = {
            "telegram": self._telegram, "slack": self._slack,
            "discord": self._discord, "webhook": self._webhook, "email": self._email,
        }
        for name, on in ch.items():
            if not on:
                continue
            ok = False
            last_exc = ""
            for attempt in range(retries + 1):
                try:
                    senders[name](text, sev)
                    results[name] = "ok"
                    with self._lock:
                        self.sent += 1
                    ok = True
                    break
                except Exception as exc:
                    last_exc = type(exc).__name__
                    if attempt < retries and not self._stop.is_set():
                        time.sleep(0.5 * (2 ** attempt))
            if not ok:
                results[name] = f"failed: {last_exc}"
                with self._lock:
                    self.failed += 1
                    self.last_error = f"{name}: {last_exc}"
                log.warning("notify %s failed after %d attempt(s): %s", name, retries + 1, last_exc)
        return results

    def _telegram(self, text: str, sev: str) -> None:
        token = _env("TELEGRAM_BOT_TOKEN")
        body = json.dumps({"chat_id": _env("TELEGRAM_CHAT_ID"), "text": text[:3500], "disable_web_page_preview": True}).encode("utf-8")
        _post_json(f"https://api.telegram.org/bot{urllib.parse.quote(token, safe=':')}/sendMessage", body)

    def _slack(self, text: str, sev: str) -> None:
        _post_json(_env("SLACK_WEBHOOK_URL"), json.dumps({"text": text[:3000]}).encode("utf-8"))

    def _discord(self, text: str, sev: str) -> None:
        _post_json(_env("DISCORD_WEBHOOK_URL"), json.dumps({"content": text[:1900], "allowed_mentions": {"parse": []}}).encode("utf-8"))

    def _webhook(self, text: str, sev: str) -> None:
        payload = {"source": "sentinel-soc", "severity": sev, "text": text, "ts": int(time.time())}
        raw_body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers = {}
        secret = _env("WEBHOOK_SECRET")
        if secret:
            headers["X-SOC-Signature"] = "sha256=" + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        _post_json(_env("WEBHOOK_URL"), raw_body, headers)

    def _email(self, text: str, sev: str) -> None:
        msg = EmailMessage()
        msg["Subject"] = f"[SOC {sev}] " + text.splitlines()[0][:120].replace("\r", " ")
        msg["From"] = _env("SMTP_FROM") or _env("SMTP_USER") or "soc@localhost"
        msg["To"] = _env("SMTP_TO")
        msg.set_content(text)
        host, port = _env("SMTP_HOST"), _env_int("SMTP_PORT", 587, 1, 65535)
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
_NLOCK = threading.Lock()


def get_notifier() -> Notifier:
    global _N
    if _N is None:
        with _NLOCK:
            if _N is None:
                _N = Notifier()
                _N.start()
    return _N
