#!/usr/bin/env python3
"""Tiny reverse proxy that lets you watch ANY website with AI threat detect, no nginx or Docker needed.

    python tools/mirror_proxy.py --target http://127.0.0.1:8080 --soc http://127.0.0.1:5000 --key sk_xxx

Browse through http://127.0.0.1:8000 instead of the site's own port. Every request is forwarded to the
site unchanged and a copy is sent to the SOC in the background (fire-and-forget: if the SOC is down or slow,
the site is not affected). Standard library only. For testing/demos; for production use the nginx
`mirror` or the log shipper (docs/INTEGRATION.md).
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import queue
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
       "transfer-encoding", "upgrade", "content-length", "host"}
MAX_REQ_BODY = 16 * 1024 * 1024
MAX_RESP_BODY = 32 * 1024 * 1024
OUT: "queue.Queue[dict]" = queue.Queue(maxsize=2000)
_DROP_LOCK = threading.Lock()
_DROPPED = 0


def _note_drop(count: int = 1) -> None:
    global _DROPPED
    with _DROP_LOCK:
        _DROPPED += count


def _valid_ip(raw: str | None) -> str | None:
    if not raw:
        return None
    try:
        return str(ipaddress.ip_address(raw.strip()))
    except ValueError:
        return None


def shipper(soc: str, key: str) -> None:
    url = soc.rstrip("/") + "/api/v1/ingest"
    while True:
        batch = [OUT.get()]
        while len(batch) < 100:
            try:
                batch.append(OUT.get(timeout=0.3))
            except queue.Empty:
                break
        req = urllib.request.Request(
            url,
            json.dumps({"events": batch}).encode("utf-8"),
            {"Content-Type": "application/json", "X-Api-Key": key},
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                r.read(4096)
        except (urllib.error.URLError, OSError) as exc:
            _note_drop(len(batch))
            print(f"[mirror] SOC unreachable, dropped {len(batch)} events (total dropped={_DROPPED}): {exc}")


def make_handler(target: str, demo_ip: bool):
    parts = urlsplit(target)

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):  # quiet
            pass

        def handle_any(self):
            raw_len = self.headers.get("Content-Length") or "0"
            try:
                n = int(raw_len)
            except ValueError:
                self.send_error(400, "Invalid Content-Length header")
                return
            if n < 0 or n > MAX_REQ_BODY:
                self.send_error(413, "Request body too large")
                return
            body = self.rfile.read(n) if n else b""
            fwd = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
            ip = self.client_address[0]
            if demo_ip:
                cand = _valid_ip(self.headers.get("X-Demo-IP"))
                if cand:
                    ip = cand
            fwd["X-Forwarded-For"] = ip
            req = urllib.request.Request(target.rstrip("/") + self.path, body or None, fwd, method=self.command)
            try:
                resp = urllib.request.urlopen(req, timeout=15)
            except urllib.error.HTTPError as e:
                resp = e
            except OSError as e:
                self.send_error(502, f"upstream unreachable: {e}")
                return
            data = resp.read(MAX_RESP_BODY + 1)
            if len(data) > MAX_RESP_BODY:
                self.send_error(502, "Upstream response too large")
                return
            status = resp.status if hasattr(resp, "status") else resp.code
            self.send_response(status)
            for k, v in resp.headers.items():
                if k.lower() not in HOP:
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            # Do not copy untrusted inbound X-Forwarded-For/X-Demo-IP into the mirrored event headers
            ev = {
                "method": self.command, "url": self.path, "client_ip": ip,
                "host": self.headers.get("Host", parts.netloc), "status": status,
                "headers": {
                    k.lower(): v for k, v in self.headers.items()
                    if k.lower() not in ("x-demo-ip", "x-forwarded-for", "x-real-ip")
                },
            }
            if body:
                ev["body"] = body[:65536].decode("utf-8", "replace")
            try:
                OUT.put_nowait(ev)
            except queue.Full:
                _note_drop(1)

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = handle_any

    return H


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", required=True, help="the site to watch, e.g. http://127.0.0.1:8080")
    ap.add_argument("--soc", required=True, help="SOC base URL, e.g. http://127.0.0.1:5000")
    ap.add_argument("--key", required=True, help="site API key from Sites & Setup")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--demo-ip-header", action="store_true", help="trust a valid IP in X-Demo-IP (testing only)")
    a = ap.parse_args()
    threading.Thread(target=shipper, args=(a.soc, a.key), daemon=True).start()
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), make_handler(a.target, a.demo_ip_header))
    print(f"[mirror] http://127.0.0.1:{a.port}  ->  {a.target}   (copies sent to {a.soc})")
    srv.serve_forever()


if __name__ == "__main__":
    main()
