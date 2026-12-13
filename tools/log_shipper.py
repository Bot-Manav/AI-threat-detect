#!/usr/bin/env python3
"""Ship nginx/Apache access-log lines to the SOC dashboard. Standard library only.

    # Apache piped log (recommended, no tailing):   CustomLog "|python3 log_shipper.py --stdin --url ... --key ..." soc
    # Tail a file (nginx or Apache):                python3 log_shipper.py --file /var/log/nginx/access.log --url ... --key ...
    # Replay an existing file once:                 python3 log_shipper.py --file access.log --once --url ... --key ...

Batches lines (max 500 / 1 s), POSTs to /api/v1/ingest/logs and never blocks or crashes the web server:
network failures are swallowed and a bounded in-memory buffer drops the oldest lines.
"""
import argparse
import collections
import sys
import threading
import time
import urllib.request

buf = collections.deque(maxlen=20000)
lock = threading.Lock()


def flush(url, key, n=500):
    with lock:
        lines = [buf.popleft() for _ in range(min(n, len(buf)))]
    if not lines:
        return
    req = urllib.request.Request(url.rstrip("/") + "/api/v1/ingest/logs", data="\n".join(lines).encode("utf-8", "replace"),
                                 headers={"X-Api-Key": key, "Content-Type": "text/plain"}, method="POST")
    try:
        urllib.request.urlopen(req, timeout=3).read()
    except Exception:
        with lock:                      # put back (bounded deque drops oldest if full)
            buf.extendleft(reversed(lines))
        time.sleep(2)


def sender(url, key, stop):
    while not stop.is_set():
        flush(url, key)
        time.sleep(1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--key", required=True)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--stdin", action="store_true")
    g.add_argument("--file")
    ap.add_argument("--once", action="store_true", help="read the whole file then exit")
    a = ap.parse_args()
    stop = threading.Event()
    t = threading.Thread(target=sender, args=(a.url, a.key, stop), daemon=True)
    t.start()
    src = sys.stdin if a.stdin else open(a.file, "r", errors="replace")
    if a.file and not a.once:
        src.seek(0, 2)
    try:
        while True:
            line = src.readline()
            if line:
                with lock:
                    buf.append(line.rstrip("\n"))
            elif a.once or a.stdin:
                break
            else:
                time.sleep(0.2)
    except KeyboardInterrupt:
        pass
    for _ in range(200):          # bounded: never hang the web server on shutdown
        if not buf:
            break
        flush(a.url, a.key)
    stop.set()


if __name__ == "__main__":
    main()
