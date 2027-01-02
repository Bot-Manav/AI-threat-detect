#!/usr/bin/env python3
"""Ship nginx/Apache access-log lines to the SOC dashboard. Standard library only.

    # Apache piped log (recommended, no tailing):   CustomLog "|python3 log_shipper.py --stdin --url ... --key ..." soc
    # Tail a file (nginx or Apache):                python3 log_shipper.py --file /var/log/nginx/access.log --url ... --key ...
    # Replay an existing file once:                 python3 log_shipper.py --file access.log --once --url ... --key ...

Reliability guarantees:
- Bounded in-memory queue (`--max-buffer`, default 20000). When full, the OLDEST entries are evicted
  and the newest entries are retained, with visible drop counters logged to stderr.
- Transient network/5xx errors trigger exponential backoff + jitter. Permanent 4xx errors are NOT
  retried indefinitely (counted as rejected and dropped).
- Supports log rotation and copytruncate detection when tailing `--file`.
- Optional durable disk spool (`--spool`) replays unsent lines on startup and saves unsent lines on shutdown.
- Bounded graceful shutdown (`--shutdown-timeout`, default 5 s) never hangs the web server.
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import random
import signal
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

MAX_BUFFER = 20000
MAX_RETRIES_PER_BATCH = 5
BACKOFF_BASE = 0.5
BACKOFF_MAX = 15.0


class ShipperStats:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.accepted = 0
        self.rejected = 0
        self.dropped = 0
        self.retried = 0

    def add(self, *, accepted: int = 0, rejected: int = 0, dropped: int = 0, retried: int = 0) -> None:
        with self._lock:
            self.accepted += accepted
            self.rejected += rejected
            self.dropped += dropped
            self.retried += retried

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return {
                "accepted": self.accepted,
                "rejected": self.rejected,
                "dropped": self.dropped,
                "retried": self.retried,
            }


class BoundedLogBuffer:
    """Thread-safe FIFO buffer that ALWAYS evicts OLDEST entries when full (even on re-queue)."""

    def __init__(self, maxlen: int = MAX_BUFFER, stats: ShipperStats | None = None) -> None:
        self.maxlen = max(1, int(maxlen))
        self._dq: collections.deque[str] = collections.deque()
        self._lock = threading.Lock()
        self._stats = stats or ShipperStats()

    def __len__(self) -> int:
        with self._lock:
            return len(self._dq)

    def append(self, line: str) -> None:
        with self._lock:
            if len(self._dq) >= self.maxlen:
                self._dq.popleft()
                self._stats.add(dropped=1)
            self._dq.append(line)

    def pop_batch(self, n: int = 500) -> list[str]:
        with self._lock:
            count = min(n, len(self._dq))
            return [self._dq.popleft() for _ in range(count)]

    def requeue_front(self, lines: list[str]) -> int:
        """Re-insert unsent OLDER lines ahead of newer ones while NEVER discarding the newest lines.

        If `len(lines) + len(self._dq) > self.maxlen`, drop the oldest entries from `lines`
        so that all newer entries remain intact and chronological order is preserved.
        """
        if not lines:
            return 0
        with self._lock:
            available = max(0, self.maxlen - len(self._dq))
            if len(lines) <= available:
                keep = lines
                dropped = 0
            else:
                keep = lines[len(lines) - available:] if available > 0 else []
                dropped = len(lines) - len(keep)
            for ln in reversed(keep):
                self._dq.appendleft(ln)
            if dropped:
                self._stats.add(dropped=dropped)
            return dropped

    def drain_all(self) -> list[str]:
        with self._lock:
            out = list(self._dq)
            self._dq.clear()
            return out


# Module-level compatibility helpers (also used by tests)
stats = ShipperStats()
buf = BoundedLogBuffer(MAX_BUFFER, stats=stats)


def _load_spool(spool_path: Path | None, target_buf: BoundedLogBuffer) -> int:
    if not spool_path or not spool_path.exists():
        return 0
    loaded = 0
    try:
        for ln in spool_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if ln:
                target_buf.append(ln)
                loaded += 1
        spool_path.unlink(missing_ok=True)
    except OSError as exc:
        print(f"[log_shipper] failed reading spool {spool_path}: {exc}", file=sys.stderr)
    return loaded


def _save_spool(spool_path: Path | None, target_buf: BoundedLogBuffer) -> int:
    if not spool_path:
        return 0
    lines = target_buf.drain_all()
    if not lines:
        return 0
    try:
        spool_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = spool_path.with_suffix(spool_path.suffix + ".tmp")
        tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
        os.replace(tmp, spool_path)
        return len(lines)
    except OSError as exc:
        print(f"[log_shipper] failed saving spool {spool_path}: {exc}", file=sys.stderr)
        target_buf.requeue_front(lines)
        return 0


def flush(
    url: str,
    key: str,
    n: int = 500,
    target_buf: BoundedLogBuffer | None = None,
    target_stats: ShipperStats | None = None,
    timeout: float = 3.0,
) -> bool:
    """Send up to `n` lines. Returns True if batch was handled (accepted or permanently rejected)."""
    b = target_buf if target_buf is not None else buf
    st = target_stats if target_stats is not None else stats
    lines = b.pop_batch(n)
    if not lines:
        return True
    req = urllib.request.Request(
        url.rstrip("/") + "/api/v1/ingest/logs",
        data="\n".join(lines).encode("utf-8", "replace"),
        headers={"X-Api-Key": key, "Content-Type": "text/plain"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(8192)
            accepted = len(lines)
            dropped = 0
            if raw:
                try:
                    body = json.loads(raw.decode("utf-8", "replace"))
                    accepted = int(body.get("accepted", accepted))
                    dropped = int(body.get("dropped", 0))
                except (ValueError, TypeError):
                    pass
            st.add(accepted=accepted, dropped=dropped)
            if dropped:
                print(f"[log_shipper] server dropped {dropped}/{len(lines)} event(s)", file=sys.stderr)
            return True
    except urllib.error.HTTPError as exc:
        # Permanent 4xx errors must NOT be retried infinitely (except 429 rate limit)
        if 400 <= exc.code < 500 and exc.code != 429:
            st.add(rejected=len(lines))
            print(f"[log_shipper] permanent HTTP {exc.code}; rejected {len(lines)} line(s)", file=sys.stderr)
            return True
        dropped = b.requeue_front(lines)
        st.add(retried=len(lines))
        if dropped:
            print(f"[log_shipper] buffer full; dropped {dropped} oldest line(s)", file=sys.stderr)
        return False
    except Exception:
        dropped = b.requeue_front(lines)
        st.add(retried=len(lines))
        if dropped:
            print(f"[log_shipper] buffer full; dropped {dropped} oldest line(s)", file=sys.stderr)
        return False


def sender(
    url: str,
    key: str,
    stop: threading.Event,
    target_buf: BoundedLogBuffer | None = None,
    target_stats: ShipperStats | None = None,
) -> None:
    failures = 0
    while not stop.is_set():
        ok = flush(url, key, target_buf=target_buf, target_stats=target_stats)
        if ok:
            failures = 0
            stop.wait(1.0)
        else:
            failures += 1
            delay = min(BACKOFF_MAX, BACKOFF_BASE * (2 ** min(failures, 6))) + random.uniform(0.0, 0.25)
            stop.wait(delay)


def _open_tail(path: str, from_end: bool = True):
    fh = open(path, "r", encoding="utf-8", errors="replace")
    if from_end:
        fh.seek(0, 2)
    st = os.fstat(fh.fileno())
    return fh, (st.st_dev, st.st_ino), st.st_size


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", required=True)
    ap.add_argument("--key", required=True)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--stdin", action="store_true")
    g.add_argument("--file")
    ap.add_argument("--once", action="store_true", help="read the whole file then exit")
    ap.add_argument("--spool", help="optional path to persist unsent lines across restarts")
    ap.add_argument("--max-buffer", type=int, default=MAX_BUFFER)
    ap.add_argument("--shutdown-timeout", type=float, default=5.0, help="max seconds to drain on exit")
    a = ap.parse_args(argv)

    local_stats = ShipperStats()
    local_buf = BoundedLogBuffer(a.max_buffer, stats=local_stats)
    spool_path = Path(a.spool) if a.spool else None
    _load_spool(spool_path, local_buf)

    stop = threading.Event()
    term_requested = threading.Event()

    def _on_signal(_signum, _frame):
        term_requested.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _on_signal)
        except (ValueError, OSError):
            pass

    t = threading.Thread(target=sender, args=(a.url, a.key, stop, local_buf, local_stats), daemon=True)
    t.start()

    fh = None
    cur_inode = None
    try:
        if a.stdin:
            while not term_requested.is_set():
                line = sys.stdin.readline()
                if not line:
                    break
                local_buf.append(line.rstrip("\n"))
        else:
            fh, cur_inode, last_pos = _open_tail(a.file, from_end=not a.once)
            while not term_requested.is_set():
                line = fh.readline()
                if line:
                    last_pos = fh.tell()
                    local_buf.append(line.rstrip("\n"))
                    continue
                if a.once:
                    break
                time.sleep(0.2)
                # Detect logrotate (inode replaced) or copytruncate (file shrunk)
                try:
                    st = os.stat(a.file)
                    new_inode = (st.st_dev, st.st_ino)
                    if new_inode != cur_inode or st.st_size < last_pos:
                        fh.close()
                        fh, cur_inode, last_pos = _open_tail(a.file, from_end=False)
                except OSError:
                    pass
    except KeyboardInterrupt:
        pass
    finally:
        if fh is not None:
            fh.close()

    # Stop background sender FIRST so shutdown drain cannot race with it
    stop.set()
    t.join(timeout=2.0)

    deadline = time.monotonic() + max(0.0, a.shutdown_timeout)
    consecutive_failures = 0
    while len(local_buf) > 0 and time.monotonic() < deadline:
        remaining = max(0.5, min(3.0, deadline - time.monotonic()))
        if flush(a.url, a.key, target_buf=local_buf, target_stats=local_stats, timeout=remaining):
            consecutive_failures = 0
        else:
            consecutive_failures += 1
            if consecutive_failures >= 2:
                break

    if len(local_buf) > 0:
        spooled = _save_spool(spool_path, local_buf)
        if spooled:
            print(f"[log_shipper] saved {spooled} unsent line(s) to spool {spool_path}", file=sys.stderr)
        else:
            print(f"[log_shipper] exited with {len(local_buf)} unsent line(s)", file=sys.stderr)

    snap = local_stats.snapshot()
    print(f"[log_shipper] summary: accepted={snap['accepted']} rejected={snap['rejected']} "
          f"dropped={snap['dropped']} retried={snap['retried']}", file=sys.stderr)


if __name__ == "__main__":
    main()
