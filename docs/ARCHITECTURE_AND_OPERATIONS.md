# Architecture, Security Operations & Deployment Guide

## 1. Passive Monitoring Boundary
AI-Threat-Detect is a **passive, out-of-band** monitoring platform. It receives *copies* of HTTP requests (via nginx `mirror`, piped Apache logs, or JSON API) and flow exports. It **never** sits inline in the request path and never automatically blocks traffic. Generated rules (`nginx`, `apache`, `iptables`, `ufw`, `cloudflare`) and the key-authenticated `/api/v1/blocklist.*` feeds remain analyst-controlled.

## 2. Reverse-Proxy Trust & Client IP Resolution
- Never trust the leftmost `X-Forwarded-For` header directly.
- Set `TRUSTED_PROXIES` (e.g. `127.0.0.1,10.0.0.0/8`) to the exact CIDRs of reverse proxies in front of the SOC.
- Set `TRUSTED_PROXY_HOPS` when multiple trusted hops exist.
- Set `TRUSTED_HOSTS` (e.g. `soc.example.com`) and `DASHBOARD_URL` so generated configs cannot be poisoned via untrusted `Host` headers.
- Waitress is started with `clear_untrusted_proxy_headers=True`.
- On monitored websites, configure nginx `ngx_http_realip_module` or Apache `mod_remoteip` so forwarded client IPs reflect the true visitor IP before mirroring/logging.

## 3. Authentication, RBAC & CSRF
- **Default local mode:** empty `DASHBOARD_PASSWORD` and `DASHBOARD_USERS`, bound strictly to `127.0.0.1`.
- **Single-password mode:** set `DASHBOARD_PASSWORD` (UTF-8 constant-time compare).
- **Multi-user RBAC (recommended for teams):** set `DASHBOARD_USERS` using semicolon-separated entries:
  `alice:admin:<werkzeug-hash>:*;bob:analyst:<werkzeug-hash>:1,2;carol:viewer:<werkzeug-hash>:1`
  Generate hashes with: `python -c "from werkzeug.security import generate_password_hash; print(generate_password_hash('...'))"`
- **CSRF:** Every state-changing endpoint (including `/api/v1/predict`, `/api/v1/predict/batch`, `PATCH/DELETE /api/v1/alerts/<id>`, and all mutating `/api/v1/web/*` routes) enforces:
  1. Same-origin validation of `Origin`/`Referer` when present.
  2. Per-session cryptographic `X-CSRF-Token` validation (emitted via `<meta name="csrf-token">`).
  3. Secondary `X-Requested-With: soc-dashboard` fallback only for stateless non-browser clients with no session token.

## 4. Model Artifact Integrity (Deserialization Safety)
`joblib`/pickle bundles can execute arbitrary code when loaded.
- Both `src/train.py` and `src/web/train_web.py` write bundles atomically and update `models/checksums.json` with SHA-256 digests.
- `src/predict.py`, `src/web/detector.py`, and `src/bootstrap.py` verify SHA-256 **before** calling `joblib.load()`.
- **Important limitation:** a SHA-256 manifest on the same writable filesystem does NOT stop an attacker who can modify both the `.joblib` file and `models/checksums.json`. In production:
  - Mount `models/` read-only for the runtime service user.
  - Deploy models only from a signed CI/CD build artifact.
  - Keep `ALLOW_UNVERIFIED_MODELS=false`.

## 5. Offline / Air-Gapped Deployment
1. On a connected staging machine, fetch datasets & build assets:
   ```bash
   python -m src.deploy --setup-only
   ```
2. Copy `models/` (including `checksums.json`), `data/intel/`, and `data/map/world.json` to the air-gapped host.
3. Configure `.env`:
   ```env
   OFFLINE_MODE=true
   AUTO_SETUP=false
   ALLOW_UNVERIFIED_MODELS=false
   ```
4. Start the server (`python -m src.deploy`). In `OFFLINE_MODE=true`:
   - Startup will NOT contact GitHub or download datasets.
   - `templates/base.html` omits external Google Fonts and Chart.js CDN tags so there are zero outbound browser requests.
   - System/monospace fallback fonts remain clean; tables, KPIs, SVG maps, and gauges remain fully functional (bundle a local `chart.umd.min.js` under `static/vendor/` if charts are required offline).

## 6. SQLite Backup, Restore & Integrity Check
SQLite runs in WAL mode with `synchronous=NORMAL`, `busy_timeout=15000`, and chunked retention purges.
- **Hot backup (safe while running):**
  ```bash
  python -c "import sqlite3; src=sqlite3.connect('data/soc_alerts.db'); dst=sqlite3.connect('backup_soc_alerts.db'); src.backup(dst); dst.close(); src.close()"
  ```
- **Integrity check:**
  ```bash
  python -c "import sqlite3; c=sqlite3.connect('data/soc_alerts.db'); print(c.execute('PRAGMA integrity_check;').fetchall()); c.close()"
  ```
- **Restore:** stop the service, remove stale `-wal`/`-shm` files, copy verified backup to `data/soc_alerts.db`, restart.

## 7. Multi-Process / Horizontal Scaling Proposal
Current architecture runs **one Python process** with Waitress threads and background daemon threads (`ingest-worker`, `soc-notify`). Do **not** simply launch multiple gunicorn/uWSGI workers against the current in-memory state. To scale past a single node:
1. Move `SlidingWindowRateLimiter`, `BehaviorEngine` state, `Notifier` deduplication/digest, and `_SITE_CACHE` into **Redis**.
2. Replace SQLite with **PostgreSQL** (with Alembic migrations, connection pooling via PgBouncer, and partitioned time-series event tables).
3. Move `IngestPipeline` batch scoring to dedicated stateless worker processes consuming from a durable queue (Redis Streams / Kafka / RabbitMQ) with DLQ.
4. Require persistent `SECRET_KEY` shared across instances.
5. Share read-only versioned model artifacts across workers (avoiding duplicated writable caches).

## 8. Privacy & Retention Notes
- Raw `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `X-Session-Id`, `Referer`, `X-Original-Url`, `X-Rewrite-Url`, and `Forwarded` headers are redacted before storage.
- Raw `web_events.url` and `web_events.path` redact sensitive query parameters, JWTs, Bearer tokens, and email addresses.
- Overflow query strings (>200 fields) and unparseable bodies are redacted via value-level scrubbing rather than persisted raw.
- `keep_targets` is scoped by `(location, param_name)` and requires hit weight `>= 8.0`.
- Retention is governed by `RETENTION_DAYS`, `FLOW_RETENTION_DAYS`, and `MAX_BENIGN_ROWS`.

## 9. Detection Capabilities Roadmap & Honest Limitations
**Not reliably detected today (requires application-level instrumentation or deeper analysis):**
- Reliable IDOR/BOLA beyond numeric/UUID path enumeration heuristics.
- Business-logic abuse (coupon stacking, workflow skipping, race conditions).
- Privilege escalation requiring identity/role graph context.
- Second-order SQLi/XSS stored benignly and executed later.
- Low-and-slow distributed botnets spanning thousands of clean residential IPs.
- JWT cryptographic flaws (`alg: none`, weak secrets) & TLS/crypto weaknesses.
- Supply-chain vulnerabilities in monitored target applications.
- Full HTTP response-body inspection (only request side + status/bytes are ingested).

**Honeypot caveats:**
- Search engine crawlers or misconfigured link checkers ignoring `robots.txt` can trigger `HONEY-001`.
- Ensure honeypot paths do not collide with real routes (including trailing-slash variants).
- Listing sensitive-looking names in `robots.txt` advertises their existence; treat hits as *suspicious probing*, not confirmed exploitation.
