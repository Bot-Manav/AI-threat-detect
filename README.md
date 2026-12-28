# AI threat detect

Passive web-traffic monitoring and NSL-KDD network-flow threat classification dashboard (Flask + scikit-learn/XGBoost/LightGBM) — ships with no pre-trained models or datasets; designed for local SOC prototyping, not as a drop-in WAF replacement.

## Problem statement

Small sites and student/lab projects rarely have visibility into incoming HTTP attacks without risking site downtime or false-positive blocks from putting an unproven ML model inline. At the same time, network-flow classifiers trained on benchmark datasets often act as black boxes that hide domain shift and false alarms. This project pairs **out-of-band (passive) HTTP request monitoring** with an **explainable NSL-KDD flow inspector** so analysts can inspect evidence, measure misses and false alarms honestly, and calibrate detection per site.

## What it really does

Verified against the repository source code (`src/`, `templates/`, `tools/`, `docs/`):

1. **Passive web-traffic monitoring (`src/web/`):**
   - Receives *copies* of HTTP requests via nginx `mirror` (`/mirror`), an Apache/nginx log forwarder (`tools/log_shipper.py`), a JSON/NDJSON ingest API (`POST /api/v1/ingest`, up to 1,000 events per batch), or the local dev proxy (`tools/mirror_proxy.py`). It never sits in the request path.
   - **Hybrid detection (`src/web/signatures.py`, `src/web/detector.py`, `src/web/behavior.py`):**
     - Primary layer: conservative regex signature rules mapped to OWASP/MITRE ATT&CK (SQLi, XSS, path traversal, command injection, LDAP/XPath/XXE/SSI/SSTI, SSRF patterns, known CVE exploit patterns, open redirect, prototype pollution, Log4Shell, Shellshock, scanners, web shells).
     - Secondary layer: ML web-request model (`TF-IDF` + `SGDClassifier` / `LightGBM` in `src/web/train_web.py`). New sites run signatures-only until `ML_LEARNING_REQUESTS` (default `1000`) clean requests are observed; ML-only alerts are capped at `MEDIUM`.
     - Stateful per-IP sliding-window behaviour checks: brute force, floods, distinct 404 scans, credential stuffing, object-ID enumeration, scraper paths, and honeypot URL hits.
2. **Flow Inspector (`src/train.py`, `src/explain.py`, `src/deploy.py`):**
   - NSL-KDD binary classifier ensemble (weighted: XGBoost `0.35`, LightGBM `0.35`, Random Forest `0.15`, HistGradientBoosting `0.15`).
   - Exact TreeSHAP feature attribution (`pred_contribs`), CSV/TXT/ARFF batch uploads, preset scenarios, and SQLite triage queue (`/history`).
3. **SOC dashboard, response & analyst feedback:**
   - **All Requests** view listing logged requests (flagged and clean). Analysts can mark requests as attacks (unflagged ones count as **misses** / `fn`) or benign (`fp`), then retrain via `python -m src.web.train_web --feedback`.
   - **Clear screen / Recall** hides seen rows client-side only (`since_ts` filter) without deleting database records.
   - IP-grouped **Incidents** with timelines, offline IP country/reputation feeds (DB-IP Lite, IPsum, FireHOL level1, Tor exit list; optional on-demand AbuseIPDB lookup), and attack-origin map.
   - **PDF reports** (`reportlab`) and plain-text **notifications** (Telegram, Slack, Discord, optional HMAC-signed webhook, SMTP e-mail).
   - Ready-made block-rule snippets (nginx, Apache, iptables, ufw, Cloudflare) and a key-protected blocklist feed (`/api/v1/blocklist.nginx`, `.apache`, `.txt`).
   - Light and dark themes.

### Screenshots

No dashboard screenshots were captured or committed in this environment, so none are linked here.

## Tech stack

Verified from `requirements.txt`, `templates/base.html`, and source files:

- **Backend & serving:** Python, Flask `3.1.3`, Waitress `3.0.2`, SQLite (stdlib)
- **ML & data:** scikit-learn `1.9.1`, XGBoost `3.4.1`, LightGBM `4.7.0`, pandas `3.1.2`, numpy `2.5.5`, scipy `1.18.1`, joblib `1.6.0`
- **Reporting & frontend:** reportlab `5.0.1`, Jinja2 templates, vanilla JS/CSS, Chart.js `4.4.3` (CDN), Google Fonts (`Inter`, `JetBrains Mono`)
- **Testing & CI:** pytest `9.2.0`, GitHub Actions (`.github/workflows/tests.yml`)

## Setup & quick start

The repository ships **no datasets and no trained models** (`data/` and `models/` contain only `.gitkeep`).

```bash
git clone https://github.com/Bot-Manav/AI-threat-detect.git
cd AI-threat-detect
python -m venv venv
source venv/bin/activate        # Windows PowerShell: .\venv\Scripts\Activate.ps1
pip install -r requirements.txt
cp .env.example .env            # Windows: Copy-Item .env.example .env
```

Before starting the server, configure authentication in `.env` or your shell (the app **fails closed** without one of these):

- **Recommended:** set `DASHBOARD_PASSWORD=<strong-password>` (enables HTTP Basic auth for dashboard routes).
- **Local dev/testing only:** set `DEV_ALLOW_NO_AUTH=true`.

Then run:

```bash
python -m src.deploy
```

On the first run (internet access required), `src/deploy.py` invokes `src/bootstrap.py` and `scripts/fetch_datasets.py` to:
1. Download public datasets (NSL-KDD, CSIC 2010, ECML/PKDD 2007, SecLists/fuzzdb payloads), IP geo/reputation feeds, and map data into `data/` (sources & licences: [docs/DATASETS.md](docs/DATASETS.md)).
2. Train both the network-flow model and the web-request model into `models/`, writing SHA-256 checksums alongside the bundles.
3. Start the dashboard at `http://127.0.0.1:5000`.

Useful flags:

```bash
python -m src.deploy --setup-only       # fetch datasets + train both models without starting the server (used by CI)
python -m src.deploy --retrain          # rebuild both models from existing local data
python -m src.deploy --refresh-data     # re-download datasets, then retrain
python -m src.web.train_web --feedback  # retrain the web model with analyst TP/FP/miss labels
```

Set `AUTO_SETUP=false` to skip automatic dataset downloading and training on startup. Once running, open **Sites & Setup**, create a site, copy its API key (shown once), and follow [docs/INTEGRATION.md](docs/INTEGRATION.md) for nginx mirroring, Apache/nginx log shipping, JSON ingest, or local testing with `tools/mirror_proxy.py`.

### Verification status in this environment

- **Automated tests (no pre-trained models):** `pytest tests -q` → **62 passed, 28 skipped, 0 failed** (tests requiring trained model bundles are skipped until `python -m src.deploy --setup-only` generates them).
- **Static checks:** `python -m py_compile` (14 Python files) and `node --check static/js/soc.js` passed.
- **Localhost smoke test (Flask, temporary DB, ephemeral ports):** verified fail-closed `503` without auth, dev-mode `200` with CSP / `X-Content-Type-Options: nosniff` / `X-Frame-Options: DENY`, CSRF `403` when `X-Requested-With` is missing on both site-creation and flow alert-deletion routes, `401` when API key is passed as `?key=`, and `202` with `X-Api-Key`.
- **Untested here:** `python -m src.deploy --setup-only` (full download + model training) requires internet access and was not executed in this audit environment; no end-to-end runtime benchmark figure is claimed here because no measurement log is stored in the repository.

## Security notes

### Controls implemented in the SOC app
- **Fail-closed dashboard authentication:** `src/deploy.py` refuses to start and `optional_password_gate()` returns `503` unless `DASHBOARD_PASSWORD` is set (HTTP Basic auth verified with `hmac.compare_digest`) or `DEV_ALLOW_NO_AUTH=true` is explicitly enabled for local development. Default bind address is `127.0.0.1`.
- **CSRF guard on state-changing routes:** both `/api/v1/web/*` mutations and flow routes (`POST /api/v1/predict`, `POST /predict`, `POST /api/v1/predict/batch`, `PATCH/DELETE /api/v1/alerts/<id>`) require the `X-Requested-With: soc-dashboard` header.
- **Header-only site API keys & hashing:** site keys are displayed once and stored as SHA-256 hashes only. Machine endpoints (`/mirror`, `/api/v1/ingest*`, `/api/v1/blocklist.*`) accept keys strictly via `X-Api-Key` or `Authorization: Bearer` headers — query-string `?key=` is rejected.
- **Request redaction:** `src/web/http_event.py` redacts cookies, auth headers, and password/token/card-like parameters before storage.
- **Model integrity verification:** all `joblib.load()` calls go through `src/model_integrity.py:safe_joblib_load()`, which verifies SHA-256 checksums from `*.sha256` sidecars, metadata `bundle_sha256`, or a manifest file before deserialization. Set `REQUIRE_MODEL_CHECKSUM=true` to refuse loading any model without a checksum.
- **Mirror proxy header stripping:** `tools/mirror_proxy.py` strips `cookie`, `authorization`, `proxy-authorization`, `x-api-key`, and `x-demo-ip` headers before sending copied events to the SOC ingest API.
- **Security headers & hygiene:** CSP, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, and `HttpOnly`/`SameSite=Lax` session cookies are set. `.env` and SQLite databases are git-ignored.

### Key environment variables (see `.env.example`)
| Variable | Purpose |
| --- | --- |
| `DASHBOARD_PASSWORD` | Required for HTTP Basic auth unless `DEV_ALLOW_NO_AUTH=true` |
| `DEV_ALLOW_NO_AUTH` | Set `true` for local unauthenticated development/testing only (default `false`) |
| `SECRET_KEY` | Flask session secret (generate a random value if non-local) |
| `APP_HOST` / `APP_PORT` | Bind host/port (defaults: `127.0.0.1:5000`) |
| `REQUIRE_MODEL_CHECKSUM` | Set `true` to refuse loading model files without a verified SHA-256 digest (default `false`) |
| `AUTO_SETUP` | Set `false` to skip automatic dataset download/training on startup (default `true`) |
| `DETECTION_PROFILE` | `balanced` (default), `sensitive`, or `strict` |
| `ML_LEARNING_REQUESTS` | Clean requests per site before ML alerts activate (default `1000`) |
| `STORE_BENIGN_RATE` | Fraction of clean requests retained (`.env.example`: `0.05`; `src/config.py` default: `1.0`) |
| `ABUSEIPDB_KEY` | Optional key for manual on-demand IP reputation lookups |
| `TELEGRAM_*`, `SLACK_*`, `DISCORD_*`, `WEBHOOK_*`, `SMTP_*` | Optional alert notification channels |

> **WARNING — Intentionally vulnerable demo & test material:**
> - `Demo_Sites/morrow_market/` is an **intentionally vulnerable local demo target** (a standalone Flask shop with no CSRF protection, no HTTPS/secure cookie flags, no rate limiting, a fallback dev `SECRET_KEY`, and an unvalidated `next` redirect). Run it only on `127.0.0.1` for local SOC testing — **never deploy it publicly or use real credentials/payments**.
> - `SAMPLE_REQUESTS` in `src/web/api.py` contains intentional attack payloads (SQLi, XSS, path traversal, command injection, Log4Shell) plus hard-negative benign requests for testing the SOC pipeline end-to-end.
> - `src/web/signatures.py` contains defensive regex detection rules matching exploit patterns (not exploit tools).

Only run this application and its demo targets locally or against systems you own and have explicit authorization to monitor.

## Honest accuracy & known limitations

See [docs/EVALUATION.md](docs/EVALUATION.md) for details: signatures are the primary web detector; ML suffers large domain shift on unseen sites (e.g. `0.79` ML-only FPR on held-out ECML) until calibrated per site; and NSL-KDD `KDDTest+` plateaus near `0.80` accuracy. Newer v3.1 signature rules (SSRF, CVE patterns, open redirect, prototype pollution) are unit-tested on representative payloads rather than evaluated on a labeled benchmark dataset.

Known repository limitations:
- **No pre-trained model bundles or datasets committed:** users must run `python -m src.deploy --setup-only` (with internet access) to download data and train models before running the full test suite or dashboard.
- **Git history bloat (`31.87 MB` `.git` vs `~0.62 MB` working tree):** previously committed and later deleted model bundles (`models/web_threat_bundle.joblib`, `models/threat_detector_bundle.joblib`, `models/threat_detector_rf.pkl`) and `data/intel/geo_v4.npz` remain in git history.
- **CI/CD & CDN hardening pending:** `.github/workflows/tests.yml` sets least-privilege `permissions: { contents: read }`, but GitHub Actions tags (`@v4`, `@v5`) are not yet pinned to full commit SHAs. `templates/base.html` loads `chart.js@4.4.3` from jsDelivr without an SRI `integrity` attribute.
- **Minor low-severity residuals:** `REQUIRE_MODEL_CHECKSUM` defaults to `false` (logs a warning rather than aborting when checksums are missing); HTTP Basic auth checks the password only (username ignored); `src/deploy.py` returns raw exception text on `400` prediction errors; `src/web/notify.py` does not warn on plaintext `http://` webhook URLs.
- **Config default mismatch:** `.env.example` sets `STORE_BENIGN_RATE=0.05`, while `src/config.py` defaults to `1.0` when unset.

## My role & team

Team: **Garach Viraj · Vaghasiya Jil · Dedakiya Manav**

## License

Provided under the [MIT License](LICENSE).

### Attribution
The network-flow modeling approach is adapted from the MIT-licensed reference repository [`mahaswetaroy1/cybersecurity-threat-ai`](https://github.com/mahaswetaroy1/cybersecurity-threat-ai.git). Architecture, preprocessing, risk scoring, web-monitoring pipeline, API, and dashboard were developed independently.

## Repository layout

```text
src/                      flow model (train, predict, explain, deploy, bootstrap, model_integrity)
src/web/                  signatures, ML features/training, behaviour checks, intel, notify, PDF reports, ingest API
templates/  static/       SOC dashboard UI (HTML/CSS/vanilla JS)
tools/log_shipper.py      Apache/nginx access-log forwarder
tools/mirror_proxy.py     local reverse proxy that strips sensitive headers and copies traffic to the SOC
Demo_Sites/morrow_market/ intentionally vulnerable local demo shop (isolated; no SOC code inside)
scripts/                  dataset downloader (fetch_datasets.py) and map builder (build_worldmap.py)
data/  models/            empty in git (.gitkeep); populated by python -m src.deploy
docs/                     DATASETS.md, EVALUATION.md, INTEGRATION.md
tests/                    unit and security-regression tests (incl. test_security_fixes.py)
notebooks/                Preprocessing.ipynb (outputs cleared)
```
