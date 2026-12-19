# Sentinel SOC v3 — Web Traffic + Network Flow Threat Detection

An AI-assisted SOC dashboard that does two things:

1. **Web traffic monitoring (new):** connect a website (e.g. `xyz.com`) so *copies* of its requests reach the SOC. Each request is scored by a signature engine + ML model + per-IP behaviour checks, shown live, and analysts can respond (block rules, blocklist feed, feedback retraining). It is passive: it never sits in the request path.
2. **Flow Inspector:** NSL-KDD based network-flow classifier (XGBoost / LightGBM / RF / HistGB ensemble) with SHAP-style explanations and a triage queue.

## Features
- Passive web-traffic monitoring (nginx mirror / Apache log / JSON API), signatures + ML + behaviour, per-site calibration
- Coverage: OWASP injection classes, SSRF, known-CVE exploit patterns, open redirect, prototype pollution, credential stuffing, API enumeration, scrapers, honeypots
- IP reputation + attack-origin map (offline feeds, optional AbuseIPDB), incidents with timelines, PDF reports
- Notifications to Telegram / Slack / Discord / webhook / e-mail; block-rule export and blocklist feed
- Dark / light themes

## Team
Garach Viraj · Vaghasiya Jil · Dedakiya Manav

## Disclaimer
The flow-model approach is adapted from a public MIT-licensed reference implementation
(https://github.com/mahaswetaroy1/cybersecurity-threat-ai.git). Architecture, preprocessing, risk scoring, API and dashboard were developed independently.

## Quick start
```bash
git clone https://github.com/0Manav0/AI-threat-detect.git
cd AI-threat-detect
python -m venv venv && source venv/bin/activate      # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                                  # optional
python -m src.deploy                                  # http://127.0.0.1:5000
```
Trained models are included in `models/`. Open **Sites & Setup**, create a site, copy the API key (shown once), and follow [docs/INTEGRATION.md](docs/INTEGRATION.md) for nginx mirror / Apache log shipping.

## Retraining
```bash
python scripts/fetch_datasets.py --only intel   # refresh IP geo/reputation feeds (weekly)
python scripts/fetch_datasets.py     # downloads NSL-KDD, CSIC 2010, ECML/PKDD 2007, SecLists/fuzzdb into data/
python -m src.web.train_web --evaluate   # web request model
python -m src.web.train_web --feedback   # include analyst TP/FP labels
python -m src.train                      # flow model
```
Raw datasets are not committed (size/licences) — see [docs/DATASETS.md](docs/DATASETS.md).

## Tests
```bash
pytest tests -q
```

## Security notes
- Dashboard has **no login by default** and binds to `127.0.0.1`. If exposed, use a VPN/SSH tunnel/reverse-proxy auth, or set `DASHBOARD_PASSWORD`.
- Site API keys are shown once; only a SHA-256 hash is stored. Cookies, auth headers and password-like params are redacted before storage.
- Never commit `.env` or the SQLite database (both git-ignored).

## Honest accuracy
See [docs/EVALUATION.md](docs/EVALUATION.md): signatures are the primary web detector; ML is a second opinion and is weak on never-seen sites until calibrated.

## Layout
```
src/            flow model (train, predict, deploy) and src/web/ (signatures, ML, behaviour, ingest API, storage, response)
templates/ static/   dashboard
tools/log_shipper.py Apache/nginx log forwarder
scripts/fetch_datasets.py
models/         trained bundles + metadata
docs/  tests/  notebooks/
```
