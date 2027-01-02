# AI threat detect — Web Traffic + Network Flow Threat Detection

An AI-assisted SOC dashboard that does two things:

1. **Web traffic monitoring (new):** connect a website (e.g. `xyz.com`) so *copies* of its requests reach the SOC. Each request is scored by a signature engine + ML model + per-IP behaviour checks, shown live, and analysts can respond (block rules, blocklist feed, feedback retraining). It is passive: it never sits in the request path.
2. **Flow Inspector:** NSL-KDD based network-flow classifier (XGBoost / LightGBM / RF / HistGB ensemble) with SHAP-style explanations and a triage queue.

## Features
- Passive web-traffic monitoring (nginx mirror / Apache log / JSON API), signatures + ML + behaviour, per-site calibration
- Coverage: OWASP injection classes, SSRF, known-CVE exploit patterns, open redirect, prototype pollution, credential stuffing, API enumeration, scrapers, honeypots
- IP reputation + attack-origin map (offline feeds, optional AbuseIPDB), incidents with timelines, PDF reports
- Notifications to Telegram / Slack / Discord / webhook / e-mail; block-rule export and blocklist feed
- Dark / light themes

- **New layout**: left sidebar (Monitor Web Traffic and Sites & Setup always visible, everything else under Tools), a getting-started Help block, a right-hand panel with notifications / activities / top attackers, and light + dark themes.
- **All Requests**: every request your sites receive, flagged ones in red. An analyst can mark any request as an attack; one the AI let through is counted as a **miss** (shown on the Overview card and used as a high-weight training label).
- **Clear screen / Recall**: hides what you have seen from the screen only (this browser); nothing is deleted and one click brings it back.
- **Demo site + mirror proxy**: `Demo_Sites/morrow_market` is a small shop to test against; `tools/mirror_proxy.py` copies its traffic to the SOC without touching its code.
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
python -m src.deploy                                  # the only command you run
```
The repository ships **no datasets and no trained models**. On the first run `python -m src.deploy` does everything, in order:

1. downloads all public datasets (NSL-KDD, UNSW-NB15, CSIC 2010, ECML/PKDD 2007, Morzeux/HttpParamsDataset, FWAF good/bad queries, SecLists/fuzzdb/PayloadsAllTheThings payloads), the IP geo/reputation feeds and the map data into `data/`
2. trains the NSL-KDD network-flow model, the UNSW-NB15 network-flow model, and the web-request model (with all datasets + payloads) into `models/` and updates `models/checksums.json`
3. starts the dashboard at http://127.0.0.1:5000

The first run needs internet and takes about 5 minutes (4.9 min measured on a 4-core cloud VM). Later runs start in a few seconds because the data and models already exist. If a model file is missing or cannot be loaded (for example a corrupted copy), it is rebuilt automatically. If a download fails, setup stops with the file name; run the same command again and it resumes.

```bash
python -m src.deploy --setup-only     # fetch + train, do not start the server (used by CI)
python -m src.deploy --retrain        # rebuild both models from the data on disk
python -m src.deploy --refresh-data   # re-download everything, then retrain
python -m src.web.train_web --feedback   # retrain the web model including analyst TP/FP labels
```
Set `AUTO_SETUP=false` to skip the automatic setup (for example when you bake models into a container image yourself).

Then open **Sites & Setup**, create a site, copy the API key (shown once), and follow [docs/INTEGRATION.md](docs/INTEGRATION.md) for nginx mirror / Apache log shipping. Dataset sources and licences: [docs/DATASETS.md](docs/DATASETS.md).

## Tests
```bash
python -m src.deploy --setup-only   # once, so the models exist
pytest tests -q
```
Tests that need the trained models are skipped until the models exist.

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
tools/mirror_proxy.py copies a site's traffic to the SOC (testing, no nginx needed)
Demo_Sites/         morrow_market: sample shop to test against
src/bootstrap.py     one-command setup used by deploy (fetch -> train -> start)
scripts/fetch_datasets.py   dataset downloader (called by deploy)
data/ models/   empty in git; filled by deploy
docs/  tests/  notebooks/
```
