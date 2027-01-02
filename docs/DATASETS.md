# Datasets

`python -m src.deploy` (which runs `scripts/fetch_datasets.py`) downloads the core datasets below into `data/` and writes `data/MANIFEST.json` (SHA-256). Raw datasets are not bundled (size, licences).

## Core Datasets (fetched automatically by `python -m src.deploy`)

| Data | Used for | Source / licence |
|---|---|---|
| NSL-KDD (`KDDTrain+`, `KDDTest+`) | Flow Inspector model | Tavallaee et al. 2009, UNB; research use |
| HTTP CSIC 2010 (normal, anomalous train/test) | Web model + FP evaluation | Giménez et al., CSIC; research use |
| ECML/PKDD 2007 Web attacks | Web model + cross-source evaluation | ECML/PKDD discovery challenge; research use |
| SecLists payloads (SQLi, XSS, LFI, CMDi, LDAP, XPath, CRLF, XXE, SSTI, recon paths) | Attack payload coverage | MIT |
| fuzzdb attack patterns | Attack payload coverage + held-out test | GPL-3 (downloaded, not redistributed) |
| DB-IP Lite country (IPv4) | Approximate attack-origin geo | CC BY 4.0, attribution to DB-IP required |
| IPsum, FireHOL level1, Tor exit list | IP reputation enrichment | Unlicense / GPL-2.0 data / community list |
| Natural Earth 110m, world-countries-centroids | Offline world map | Public domain / MIT |
| Synthetic benign traffic (`src/web/datasets.py`) | Benign diversity, hard negatives | Project-authored |

## Additional Free Public Datasets (fetched & trained automatically by `python -m src.deploy`)

All groups below are included automatically when you run **`python -m src.deploy`** (nothing extra required). Set `FETCH_EXTRA_DATASETS=false` to skip them, or fetch a single group manually via `fetch_datasets.py --only <group>`.

| Group | Dataset | Size | Value for accuracy / precision / validation | Source / licence |
|---|---|---|---|---|
| `patt` | **PayloadsAllTheThings** curated Intruder wordlists (NoSQL, SQLi auth/error/time/polyglots, XSS polyglots/BruteLogic, CMDi, traversal, PHP filter `convert.iconv`, SSTI, XXE, LDAP, Spring Boot Actuator) | ~1 MB | Modern signature & payload-recall evaluation; fills NoSQL & PHP filter-chain gaps | MIT (`swisskyrepo/PayloadsAllTheThings`) |
| `web_extra` | **Morzeux/HttpParamsDataset** (`payload_full.csv`) | ~2.0 MB | Real-world HTTP parameter values labeled `norm` vs `anom` (SQLi, XSS, CMDi, path traversal) — ideal for unseen-source validation & calibration | Open-source (`Morzeux/HttpParamsDataset`) |
| `web_extra` | **FWAF** (`goodqueries.txt` + `badqueries.txt`) | ~27.4 MB | Large pool of benign URL queries (reduces false positives!) + diverse malicious URLs | Open-source (`faizann24/Fwaf-Machine-Learning-driven-Web-Application-Firewall`) |
| `flow_extra` | **UNSW-NB15** (`training-set.csv` + `testing-set.csv`) | ~47.7 MB | Modern 49-feature network-flow benchmark (9 attack families: Fuzzers, Analysis, Backdoors, DoS, Exploits, Generic, Reconnaissance, Shellcode, Worms) — trains `models/unsw_flow_bundle.joblib` via `src/train_unsw.py` | UNSW Canberra (`Nir-J/ML-Projects` mirror) |

Optional single-group fetch commands:
```bash
python scripts/fetch_datasets.py --only patt
python scripts/fetch_datasets.py --only web_extra
python scripts/fetch_datasets.py --only flow_extra
```

`src/web/train_web.py` calls `load_labelled(include_extra=True)` by default (use `--no-extra` for core-only), tagging `httpparams` and `fwaf` separately so leave-one-source-out validation stays honest. `src/train_unsw.py` trains the standalone modern UNSW-NB15 ensemble bundle (`models/unsw_flow_bundle.joblib` + `models/unsw_model_metadata.json`) without altering the NSL-KDD Flow Inspector schema.

## Additional Recommended Academic Datasets (manual download required due to registration/size)
- **SR-BH 2020** (Harvard Dataverse): ~907k labeled multi-class HTTP requests mapped to CAPEC/OWASP.
- **CIC-IDS2017 / CSE-CIC-IDS2018** (UNB CIC portal): Multi-day realistic NetFlow captures incl. Monday clean baseline, DDoS, Brute Force, XSS, SQLi, Botnet, Infiltration.
- **OWASP Core Rule Set** (`coreruleset/coreruleset`): Verified live rule definitions for cross-checking false positives and coverage.
- **openappsec/waf-comparison-project**: Public WAF efficacy & false-positive comparison suite.

Cite the original papers and respect upstream licenses when publishing results or redistributing datasets.
