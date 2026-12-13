# Datasets

`python scripts/fetch_datasets.py` downloads everything below into `data/` and writes `data/MANIFEST.json` (sha256). Raw datasets are not bundled (size, licences).

| Data | Used for | Source / licence |
|---|---|---|
| NSL-KDD (KDDTrain+, KDDTest+) | Flow Inspector model | Tavallaee et al. 2009, UNB; research use |
| HTTP CSIC 2010 (normal, anomalous train/test) | web model | Giménez et al., CSIC; research use |
| ECML/PKDD 2007 Web attacks | web model | ECML/PKDD discovery challenge; research use |
| SecLists payloads (SQLi, XSS, LFI, cmdi, LDAP, XPath, CRLF, XXE, SSTI, recon paths) | attack payload coverage | MIT |
| fuzzdb attack patterns | attack payload coverage + held-out test | GPL-3 (downloaded, not redistributed) |
| Synthetic benign traffic (generated in `src/web/datasets.py`) | benign diversity, hard negatives | ours |

Fetched via GitHub mirrors because other hosts were unreachable from the build sandbox. Recommended additions (not verified/used): CIC-IDS2017/2018 and UNSW-NB15 for flow data;
Kaggle/UNB hosts could not be reached here. Cite the original papers if you publish results.
