# Evaluation — honest numbers

## Web request detector (`models/web_model_metadata.json`)
- Random-split validation (193k rows): AUC 0.990, recall 0.87, precision 0.99, FPR 0.2%. **Optimistic** — same sources in train and validation.
- Leave-one-source-out (the realistic "new website" case):
  - held-out CSIC: ML AUC 0.73, signatures AUC 0.64 (CSIC "anomalous" mostly typos/tampering, not injections)
  - held-out ECML: signatures AUC 0.85 FPR 0.4%; **ML alone FPR 0.79** → domain shift is large
  - held-out payload files: ML AUC 0.998, recall 0.88, FPR 0
- Hence the design: signatures are primary (FPR ≈0 on CSIC/ECML/synthetic normals, 0.26 ms/req), ML is a second opinion
  (ML-only alerts capped at MEDIUM), per-site calibration after a learning period, analyst TP/FP feedback retraining.
- Caveats: the synthetic benign set is ours; ECML headers were masked; expect to tune on your own traffic. Not a replacement for a WAF.

## Flow model (NSL-KDD)
Duplicates removed before training. Validation ≈0.9996 acc (in-distribution, inflated). Official KDDTest+: acc 0.80, precision 0.97, recall 0.67, ROC-AUC 0.973.
KDDTest+ contains attack variants absent from training, which is why accuracy plateaus near 80% for essentially every model on this benchmark.

## v3.1 additions: what was and was not measured
- New signature rules (SSRF variants, 10 CVE patterns, open redirect, prototype pollution) were re-run against the same normal-traffic sets: false-positive rate unchanged
  (CSIC normal 0.0%, ECML normal 0.4%, synthetic benign 0.02%).
- They are covered by unit tests with representative payloads, **not** measured on a labelled dataset (none is freely available for these classes), so recall on real-world variants is unknown.
- Behaviour detectors (credential stuffing, enumeration, scraper) are threshold-based and unit-tested; thresholds are env-tunable (`STUFFING_USERS_PER_5MIN`, `ENUM_IDS_PER_MIN`, `SCRAPER_PATHS_PER_MIN`). Tune them on your traffic.
- Reputation/geo come from public feeds and are only as accurate as those feeds (country-level; VPN/CDN/NAT users can appear as the provider's country).


> Models are trained on your machine by `python -m src.deploy`, so figures can differ by a small amount from run to run (a fresh clean-folder run measured val AUC 0.9895, FPR 0.2%, recall 86.9% on the random split).
