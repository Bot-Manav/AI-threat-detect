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
