"""Train and honestly evaluate the web-request threat model.

    python -m src.web.train_web              # train bundle on ALL available datasets (core + extra + PaTT)
    python -m src.web.train_web --evaluate   # also run the cross-source generalisation study
    python -m src.web.train_web --feedback   # also fold in analyst TP/FP labels from the database
    python -m src.web.train_web --no-extra   # core datasets only (CSIC + ECML + SecLists/fuzzdb)

Training mix (default): CSIC 2010 + ECML/PKDD 2007 + Morzeux/HttpParamsDataset + FWAF
(goodqueries/badqueries) + synthetic modern benign traffic (with hard negatives) +
SecLists/fuzzdb/PayloadsAllTheThings payloads injected into realistic requests.
`python -m src.deploy` fetches everything and runs this automatically.
"""
from __future__ import annotations

import argparse
import json
import logging
import time
import zlib
from collections import Counter
from multiprocessing import Pool, cpu_count
from typing import Any

import joblib
import lightgbm as lgb
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import average_precision_score, brier_score_loss, roc_auc_score
from sklearn.model_selection import GroupKFold, StratifiedKFold, train_test_split

from src.config import settings
from src.security import atomic_joblib_dump, atomic_write_text, update_model_checksum
from src.web.datasets import Labelled, inject_payloads, load_labelled, load_payload_files, synth_benign
from src.web.detector import BUNDLE_NAME, META_NAME, PROFILES
from src.web.http_event import HttpEvent
from src.web.ml_features import NUMERIC_NAMES, numeric_features, numeric_matrix, payload_text
from src.web.signatures import scan_event

log = logging.getLogger("train_web")
VERSION = "3.3.0"
CSIC_ANOMALOUS_WEIGHT = 0.4      # CSIC "anomalous" mixes real attacks with typos/tampering: down-weight
ANALYST_CUSTOM_WEIGHT = 5.0      # Up-weight analyst-collected data so new samples move the boundary
PAYLOAD_CAP_PER_FILE = 1500      # SecLists commix alone has 8k lines; cap so one list cannot dominate


def _featurize_one(ev: HttpEvent):
    hits = scan_event(ev)
    return payload_text(ev), numeric_features(ev, hits)


def featurize(events: list[HttpEvent]) -> tuple[list[str], np.ndarray]:
    procs = max(1, min(cpu_count(), 8))
    if procs > 1 and len(events) > 2000:
        with Pool(procs) as pool:
            res = pool.map(_featurize_one, events, chunksize=500)
    else:
        res = [_featurize_one(e) for e in events]
    return [r[0] for r in res], numeric_matrix([r[1] for r in res])


def build_dataset(seed: int = 3, include_extra: bool = True) -> tuple[list[Labelled], list[str]]:
    """All labelled requests; each carries .source so evaluation can hold sources out."""
    items = load_labelled(include_extra=include_extra)
    if not items:
        raise SystemExit("No datasets found. Run: python scripts/fetch_datasets.py")
    items += [Labelled(e, 0, "normal", "synthetic") for e in synth_benign(40000, seed=seed + 20)]
    rng = np.random.default_rng(seed)
    seen: set[str] = set()
    payload_ids: list[str] = []
    for fid, lst in load_payload_files().items():
        uniq = []
        for fam, pl in lst:
            k = pl.strip().lower()
            if k not in seen:
                seen.add(k)
                uniq.append((fam, pl))
        if len(uniq) > PAYLOAD_CAP_PER_FILE:
            idx = rng.choice(len(uniq), PAYLOAD_CAP_PER_FILE, replace=False)
            uniq = [uniq[i] for i in idx]
        inj = inject_payloads(uniq, per_payload=2, seed=zlib.crc32(fid.encode()) % 100000)
        for x in inj:
            x.source = "payload:" + fid
        items += inj
        payload_ids.append(fid)
    return items, payload_ids


def _sgd(multiclass: bool = False) -> SGDClassifier:
    return SGDClassifier(loss="log_loss", alpha=3e-6, max_iter=15, tol=None,
                         class_weight=None if multiclass else "balanced", random_state=0)


def fit_models(texts: list[str], X_num: np.ndarray, y: np.ndarray, fam: np.ndarray, w: np.ndarray,
               groups: np.ndarray | None = None) -> dict[str, Any]:
    vec = TfidfVectorizer(analyzer="char", ngram_range=(2, 5), min_df=3, max_features=250_000,
                          sublinear_tf=True, dtype=np.float32, lowercase=False)
    Xt = vec.fit_transform(texts)
    oof = np.zeros(len(y))
    if groups is not None and len(set(groups.tolist())) >= 3:
        splitter = GroupKFold(n_splits=3).split(Xt, y, groups)
    else:
        splitter = StratifiedKFold(3, shuffle=True, random_state=0).split(Xt, y)
    for a, b in splitter:
        oof[b] = _sgd().fit(Xt[a], y[a], sample_weight=w[a]).predict_proba(Xt[b])[:, 1]
    text_clf = _sgd().fit(Xt, y, sample_weight=w)
    stacker = lgb.LGBMClassifier(n_estimators=250, num_leaves=31, learning_rate=0.06, subsample=0.8,
                                 subsample_freq=1, colsample_bytree=0.8, n_jobs=settings.n_jobs, verbose=-1, random_state=0)
    stacker.fit(np.column_stack([X_num, oof]), y, sample_weight=w)
    # attack-family classifier (used only to label ML-only detections)
    atk = np.where(y == 1)[0]
    fam_clf = _sgd(multiclass=True).fit(Xt[atk], fam[atk])
    return {"vectorizer": vec, "text_clf": text_clf, "stacker": stacker, "family_clf": fam_clf}


def predict(models: dict[str, Any], texts: list[str], X_num: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    Xt = models["vectorizer"].transform(texts)
    pt = models["text_clf"].predict_proba(Xt)[:, 1]
    return pt, models["stacker"].predict_proba(np.column_stack([X_num, pt]))[:, 1]


def _expected_calibration_error(y: np.ndarray, p: np.ndarray, n_bins: int = 10) -> float:
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    n = len(y)
    if n == 0:
        return 0.0
    ece = 0.0
    for i in range(n_bins):
        lo, hi = bins[i], bins[i + 1]
        mk = (p >= lo) & (p <= hi if i == n_bins - 1 else p < hi)
        if np.any(mk):
            ece += (float(mk.sum()) / n) * abs(float(p[mk].mean()) - float(y[mk].mean()))
    return round(float(ece), 4)


def _metrics(y: np.ndarray, p: np.ndarray, thr: float) -> dict[str, float]:
    p_clip = np.clip(p, 0.0, 1.0)
    pred = p_clip >= thr
    tp = int((pred & (y == 1)).sum()); fp = int((pred & (y == 0)).sum())
    fn = int((~pred & (y == 1)).sum()); tn = int((~pred & (y == 0)).sum())
    return {
        "auc": round(float(roc_auc_score(y, p_clip)), 4),
        "ap": round(float(average_precision_score(y, p_clip)), 4),
        "recall": round(tp / max(tp + fn, 1), 4),
        "precision": round(tp / max(tp + fp, 1), 4),
        "fpr": round(fp / max(fp + tn, 1), 5),
        "brier": round(float(brier_score_loss(y, p_clip)), 4),
        "ece": _expected_calibration_error(y, p_clip),
        "n": int(len(y)),
    }


def evaluate_generalisation(items: list[Labelled], texts, X_num, y, fam, src, w) -> dict[str, Any]:
    """Leave-one-source-out study. This is the number to trust for 'a site the model has never seen'."""
    out: dict[str, Any] = {}
    sig = X_num[:, NUMERIC_NAMES.index("sig_score")]
    for held in ("csic", "ecml", "httpparams", "fwaf"):
        te = np.where(src == held)[0]
        if len(te) == 0:
            continue
        tr = np.where(src != held)[0]
        m = fit_models([texts[i] for i in tr], X_num[tr], y[tr], fam[tr], w[tr])
        _, p = predict(m, [texts[i] for i in te], X_num[te])
        ytr = y[te]
        out[f"held_out_{held}"] = {
            "ml_stack": _metrics(ytr, p, 0.8), "signatures_only": _metrics(ytr, sig[te], 0.5),
            "note": "Trained WITHOUT this source. ML false positives here are the cold-start cost on a brand-new site.",
        }
        log.info("held out %s: %s", held, out[f"held_out_{held}"])
    # held-out payload FILES: train on SecLists-derived, test on fuzzdb-derived (deduped upstream)
    is_pay = np.array([s.startswith("payload:") for s in src])
    sec = np.array(["seclists" in s for s in src]) & is_pay
    fz = is_pay & ~sec
    tr = np.where(~fz)[0]
    te = np.where(fz | (src == "synthetic"))[0]
    # keep synthetic benign test half disjoint from training half
    rng = np.random.default_rng(1)
    syn = np.where(src == "synthetic")[0]
    test_syn = set(rng.choice(syn, len(syn) // 2, replace=False).tolist())
    tr = np.array([i for i in tr if not (src[i] == "synthetic" and i in test_syn)])
    te = np.array([i for i in te if (src[i] != "synthetic") or i in test_syn])
    m = fit_models([texts[i] for i in tr], X_num[tr], y[tr], fam[tr], w[tr])
    _, p = predict(m, [texts[i] for i in te], X_num[te])
    out["held_out_payload_files_fuzzdb"] = {
        "ml_stack": _metrics(y[te], p, 0.8), "signatures_only": _metrics(y[te], sig[te], 0.5),
        "note": "Attack payloads from lists never seen in training, injected into realistic modern requests; benign = held-out synthetic traffic.",
    }
    return out


def run(evaluate: bool = False, use_feedback: bool = False, include_extra: bool = True) -> dict[str, Any]:
    t0 = time.time()
    items, payload_ids = build_dataset(include_extra=include_extra)
    if use_feedback:
        from src.web.retrain import feedback_items
        fb = feedback_items()
        log.info("adding %d analyst-labelled requests", len(fb))
        items += fb
    source_counts = dict(Counter(i.source.split(":")[0] for i in items))
    log.info("dataset: %s", source_counts)
    texts, X_num = featurize([i.event for i in items])
    y = np.array([i.label for i in items]); fam = np.array([i.family for i in items]); src = np.array([i.source for i in items])
    w = np.ones(len(y))
    w[(src == "csic") & (y == 1)] = CSIC_ANOMALOUS_WEIGHT
    w[src == "feedback"] = 5.0
    w[src == "analyst_custom"] = ANALYST_CUSTOM_WEIGHT
    log.info("featurised %d requests in %.0fs", len(y), time.time() - t0)

    metadata: dict[str, Any] = {
        "version": VERSION,
        "trained_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "rows": int(len(y)),
        "sources": source_counts,
        "analyst_custom_rows": int(source_counts.get("analyst_custom", 0)),
        "feedback_rows": int(source_counts.get("feedback", 0)),
        "extra_datasets_included": bool(include_extra),
        "payload_files": payload_ids,
    }
    if evaluate:
        metadata["generalisation"] = evaluate_generalisation(items, texts, X_num, y, fam, src, w)

    # Random split: pick alert thresholds from clean validation traffic, report in-distribution scores.
    # Group rare (source, label) strata (<2 rows, e.g. a single newly added analyst sample) so split never fails.
    idx = np.arange(len(y))
    raw_strata = np.array([f"{s.split(':')[0]}{l}" for s, l in zip(src, y)])
    strata_counts = Counter(raw_strata.tolist())
    grouped_strata = np.array([st if strata_counts[st] >= 2 else f"rare{l}" for st, l in zip(raw_strata, y)])
    grouped_counts = Counter(grouped_strata.tolist())
    if all(c >= 2 for c in grouped_counts.values()):
        strat = grouped_strata
    elif min(Counter(y.tolist()).values()) >= 2:
        strat = y
    else:
        strat = None
    tr, va = train_test_split(idx, test_size=0.15, stratify=strat, random_state=0)
    m_val = fit_models([texts[i] for i in tr], X_num[tr], y[tr], fam[tr], w[tr])
    _, pv = predict(m_val, [texts[i] for i in va], X_num[va])
    ben = pv[(y[va] == 0)]
    thresholds = {name: round(float(max(0.5, np.quantile(ben, prof["thr_q"]))), 4) for name, prof in PROFILES.items()}
    metadata["thresholds"] = thresholds
    metadata["validation_in_distribution"] = _metrics(y[va], pv, thresholds["balanced"])
    per_fam = {}
    for f in sorted(set(fam[va][y[va] == 1])):
        mk = (fam[va] == f) & (y[va] == 1)
        per_fam[f] = round(float((pv[mk] >= thresholds["balanced"]).mean()), 4)
    metadata["validation_recall_by_family"] = per_fam
    log.info("validation: %s", metadata["validation_in_distribution"])

    final = fit_models(texts, X_num, y, fam, w)
    bundle = {**final, "thresholds": thresholds, "version": VERSION, "numeric_names": NUMERIC_NAMES}
    bundle_path = settings.model_dir / BUNDLE_NAME
    atomic_joblib_dump(bundle, bundle_path, compress=3)
    metadata["artifact_sha256"] = update_model_checksum(bundle_path, settings.model_dir)
    metadata["calibration_note"] = "Class-weighted SGD + uncalibrated LightGBM stacker; inspect Brier/ECE and per-source holdouts."
    atomic_write_text(settings.model_dir / META_NAME, json.dumps(metadata, indent=2) + "\n")
    log.info("saved %s (%.1fs total)", bundle_path, time.time() - t0)
    return metadata


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    ap = argparse.ArgumentParser()
    ap.add_argument("--evaluate", action="store_true", help="run leave-one-source-out generalisation study (slow)")
    ap.add_argument("--feedback", action="store_true", help="include analyst true/false-positive labels")
    ap.add_argument("--no-extra", action="store_true", help="train on core datasets only (skip HttpParamsDataset/FWAF)")
    a = ap.parse_args()
    print(json.dumps(run(a.evaluate, a.feedback, include_extra=not a.no_extra), indent=2))
