"""Training, benchmarking, and bundling for the modern UNSW-NB15 network-flow dataset.

Kept separate from the NSL-KDD Flow Inspector model (`src/train.py`) because UNSW-NB15 uses a
different 42-feature schema (proto, service, state + Argus/Bro flow statistics) and 9 modern
attack categories. Zero fabricated column mapping; zero loss of Flow Inspector compatibility.

    python -m src.train_unsw
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder, OneHotEncoder
from xgboost import XGBClassifier

from src.config import settings
from src.security import atomic_joblib_dump, atomic_write_text, update_model_checksum

VERSION = "1.0.0"
UNSW_BUNDLE_NAME = "unsw_flow_bundle.joblib"
UNSW_META_NAME = "unsw_model_metadata.json"
UNSW_DATA_DIR = settings.data_dir / "flow" / "unsw_nb15"
UNSW_TRAIN_FILE = "UNSW_NB15_training-set.csv"
UNSW_TEST_FILE = "UNSW_NB15_testing-set.csv"

CAT_COLS = ["proto", "service", "state"]
DROP_COLS = {"id", "label", "attack_cat"}
ENSEMBLE_WEIGHTS = {"lightgbm": 0.40, "xgboost": 0.40, "hist_gb": 0.20}


def _expected_calibration_error(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 10) -> float:
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    n = len(y_true)
    if n == 0:
        return 0.0
    ece = 0.0
    for i in range(n_bins):
        lo, hi = bins[i], bins[i + 1]
        mk = (y_prob >= lo) & (y_prob <= hi if i == n_bins - 1 else y_prob < hi)
        if np.any(mk):
            ece += (float(mk.sum()) / n) * abs(float(y_prob[mk].mean()) - float(y_true[mk].mean()))
    return round(float(ece), 4)


def _compute_metrics(y_true: np.ndarray, y_prob: np.ndarray, threshold: float) -> dict[str, Any]:
    p_clip = np.clip(y_prob, 0.0, 1.0)
    y_pred = (p_clip >= threshold).astype(int)
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = [int(v) for v in cm.ravel()]
    has_both = len(np.unique(y_true)) == 2
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, p_clip)), 4) if has_both else None,
        "pr_auc": round(float(average_precision_score(y_true, p_clip)), 4) if has_both else None,
        "brier": round(float(brier_score_loss(y_true, p_clip)), 4),
        "ece": _expected_calibration_error(y_true, p_clip),
        "fpr": round(float(fp / max(fp + tn, 1)), 4),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "threshold": round(float(threshold), 4),
    }


def _clean_frame(df: pd.DataFrame) -> pd.DataFrame:
    out = df.copy()
    out.columns = [str(c).strip().lstrip("\ufeff") for c in out.columns]
    if "attack_cat" in out.columns:
        out["attack_cat"] = out["attack_cat"].fillna("Normal").astype(str).str.strip()
        out.loc[out["attack_cat"] == "", "attack_cat"] = "Normal"
    else:
        out["attack_cat"] = np.where(out["label"].astype(int) == 0, "Normal", "Attack")
    out["label"] = pd.to_numeric(out["label"], errors="coerce").fillna(0).astype(int).clip(0, 1)
    for col in CAT_COLS:
        if col in out.columns:
            out[col] = out[col].fillna("-").astype(str).str.strip().str.lower()
            out.loc[out[col] == "", col] = "-"
    return out


def _feature_cols(df: pd.DataFrame) -> tuple[list[str], list[str]]:
    cat_cols = [c for c in CAT_COLS if c in df.columns]
    num_cols = [c for c in df.columns if c not in DROP_COLS and c not in cat_cols]
    return cat_cols, num_cols


def _numeric_sanitize(df: pd.DataFrame, num_cols: list[str]) -> pd.DataFrame:
    out = df.copy()
    for c in num_cols:
        out[c] = pd.to_numeric(out[c], errors="coerce").replace([np.inf, -np.inf], np.nan)
    return out


def _build_preprocessor(cat_cols: list[str], num_cols: list[str]) -> ColumnTransformer:
    transformers: list[tuple[str, Any, list[str]]] = []
    if cat_cols:
        transformers.append((
            "cat",
            OneHotEncoder(handle_unknown="ignore", sparse_output=False, dtype=np.float32),
            cat_cols,
        ))
    transformers.append((
        "num",
        Pipeline([("impute", SimpleImputer(strategy="median"))]),
        num_cols,
    ))
    return ColumnTransformer(transformers=transformers, remainder="drop", verbose_feature_names_out=False)


def _ensemble_proba(models: dict[str, Any], X_tx: np.ndarray) -> np.ndarray:
    prob = np.zeros(X_tx.shape[0], dtype=np.float64)
    for name, weight in ENSEMBLE_WEIGHTS.items():
        prob += weight * models[name].predict_proba(X_tx)[:, 1]
    return np.clip(prob, 0.0, 1.0)


def _find_threshold(y_true: np.ndarray, y_prob: np.ndarray) -> float:
    best_t, best_f1 = 0.50, -1.0
    for t in np.linspace(0.25, 0.75, 51):
        s = f1_score(y_true, (y_prob >= t).astype(int), zero_division=0)
        if s > best_f1:
            best_f1, best_t = float(s), float(t)
    return round(best_t, 4)


def train_unsw(
    data_dir: Path | None = None,
    model_dir: Path | None = None,
    n_jobs: int | None = None,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    d = data_dir or (settings.data_dir / "flow" / "unsw_nb15")
    m_dir = model_dir or settings.model_dir
    train_path = d / UNSW_TRAIN_FILE
    test_path = d / UNSW_TEST_FILE
    if not train_path.exists():
        raise FileNotFoundError(
            f"UNSW-NB15 training file not found at {train_path}. "
            "Run `python scripts/fetch_datasets.py --only flow_extra` first."
        )

    eff_jobs = n_jobs if n_jobs is not None else settings.n_jobs
    train_df = _clean_frame(pd.read_csv(train_path, low_memory=False))
    test_df = _clean_frame(pd.read_csv(test_path, low_memory=False)) if test_path.exists() else None

    cat_cols, num_cols = _feature_cols(train_df)
    feat_cols = cat_cols + num_cols
    train_df = _numeric_sanitize(train_df, num_cols)
    if test_df is not None:
        for col in feat_cols:
            if col not in test_df.columns:
                test_df[col] = "-" if col in cat_cols else np.nan
        test_df = _numeric_sanitize(test_df, num_cols)

    # Deduplicate on features + label so conflicting labels are not arbitrarily merged
    train_df = train_df.drop_duplicates(subset=feat_cols + ["label"]).reset_index(drop=True)
    X_full = train_df[feat_cols]
    y_full = train_df["label"].to_numpy()
    cat_full = train_df["attack_cat"].astype(str).to_numpy()

    X_tr, X_val, y_tr, y_val, cat_tr, cat_val = train_test_split(
        X_full, y_full, cat_full, test_size=0.20, random_state=42, stratify=y_full
    )

    preprocessor = _build_preprocessor(cat_cols, num_cols)
    X_tr_tx = preprocessor.fit_transform(X_tr)
    X_val_tx = preprocessor.transform(X_val)
    feature_names = [str(n) for n in preprocessor.get_feature_names_out()]

    pos_count = int((y_tr == 1).sum())
    neg_count = int((y_tr == 0).sum())
    scale_pos = max(neg_count / max(pos_count, 1), 0.1)

    models: dict[str, Any] = {
        "lightgbm": LGBMClassifier(
            n_estimators=300,
            num_leaves=63,
            learning_rate=0.06,
            subsample=0.85,
            subsample_freq=1,
            colsample_bytree=0.8,
            reg_lambda=2.0,
            class_weight="balanced",
            random_state=42,
            n_jobs=eff_jobs,
            verbose=-1,
        ),
        "xgboost": XGBClassifier(
            n_estimators=300,
            max_depth=8,
            learning_rate=0.06,
            subsample=0.85,
            colsample_bytree=0.8,
            reg_lambda=2.0,
            min_child_weight=3,
            scale_pos_weight=scale_pos,
            eval_metric="logloss",
            tree_method="hist",
            random_state=42,
            n_jobs=eff_jobs,
        ),
        "hist_gb": HistGradientBoostingClassifier(
            max_iter=250,
            learning_rate=0.06,
            max_leaf_nodes=63,
            min_samples_leaf=20,
            l2_regularization=0.5,
            class_weight="balanced",
            random_state=42,
        ),
    }

    val_benchmarks: dict[str, Any] = {}
    for name, clf in models.items():
        ft0 = time.perf_counter()
        clf.fit(X_tr_tx, y_tr)
        val_prob = clf.predict_proba(X_val_tx)[:, 1]
        m = _compute_metrics(y_val, val_prob, threshold=0.50)
        m["train_seconds"] = round(time.perf_counter() - ft0, 2)
        val_benchmarks[name] = m

    ens_val_prob = _ensemble_proba(models, X_val_tx)
    optimal_threshold = _find_threshold(y_val, ens_val_prob)
    val_benchmarks["ensemble"] = _compute_metrics(y_val, ens_val_prob, threshold=optimal_threshold)

    # Multi-class attack category classifier (trained on training split labels)
    cat_encoder = LabelEncoder()
    y_cat_tr = cat_encoder.fit_transform(cat_tr)
    category_clf = LGBMClassifier(
        n_estimators=200,
        num_leaves=48,
        learning_rate=0.07,
        subsample=0.85,
        subsample_freq=1,
        colsample_bytree=0.8,
        class_weight="balanced",
        random_state=42,
        n_jobs=eff_jobs,
        verbose=-1,
    )
    category_clf.fit(X_tr_tx, y_cat_tr)
    cat_val_pred = cat_encoder.inverse_transform(category_clf.predict(X_val_tx))
    cat_val_f1 = round(float(f1_score(cat_val, cat_val_pred, average="macro", zero_division=0)), 4)

    test_benchmarks: dict[str, Any] = {}
    cat_test_f1: float | None = None
    if test_df is not None and len(test_df) > 0:
        X_test_tx = preprocessor.transform(test_df[feat_cols])
        y_test = test_df["label"].to_numpy()
        for name, clf in models.items():
            t_prob = clf.predict_proba(X_test_tx)[:, 1]
            test_benchmarks[name] = _compute_metrics(y_test, t_prob, threshold=0.50)
        ens_test_prob = _ensemble_proba(models, X_test_tx)
        test_benchmarks["ensemble"] = _compute_metrics(y_test, ens_test_prob, threshold=optimal_threshold)
        known_mask = test_df["attack_cat"].isin(set(cat_encoder.classes_))
        if known_mask.any():
            ct_pred = cat_encoder.inverse_transform(category_clf.predict(X_test_tx[known_mask.to_numpy()]))
            cat_test_f1 = round(float(f1_score(test_df.loc[known_mask, "attack_cat"], ct_pred, average="macro", zero_division=0)), 4)

    m_dir.mkdir(parents=True, exist_ok=True)
    bundle_path = m_dir / UNSW_BUNDLE_NAME
    meta_path = m_dir / UNSW_META_NAME
    bundle = {
        "version": VERSION,
        "dataset": "UNSW-NB15",
        "preprocessor": preprocessor,
        "feature_columns": feat_cols,
        "categorical_columns": cat_cols,
        "numeric_columns": num_cols,
        "feature_names": feature_names,
        "models": models,
        "weights": ENSEMBLE_WEIGHTS,
        "optimal_threshold": optimal_threshold,
        "category_classifier": category_clf,
        "category_encoder": cat_encoder,
    }
    atomic_joblib_dump(bundle, bundle_path, compress=3)
    sha256 = update_model_checksum(bundle_path, m_dir)

    metadata: dict[str, Any] = {
        "version": VERSION,
        "dataset": "UNSW-NB15",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "artifact_sha256": sha256,
        "train_rows": int(len(X_tr)),
        "val_rows": int(len(X_val)),
        "test_rows": int(len(test_df)) if test_df is not None else 0,
        "transformed_feature_count": len(feature_names),
        "optimal_threshold": optimal_threshold,
        "category_classes": [str(c) for c in cat_encoder.classes_],
        "category_macro_f1_val": cat_val_f1,
        "category_macro_f1_test": cat_test_f1,
        "validation_benchmarks": val_benchmarks,
        "test_benchmarks": test_benchmarks,
        "calibration_note": "Class-weighted probabilities; inspect Brier/ECE and hold-out test_benchmarks before interpreting as probabilities.",
        "total_duration_seconds": round(time.perf_counter() - t0, 2),
    }
    atomic_write_text(meta_path, json.dumps(metadata, indent=2) + "\n")

    print("\n=== UNSW-NB15 Validation Benchmarks ===")
    for name, m in val_benchmarks.items():
        print(f"  {name:<12} acc={m['accuracy']:.4f} f1={m['f1']:.4f} fpr={m['fpr']:.4f} brier={m['brier']:.4f}")
    if test_benchmarks:
        print("\n=== UNSW-NB15 Official Hold-Out Test Benchmarks ===")
        for name, m in test_benchmarks.items():
            print(f"  {name:<12} acc={m['accuracy']:.4f} f1={m['f1']:.4f} fpr={m['fpr']:.4f} brier={m['brier']:.4f}")
    print(f"\n[+] Bundle saved to {bundle_path}")
    print(f"[+] Metadata saved to {meta_path}")
    return metadata


if __name__ == "__main__":
    train_unsw()
