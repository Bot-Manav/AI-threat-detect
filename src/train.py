"""Model training, multi-model benchmarking, calibration, and ensemble bundling."""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    brier_score_loss,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier

from src.config import settings
from src.data_loader import add_target_columns, ensure_datasets
from src.features import CATEGORICAL_FEATURES, NSL_KDD_FEATURES
from src.preprocess import build_preprocessor, get_transformed_feature_names
from src.security import atomic_joblib_dump, atomic_write_text, update_model_checksum

ENSEMBLE_WEIGHTS: dict[str, float] = {
    "xgboost": 0.35,
    "lightgbm": 0.35,
    "random_forest": 0.15,
    "hist_gb": 0.15,
}


def _expected_calibration_error(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 10) -> float:
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(y_true)
    if n == 0:
        return 0.0
    for i in range(n_bins):
        lo, hi = bins[i], bins[i + 1]
        mask = (y_prob >= lo) & (y_prob <= hi if i == n_bins - 1 else y_prob < hi)
        if np.any(mask):
            ece += (np.sum(mask) / n) * abs(float(np.mean(y_prob[mask])) - float(np.mean(y_true[mask])))
    return round(float(ece), 4)


def _compute_metrics(y_true: np.ndarray, y_prob: np.ndarray, threshold: float) -> dict[str, Any]:
    y_pred = (y_prob >= threshold).astype(int)
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = [int(v) for v in cm.ravel()]
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4),
        "pr_auc": round(float(average_precision_score(y_true, y_prob)), 4),
        "brier": round(float(brier_score_loss(y_true, np.clip(y_prob, 0.0, 1.0))), 4),
        "ece": _expected_calibration_error(y_true, np.clip(y_prob, 0.0, 1.0)),
        "fpr": round(float(fp / max(fp + tn, 1)), 4),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "threshold": round(float(threshold), 4),
    }


def _find_optimal_threshold(y_true: np.ndarray, y_prob: np.ndarray) -> float:
    """Tune decision threshold on validation split maximizing F1."""
    best_thresh = 0.50
    best_f1 = -1.0
    for thresh in np.linspace(0.25, 0.75, 51):
        score = f1_score(y_true, (y_prob >= thresh).astype(int), zero_division=0)
        if score > best_f1:
            best_f1 = score
            best_thresh = float(thresh)
    return round(best_thresh, 4)


def _ensemble_proba(models: dict[str, Any], X_tx: np.ndarray) -> np.ndarray:
    prob = np.zeros(X_tx.shape[0], dtype=np.float64)
    for name, weight in ENSEMBLE_WEIGHTS.items():
        prob += weight * models[name].predict_proba(X_tx)[:, 1]
    return np.clip(prob, 0.0, 1.0)


def train_and_benchmark() -> dict[str, Any]:
    t0 = time.perf_counter()
    raw_train, raw_test, source = ensure_datasets(settings.data_dir)
    # Deduplicate on features + binary target so conflicting labels are not silently merged blindly
    train_df = add_target_columns(raw_train).drop_duplicates(subset=NSL_KDD_FEATURES + ["target"]).reset_index(drop=True)
    test_df = add_target_columns(raw_test) if raw_test is not None else None

    X_full = train_df[NSL_KDD_FEATURES]
    y_full = train_df["target"].to_numpy()
    cat_full = train_df["attack_category"].astype(str).to_numpy()

    X_tr, X_val, y_tr, y_val, cat_tr, cat_val = train_test_split(
        X_full, y_full, cat_full, test_size=0.20, random_state=42, stratify=y_full
    )

    preprocessor = build_preprocessor()
    X_tr_tx = preprocessor.fit_transform(X_tr)
    X_val_tx = preprocessor.transform(X_val)
    feature_names = get_transformed_feature_names(preprocessor)

    pos_count = int((y_tr == 1).sum())
    neg_count = int((y_tr == 0).sum())
    scale_pos = max(neg_count / max(pos_count, 1), 0.1)

    models: dict[str, Any] = {
        "random_forest": RandomForestClassifier(
            n_estimators=220,
            max_depth=24,
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            random_state=42,
            n_jobs=settings.n_jobs,
        ),
        "hist_gb": HistGradientBoostingClassifier(
            max_iter=300,
            learning_rate=0.06,
            max_leaf_nodes=63,
            min_samples_leaf=20,
            l2_regularization=0.5,
            class_weight="balanced",
            random_state=42,
        ),
        "xgboost": XGBClassifier(
            n_estimators=350,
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
            n_jobs=settings.n_jobs,
        ),
        "lightgbm": LGBMClassifier(
            n_estimators=350,
            num_leaves=63,
            learning_rate=0.06,
            subsample=0.85,
            subsample_freq=1,
            colsample_bytree=0.8,
            reg_lambda=2.0,
            class_weight="balanced",
            random_state=42,
            n_jobs=settings.n_jobs,
            verbose=-1,
        ),
    }

    val_benchmarks: dict[str, Any] = {}
    for name, clf in models.items():
        fit_t0 = time.perf_counter()
        clf.fit(X_tr_tx, y_tr)
        train_sec = round(time.perf_counter() - fit_t0, 2)
        val_prob = clf.predict_proba(X_val_tx)[:, 1]
        metrics = _compute_metrics(y_val, val_prob, threshold=0.50)
        metrics["train_seconds"] = train_sec
        val_benchmarks[name] = metrics

    ens_val_prob = _ensemble_proba(models, X_val_tx)
    optimal_threshold = _find_optimal_threshold(y_val, ens_val_prob)
    val_benchmarks["ensemble"] = _compute_metrics(y_val, ens_val_prob, threshold=optimal_threshold)
    val_benchmarks["ensemble"]["train_seconds"] = round(sum(m["train_seconds"] for m in val_benchmarks.values() if "train_seconds" in m), 2)

    # Multi-class attack category classifier (for Normal/DoS/Probe/R2L/U2R labeling)
    cat_encoder = LabelEncoder()
    y_cat_tr = cat_encoder.fit_transform(cat_tr)
    category_clf = LGBMClassifier(
        n_estimators=220,
        num_leaves=48,
        learning_rate=0.07,
        subsample=0.85,
        subsample_freq=1,
        colsample_bytree=0.8,
        class_weight="balanced",
        random_state=42,
        n_jobs=settings.n_jobs,
        verbose=-1,
    )
    category_clf.fit(X_tr_tx, y_cat_tr)
    cat_val_pred = cat_encoder.inverse_transform(category_clf.predict(X_val_tx))
    cat_val_f1 = round(float(f1_score(cat_val, cat_val_pred, average="macro", zero_division=0)), 4)

    # Evaluate on official hold-out KDDTest+ if available
    test_benchmarks: dict[str, Any] = {}
    if test_df is not None and len(test_df) > 0:
        X_test_tx = preprocessor.transform(test_df[NSL_KDD_FEATURES])
        y_test = test_df["target"].to_numpy()
        for name, clf in models.items():
            t_prob = clf.predict_proba(X_test_tx)[:, 1]
            test_benchmarks[name] = _compute_metrics(y_test, t_prob, threshold=0.50)
        ens_test_prob = _ensemble_proba(models, X_test_tx)
        test_benchmarks["ensemble"] = _compute_metrics(y_test, ens_test_prob, threshold=optimal_threshold)

    # Global top feature importances from XGBoost + LightGBM average
    xgb_imp = models["xgboost"].feature_importances_
    lgb_imp = models["lightgbm"].feature_importances_
    lgb_imp = lgb_imp / max(lgb_imp.sum(), 1e-9)
    avg_imp = 0.5 * xgb_imp + 0.5 * lgb_imp
    top_idx = np.argsort(avg_imp)[::-1][:15]
    top_features = [
        {"feature": feature_names[int(i)], "importance": round(float(avg_imp[int(i)]), 4)}
        for i in top_idx
    ]

    # Categorical vocabulary extracted directly from training data
    categorical_vocab = {
        col: sorted(train_df[col].astype(str).unique().tolist())
        for col in CATEGORICAL_FEATURES
    }

    settings.model_dir.mkdir(parents=True, exist_ok=True)
    bundle = {
        "version": "2.0.0",
        "preprocessor": preprocessor,
        "feature_names": feature_names,
        "models": models,
        "weights": ENSEMBLE_WEIGHTS,
        "optimal_threshold": optimal_threshold,
        "category_classifier": category_clf,
        "category_encoder": cat_encoder,
        "categorical_vocab": categorical_vocab,
    }
    # Atomic write + SHA-256 manifest update
    atomic_joblib_dump(bundle, settings.model_bundle_path, compress=3)
    bundle_sha256 = update_model_checksum(settings.model_bundle_path, settings.model_dir)

    metadata = {
        "version": "2.0.0",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "dataset_source": source,
        "artifact_sha256": bundle_sha256,
        "train_rows": int(len(X_tr)),
        "val_rows": int(len(X_val)),
        "test_rows": int(len(test_df)) if test_df is not None else 0,
        "transformed_feature_count": len(feature_names),
        "optimal_threshold": optimal_threshold,
        "calibration_note": "Raw class-weighted probabilities; evaluate Brier/ECE before interpreting as real-world probabilities.",
        "category_macro_f1": cat_val_f1,
        "validation_benchmarks": val_benchmarks,
        "test_benchmarks": test_benchmarks,
        "top_global_features": top_features,
        "total_duration_seconds": round(time.perf_counter() - t0, 2),
    }
    atomic_write_text(settings.metadata_path, json.dumps(metadata, indent=2) + "\n")

    print("\n=== Validation Benchmarks ===")
    for name, m in val_benchmarks.items():
        print(f"  {name:<15} acc={m['accuracy']:.4f} f1={m['f1']:.4f} roc_auc={m['roc_auc']:.4f} pr_auc={m['pr_auc']:.4f}")
    if test_benchmarks:
        print("\n=== Official Hold-Out Test Benchmarks ===")
        for name, m in test_benchmarks.items():
            print(f"  {name:<15} acc={m['accuracy']:.4f} f1={m['f1']:.4f} roc_auc={m['roc_auc']:.4f} pr_auc={m['pr_auc']:.4f}")
    print(f"\n[+] Bundle saved to {settings.model_bundle_path}")
    print(f"[+] Metadata saved to {settings.metadata_path}")
    print("\nEnsemble Classification Report (Validation):")
    print(classification_report(y_val, (ens_val_prob >= optimal_threshold).astype(int), digits=4))
    return metadata


if __name__ == "__main__":
    train_and_benchmark()
