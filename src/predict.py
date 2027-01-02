"""Fast, singleton inference engine supporting single-flow TreeSHAP and batch triage."""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

from src.config import settings
from src.explain import compute_severity, explain_single_prediction, extract_ioc_findings
from src.features import DEFAULT_CATEGORIES, NSL_KDD_FEATURES
from src.preprocess import normalize_input_df
from src.security import verify_model_integrity


class ThreatInferenceEngine:
    """Thread-safe singleton wrapper around the trained ensemble bundle."""

    def __init__(
        self,
        bundle_path: Path | None = None,
        metadata_path: Path | None = None,
        verify_integrity: bool = True,
    ) -> None:
        self.bundle_path = bundle_path or settings.model_bundle_path
        self.metadata_path = metadata_path or settings.metadata_path
        self._lock = threading.RLock()
        self._meta_cache: dict[str, Any] | None = None
        self._meta_mtime: float = -1.0
        if not self.bundle_path.exists():
            raise FileNotFoundError(
                f"Trained model bundle not found at {self.bundle_path}. Run `python -m src.train` first."
            )
        if verify_integrity:
            ok, reason = verify_model_integrity(
                self.bundle_path,
                model_dir=self.bundle_path.parent,
                allow_unverified=settings.allow_unverified_models,
            )
            if not ok:
                raise RuntimeError(f"Refusing to load model bundle (integrity check failed): {reason}")
        bundle = joblib.load(self.bundle_path)
        self.preprocessor = bundle["preprocessor"]
        self.feature_names: list[str] = bundle["feature_names"]
        self.models: dict[str, Any] = bundle["models"]
        self.weights: dict[str, float] = bundle["weights"]
        self.threshold: float = float(bundle.get("optimal_threshold", 0.50))
        self.category_clf = bundle.get("category_classifier")
        self.category_encoder = bundle.get("category_encoder")
        self.categorical_vocab: dict[str, list[str]] = bundle.get("categorical_vocab", DEFAULT_CATEGORIES)
        self.version: str = bundle.get("version", "2.0.0")
        # Avoid thread-pool spawn overhead during low-latency single-flow scoring
        for m in self.models.values():
            if hasattr(m, "n_jobs"):
                m.n_jobs = 1
        if self.category_clf is not None and hasattr(self.category_clf, "n_jobs"):
            self.category_clf.n_jobs = 1

    def get_metadata(self) -> dict[str, Any]:
        if not self.metadata_path.exists():
            return {"version": self.version, "optimal_threshold": self.threshold}
        try:
            mtime = self.metadata_path.stat().st_mtime
            if self._meta_cache is not None and mtime == self._meta_mtime:
                return dict(self._meta_cache)
            data = json.loads(self.metadata_path.read_text(encoding="utf-8"))
            self._meta_cache = data
            self._meta_mtime = mtime
            return dict(data)
        except Exception:
            return {"version": self.version, "optimal_threshold": self.threshold}

    def _predict_probabilities(self, X_tx: np.ndarray) -> tuple[np.ndarray, dict[str, np.ndarray]]:
        per_model: dict[str, np.ndarray] = {}
        ens_prob = np.zeros(X_tx.shape[0], dtype=np.float64)
        for name, weight in self.weights.items():
            p = self.models[name].predict_proba(X_tx)[:, 1]
            per_model[name] = p
            ens_prob += weight * p
        return np.clip(ens_prob, 0.0, 1.0), per_model

    def _predict_categories(self, X_tx: np.ndarray) -> list[str]:
        if self.category_clf is None or self.category_encoder is None:
            return ["Anomaly"] * X_tx.shape[0]
        encoded = self.category_clf.predict(X_tx)
        labels = [str(lbl) for lbl in self.category_encoder.inverse_transform(encoded)]
        return labels

    def predict_one(self, payload: dict[str, Any]) -> dict[str, Any]:
        t0 = time.perf_counter()
        df_norm = normalize_input_df(payload)
        raw_row = df_norm.iloc[0].to_dict()
        X_tx = self.preprocessor.transform(df_norm)

        with self._lock:
            ens_prob_arr, per_model = self._predict_probabilities(X_tx)
            prob = float(ens_prob_arr[0])
            pred = int(prob >= self.threshold)

            raw_cat = self._predict_categories(X_tx)[0]
            if pred == 1 and raw_cat == "Normal":
                raw_cat = "Anomaly"
            attack_category = raw_cat if pred == 1 else "Normal"

            explanation = explain_single_prediction(
                xgb_model=self.models["xgboost"],
                X_transformed=X_tx,
                feature_names=self.feature_names,
                raw_row=raw_row,
                prediction=pred,
                probability=prob,
                attack_category=attack_category,
                top_k=8,
            )

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        model_votes = {
            name: round(float(arr[0]) * 100.0, 2)
            for name, arr in per_model.items()
        }

        return {
            "prediction": pred,
            "label": "Threat" if pred == 1 else "Normal",
            "probability": round(prob, 4),
            "confidence": round(prob if pred == 1 else (1.0 - prob), 4),
            "risk_score": explanation["risk_score"],
            "severity": explanation["severity"],
            "attack_category": explanation["attack_category"],
            "threshold": self.threshold,
            "latency_ms": latency_ms,
            "model_votes": model_votes,
            "summary": explanation["summary"],
            "top_factors": explanation["top_factors"],
            "ioc_findings": explanation["ioc_findings"],
            "mitigation": explanation["mitigation"],
            "normalized_input": raw_row,
        }

    def predict_batch(self, raw_df: pd.DataFrame, max_rows: int = 5000) -> dict[str, Any]:
        t0 = time.perf_counter()
        if raw_df is None or len(raw_df) == 0:
            return {
                "total_flows": 0,
                "truncated": False,
                "threats_detected": 0,
                "normal_flows": 0,
                "severity_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
                "category_counts": {},
                "latency_ms": 0.0,
                "flows": [],
            }
        limited = raw_df.head(max_rows).copy()
        df_norm = normalize_input_df(limited)
        X_tx = self.preprocessor.transform(df_norm)

        with self._lock:
            ens_probs, _ = self._predict_probabilities(X_tx)
            preds = (ens_probs >= self.threshold).astype(int)
            raw_cats = self._predict_categories(X_tx)

        records: list[dict[str, Any]] = []
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        category_counts: dict[str, int] = {}

        for i in range(len(df_norm)):
            prob = float(ens_probs[i])
            pred = int(preds[i])
            risk_score = round(prob * 100.0, 2)
            severity = compute_severity(risk_score, pred)
            cat = raw_cats[i]
            if pred == 1 and cat == "Normal":
                cat = "Anomaly"
            final_cat = cat if pred == 1 else "Normal"

            severity_counts[severity] += 1
            category_counts[final_cat] = category_counts.get(final_cat, 0) + 1

            row_dict = df_norm.iloc[i].to_dict()
            iocs = extract_ioc_findings(row_dict)
            records.append({
                "row_index": i + 1,
                "prediction": pred,
                "label": "Threat" if pred == 1 else "Normal",
                "probability": round(prob, 4),
                "risk_score": risk_score,
                "severity": severity,
                "attack_category": final_cat,
                "protocol_type": row_dict["protocol_type"],
                "service": row_dict["service"],
                "flag": row_dict["flag"],
                "src_bytes": row_dict["src_bytes"],
                "dst_bytes": row_dict["dst_bytes"],
                "ioc_summary": iocs[0] if iocs else ("Behavioral ML signature" if pred == 1 else "Baseline traffic"),
                "input": row_dict,
            })

        # Prioritize highest risk flows first
        records.sort(key=lambda r: r["risk_score"], reverse=True)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        threat_total = int(preds.sum())

        return {
            "total_flows": len(records),
            "truncated": len(raw_df) > max_rows,
            "threats_detected": threat_total,
            "normal_flows": len(records) - threat_total,
            "severity_counts": severity_counts,
            "category_counts": category_counts,
            "latency_ms": latency_ms,
            "flows": records,
        }


_ENGINE_LOCK = threading.Lock()
_ENGINE_INSTANCE: ThreatInferenceEngine | None = None


def get_engine() -> ThreatInferenceEngine:
    global _ENGINE_INSTANCE
    if _ENGINE_INSTANCE is None:
        with _ENGINE_LOCK:
            if _ENGINE_INSTANCE is None:
                _ENGINE_INSTANCE = ThreatInferenceEngine()
    return _ENGINE_INSTANCE


def reset_engine() -> None:
    global _ENGINE_INSTANCE
    with _ENGINE_LOCK:
        _ENGINE_INSTANCE = None


if __name__ == "__main__":
    from src.features import SCENARIO_PRESETS

    engine = get_engine()
    for key, preset in SCENARIO_PRESETS.items():
        res = engine.predict_one(preset["payload"])
        print(
            f"[{key}] expected={preset['badge']} -> pred={res['label']} "
            f"cat={res['attack_category']} risk={res['risk_score']}% "
            f"sev={res['severity']} ({res['latency_ms']} ms)"
        )
