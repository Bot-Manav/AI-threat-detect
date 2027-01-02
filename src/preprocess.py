"""Feature engineering, input normalization, and leak-free preprocessing pipeline."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from scipy.io import arff
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder, OneHotEncoder

from src.config import settings
from src.features import (
    CATEGORICAL_FEATURES,
    NSL_KDD_FEATURES,
    default_flow_payload,
)

ENGINEERED_FEATURES: list[str] = [
    "log_duration",
    "log_src_bytes",
    "log_dst_bytes",
    "log_total_bytes",
    "byte_ratio",
    "error_rate_composite",
    "rerror_rate_composite",
    "priv_risk_score",
    "login_anomaly_score",
    "srv_mismatch_score",
]

NUMERIC_BASE_FEATURES: list[str] = [
    col for col in NSL_KDD_FEATURES if col not in CATEGORICAL_FEATURES
]


def normalize_input_df(raw: pd.DataFrame | dict[str, Any] | list[dict[str, Any]]) -> pd.DataFrame:
    """Coerce dict, list of dicts, or DataFrame into canonical 41-feature DataFrame."""
    if isinstance(raw, dict):
        df = pd.DataFrame([raw])
    elif isinstance(raw, list):
        df = pd.DataFrame(raw)
    else:
        df = raw.copy()

    defaults = default_flow_payload()
    for col in NSL_KDD_FEATURES:
        if col not in df.columns:
            df[col] = defaults[col]

    df = df[NSL_KDD_FEATURES].copy()

    for cat in CATEGORICAL_FEATURES:
        df[cat] = df[cat].fillna(defaults[cat]).astype(str).str.strip()
        if cat in ("protocol_type", "service"):
            df[cat] = df[cat].str.lower()
        elif cat == "flag":
            df[cat] = df[cat].str.upper()
        df.loc[df[cat] == "", cat] = defaults[cat]

    _rate_cols = {
        "serror_rate", "srv_serror_rate", "rerror_rate", "srv_rerror_rate",
        "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate",
        "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
        "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
        "dst_host_serror_rate", "dst_host_srv_serror_rate",
        "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
        "land", "logged_in", "is_host_login", "is_guest_login", "root_shell",
    }
    for num_col in NUMERIC_BASE_FEATURES:
        df[num_col] = pd.to_numeric(df[num_col], errors="coerce").fillna(defaults[num_col])
        upper = 1.0 if num_col in _rate_cols else 1e12
        df[num_col] = df[num_col].replace([np.inf, -np.inf], defaults[num_col]).clip(lower=0, upper=upper)

    return df


class FeatureEngineer(BaseEstimator, TransformerMixin):
    """Deterministic domain-specific feature engineering for NSL-KDD traffic flows."""

    def fit(self, X: pd.DataFrame, y: Any = None) -> "FeatureEngineer":
        return self

    def transform(self, X: pd.DataFrame) -> pd.DataFrame:
        df = normalize_input_df(X)

        duration = df["duration"].clip(lower=0)
        src_bytes = df["src_bytes"].clip(lower=0, upper=1e12)
        dst_bytes = df["dst_bytes"].clip(lower=0, upper=1e12)

        df["log_duration"] = np.log1p(duration)
        df["log_src_bytes"] = np.log1p(src_bytes)
        df["log_dst_bytes"] = np.log1p(dst_bytes)
        df["log_total_bytes"] = np.log1p(src_bytes + dst_bytes)
        df["byte_ratio"] = np.log1p((src_bytes + 1.0) / (dst_bytes + 1.0))

        df["error_rate_composite"] = (
            df["serror_rate"]
            + df["srv_serror_rate"]
            + df["dst_host_serror_rate"]
            + df["dst_host_srv_serror_rate"]
        ) / 4.0

        df["rerror_rate_composite"] = (
            df["rerror_rate"]
            + df["srv_rerror_rate"]
            + df["dst_host_rerror_rate"]
            + df["dst_host_srv_rerror_rate"]
        ) / 4.0

        df["priv_risk_score"] = (
            df["root_shell"] * 3.0
            + df["su_attempted"] * 2.0
            + df["num_root"]
            + df["num_file_creations"]
            + df["num_shells"]
            + df["num_compromised"]
        )

        df["login_anomaly_score"] = (
            df["num_failed_logins"] * 2.5
            + (1.0 - df["logged_in"].clip(0, 1)) * (df["hot"] + df["is_guest_login"] * 1.5)
        )

        df["srv_mismatch_score"] = (
            df["diff_srv_rate"] + df["dst_host_diff_srv_rate"]
        ) / 2.0

        return df


def build_preprocessor() -> Pipeline:
    """Create the leak-free preprocessing pipeline (FeatureEngineer + ColumnTransformer)."""
    all_numeric = NUMERIC_BASE_FEATURES + ENGINEERED_FEATURES
    cat_cols = list(CATEGORICAL_FEATURES)

    col_tx = ColumnTransformer(
        transformers=[
            (
                "cat",
                OneHotEncoder(handle_unknown="ignore", sparse_output=False, dtype=np.float32),
                cat_cols,
            ),
            (
                "num",
                SimpleImputer(strategy="median"),
                all_numeric,
            ),
        ],
        remainder="drop",
        verbose_feature_names_out=False,
    )

    return Pipeline(
        steps=[
            ("engineer", FeatureEngineer()),
            ("encode", col_tx),
        ]
    )


def get_transformed_feature_names(preprocessor: Pipeline) -> list[str]:
    """Extract clean human-readable feature names from a fitted preprocessor."""
    col_tx: ColumnTransformer = preprocessor.named_steps["encode"]
    return [str(name) for name in col_tx.get_feature_names_out()]


# --- Backward-compatible helpers for legacy scripts/CLI ---
def load_arff(filepath: str | Path) -> pd.DataFrame:
    """Load ARFF file and decode byte strings."""
    data, _ = arff.loadarff(filepath)
    df = pd.DataFrame(data)
    for col in df.select_dtypes(include=["object"]).columns:
        df[col] = df[col].apply(lambda x: x.decode() if isinstance(x, bytes) else x)
    return df


def preprocess_dataframe(df: pd.DataFrame, label_col: str = "class") -> tuple[pd.DataFrame, dict[str, LabelEncoder]]:
    """Legacy helper: label-encode categorical columns for flat CSV export."""
    if label_col not in df.columns:
        raise ValueError(f"Required label column '{label_col}' not found in dataset")
    out = df.copy()
    encoders: dict[str, LabelEncoder] = {}
    for col in out.columns:
        if str(out[col].dtype) in ("object", "string", "category"):
            le = LabelEncoder()
            out[col] = le.fit_transform(out[col].astype(str))
            encoders[col] = le
    return out, encoders


def save_csv(df: pd.DataFrame, output_path: str | Path) -> None:
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(output_path, index=False)
    print(f"[+] Preprocessed data saved to {output_path}")


if __name__ == "__main__":
    from src.data_loader import ensure_datasets

    train_df, test_df, source = ensure_datasets(settings.data_dir)
    print(f"[+] Dataset source: {source} | train={train_df.shape}, test={test_df.shape if test_df is not None else None}")
    save_csv(train_df, settings.data_dir / "KDDTrain+Multi.csv")
