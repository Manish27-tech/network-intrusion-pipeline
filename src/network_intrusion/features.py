"""Feature engineering and preprocessing for network intrusion detection."""

from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from .config import (
    CATEGORICAL_FEATURES,
    ENGINEERED,
    FEATURES,
    NUMERIC_FEATURES,
    NUMERIC_RAW,
)


def build_features(frame: pd.DataFrame) -> pd.DataFrame:
    """Create volume, rate and privilege features from raw connection records."""
    out = frame.copy()
    for column in NUMERIC_RAW:
        out[column] = pd.to_numeric(out[column], errors="coerce").fillna(0.0).clip(lower=0)
    for column in CATEGORICAL_FEATURES:
        out[column] = out[column].astype(str).fillna("unknown")

    out["total_bytes"] = out["src_bytes"] + out["dst_bytes"]
    out["byte_ratio"] = out["src_bytes"] / (out["dst_bytes"] + 1.0)
    out["log_src_bytes"] = np.log1p(out["src_bytes"])
    out["log_dst_bytes"] = np.log1p(out["dst_bytes"])
    out["error_rate"] = out["serror_rate"] + out["rerror_rate"]
    out["srv_error_rate"] = out["srv_serror_rate"] + out["srv_rerror_rate"]
    out["host_error_rate"] = out["dst_host_serror_rate"] + out["dst_host_rerror_rate"]
    out["same_srv_ratio"] = out["same_srv_rate"] / (out["count"] + 1.0)
    out["host_srv_ratio"] = out["dst_host_srv_count"] / (out["dst_host_count"] + 1.0)
    out["connection_intensity"] = out["count"] / (out["duration"] + 1.0)
    out["bytes_per_second"] = out["total_bytes"] / (out["duration"] + 1.0)
    out["privilege_score"] = (
        out["root_shell"] + out["su_attempted"] + out["num_root"] + out["num_compromised"]
    )
    out["file_activity"] = (
        out["num_file_creations"] + out["num_access_files"] + out["num_shells"]
    )
    out["failed_login_ratio"] = out["num_failed_logins"] / (
        out["num_failed_logins"] + out["logged_in"] + 1.0
    )

    out[NUMERIC_FEATURES] = out[NUMERIC_FEATURES].replace([np.inf, -np.inf], np.nan)
    return out


def build_preprocessor() -> ColumnTransformer:
    numeric = Pipeline(
        [
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
        ]
    )
    categorical = Pipeline(
        [
            ("imputer", SimpleImputer(strategy="most_frequent")),
            ("onehot", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
        ]
    )
    return ColumnTransformer(
        [
            ("numeric", numeric, NUMERIC_FEATURES),
            ("categorical", categorical, CATEGORICAL_FEATURES),
        ],
        remainder="drop",
        verbose_feature_names_out=False,
    )


def model_input(frame: pd.DataFrame) -> pd.DataFrame:
    return build_features(frame)[FEATURES]


def feature_names(preprocessor: ColumnTransformer) -> list[str]:
    return list(preprocessor.get_feature_names_out())


def engineered_columns() -> list[str]:
    return list(ENGINEERED)
