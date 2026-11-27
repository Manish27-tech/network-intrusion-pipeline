"""Load, clean and split the NSL-KDD network-intrusion dataset."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from .config import (
    ATTACK_CATEGORIES,
    CATEGORY_TARGET,
    COLUMNS,
    DATA_TEST,
    DATA_TRAIN,
    RANDOM_STATE,
    RAW_FEATURES,
    TARGET,
    VAL_SIZE,
)

ATTACK_MAP = {
    "normal": "Normal",
    "back": "DoS",
    "land": "DoS",
    "neptune": "DoS",
    "pod": "DoS",
    "smurf": "DoS",
    "teardrop": "DoS",
    "mailbomb": "DoS",
    "apache2": "DoS",
    "processtable": "DoS",
    "udpstorm": "DoS",
    "worm": "DoS",
    "satan": "Probe",
    "ipsweep": "Probe",
    "nmap": "Probe",
    "portsweep": "Probe",
    "mscan": "Probe",
    "saint": "Probe",
    "guess_passwd": "R2L",
    "ftp_write": "R2L",
    "imap": "R2L",
    "phf": "R2L",
    "multihop": "R2L",
    "warezmaster": "R2L",
    "warezclient": "R2L",
    "spy": "R2L",
    "xlock": "R2L",
    "xsnoop": "R2L",
    "snmpguess": "R2L",
    "snmpgetattack": "R2L",
    "httptunnel": "R2L",
    "sendmail": "R2L",
    "named": "R2L",
    "buffer_overflow": "U2R",
    "loadmodule": "U2R",
    "perl": "U2R",
    "rootkit": "U2R",
    "ps": "U2R",
    "sqlattack": "U2R",
    "xterm": "U2R",
}


def _read(path: Path) -> pd.DataFrame:
    if not path.exists():
        raise FileNotFoundError(
            f"dataset not found at {path}. Run `python scripts/fetch_data.py` first."
        )
    return pd.read_csv(path, names=COLUMNS)


def clean_frame(frame: pd.DataFrame) -> pd.DataFrame:
    out = frame.copy()
    out["attack_type"] = out["label"].astype(str).str.strip()
    out[CATEGORY_TARGET] = out["attack_type"].map(ATTACK_MAP)
    if out[CATEGORY_TARGET].isna().any():
        unknown = sorted(out.loc[out[CATEGORY_TARGET].isna(), "attack_type"].unique())
        raise ValueError(f"unknown attack labels: {unknown}")
    out[TARGET] = (out[CATEGORY_TARGET] != "Normal").astype(int)

    for column in RAW_FEATURES:
        if column in {"protocol_type", "service", "flag"}:
            out[column] = out[column].astype(str)
        else:
            out[column] = pd.to_numeric(out[column], errors="coerce").fillna(0.0)
            out[column] = out[column].clip(lower=0)

    rate_columns = [column for column in RAW_FEATURES if column.endswith("_rate")]
    for column in rate_columns:
        out[column] = out[column].clip(0, 1)

    out["risk_band"] = pd.cut(
        out["count"],
        bins=[-1, 10, 50, 150, 300, np.inf],
        labels=["0-10", "11-50", "51-150", "151-300", "300+"],
    ).astype(str)
    out["traffic_band"] = pd.cut(
        out["src_bytes"] + out["dst_bytes"],
        bins=[-1, 100, 1000, 10000, 100000, np.inf],
        labels=["<100 B", "100 B-1 KB", "1-10 KB", "10-100 KB", "100 KB+"],
    ).astype(str)
    out["unseen_attack"] = "Normal"
    return out.reset_index(drop=True)


def load_data() -> tuple[pd.DataFrame, pd.DataFrame]:
    train = clean_frame(_read(DATA_TRAIN))
    test = clean_frame(_read(DATA_TEST))
    train["split"] = "train"
    test["split"] = "test"
    known = set(train.loc[train[TARGET] == 1, "attack_type"])
    test["unseen_attack"] = np.where(
        test[TARGET] == 0,
        "Normal",
        np.where(test["attack_type"].isin(known), "Known", "Novel"),
    )
    train["unseen_attack"] = np.where(train[TARGET] == 0, "Normal", "Known")
    return train, test


def split_validation(
    train: pd.DataFrame,
    val_size: float = VAL_SIZE,
    seed: int = RANDOM_STATE,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    fit, validation = train_test_split(
        train,
        test_size=val_size,
        random_state=seed,
        stratify=train[CATEGORY_TARGET],
    )
    return fit.reset_index(drop=True), validation.reset_index(drop=True)


def dataset_summary(frame: pd.DataFrame) -> dict:
    categories = frame[CATEGORY_TARGET].value_counts().reindex(ATTACK_CATEGORIES, fill_value=0)
    return {
        "rows": len(frame),
        "attacks": int(frame[TARGET].sum()),
        "normal": int((1 - frame[TARGET]).sum()),
        "attack_rate": round(float(frame[TARGET].mean()), 4),
        "features": len(RAW_FEATURES),
        "missing_values": int(frame[RAW_FEATURES].isna().sum().sum()),
        "categories": {str(key): int(value) for key, value in categories.items()},
        "protocols": {str(key): int(value) for key, value in frame["protocol_type"].value_counts().items()},
        "novel_attacks": int((frame["unseen_attack"] == "Novel").sum()),
        "mean_connection_count": round(float(frame["count"].mean()), 2),
    }


def median_template(frame: pd.DataFrame) -> dict:
    template = {}
    for column in RAW_FEATURES:
        if column in {"protocol_type", "service", "flag"}:
            mode = frame[column].mode()
            template[column] = str(mode.iloc[0]) if not mode.empty else "tcp"
        else:
            value = frame[column].median()
            template[column] = 0.0 if pd.isna(value) else float(value)
    return template


def save_processed(frame: pd.DataFrame, path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    frame.to_csv(path, index=False)
    return path
