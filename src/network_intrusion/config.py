"""Configuration for the network-intrusion pipeline."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

DATA_TRAIN = ROOT / "data" / "raw" / "KDDTrain+.txt"
DATA_TEST = ROOT / "data" / "raw" / "KDDTest+.txt"
ARTIFACTS = ROOT / "artifacts"
FIGURES_DIR = ARTIFACTS / "figures"
DASHBOARD_DIR = ARTIFACTS / "dashboard"
MODEL_PATH = ARTIFACTS / "network_model.joblib"
ATTACK_MODEL_PATH = ARTIFACTS / "attack_type_model.joblib"
MANIFEST_PATH = ARTIFACTS / "manifest.json"

REPORTS_DIR = ROOT / "reports"
REPORT_FIGURES_DIR = REPORTS_DIR / "figures"
DOCS_DIR = ROOT / "docs"
DOCS_FIGURES_DIR = DOCS_DIR / "figures"

RANDOM_STATE = 42
VAL_SIZE = 0.15
CV_FOLDS = 3
SELECT_SAMPLE = 30000
TARGET = "attack"
CATEGORY_TARGET = "attack_category"

# A missed intrusion is treated as ten times costlier than a false alarm.
FALSE_NEGATIVE_COST = 10.0
FALSE_POSITIVE_COST = 1.0

RISK_TIERS = [
    ("Low", 0.00, 0.10),
    ("Moderate", 0.10, 0.40),
    ("High", 0.40, 0.70),
    ("Critical", 0.70, 1.01),
]

ATTACK_CATEGORIES = ["Normal", "DoS", "Probe", "R2L", "U2R"]
ATTACK_TYPES = ["DoS", "Probe", "R2L", "U2R"]

COLUMNS = [
    "duration",
    "protocol_type",
    "service",
    "flag",
    "src_bytes",
    "dst_bytes",
    "land",
    "wrong_fragment",
    "urgent",
    "hot",
    "num_failed_logins",
    "logged_in",
    "num_compromised",
    "root_shell",
    "su_attempted",
    "num_root",
    "num_file_creations",
    "num_shells",
    "num_access_files",
    "num_outbound_cmds",
    "is_host_login",
    "is_guest_login",
    "count",
    "srv_count",
    "serror_rate",
    "srv_serror_rate",
    "rerror_rate",
    "srv_rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "srv_diff_host_rate",
    "dst_host_count",
    "dst_host_srv_count",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
    "label",
    "difficulty",
]

CATEGORICAL_FEATURES = ["protocol_type", "service", "flag"]
RAW_FEATURES = [column for column in COLUMNS if column not in {"label", "difficulty"}]
NUMERIC_RAW = [column for column in RAW_FEATURES if column not in CATEGORICAL_FEATURES]

ENGINEERED = [
    "total_bytes",
    "byte_ratio",
    "log_src_bytes",
    "log_dst_bytes",
    "error_rate",
    "srv_error_rate",
    "host_error_rate",
    "same_srv_ratio",
    "host_srv_ratio",
    "connection_intensity",
    "bytes_per_second",
    "privilege_score",
    "file_activity",
    "failed_login_ratio",
]

NUMERIC_FEATURES = [*NUMERIC_RAW, *ENGINEERED]
FEATURES = [*NUMERIC_FEATURES, *CATEGORICAL_FEATURES]

FEATURE_GROUPS = {
    "volume": ["duration", "src_bytes", "dst_bytes"],
    "connection": [
        "land",
        "wrong_fragment",
        "urgent",
        "hot",
        "num_failed_logins",
        "logged_in",
        "num_compromised",
        "root_shell",
        "su_attempted",
        "num_root",
        "num_file_creations",
        "num_shells",
        "num_access_files",
        "num_outbound_cmds",
        "is_host_login",
        "is_guest_login",
    ],
    "rate": [
        "count",
        "srv_count",
        "serror_rate",
        "srv_serror_rate",
        "rerror_rate",
        "srv_rerror_rate",
        "same_srv_rate",
        "diff_srv_rate",
        "srv_diff_host_rate",
    ],
    "host": [
        "dst_host_count",
        "dst_host_srv_count",
        "dst_host_same_srv_rate",
        "dst_host_diff_srv_rate",
        "dst_host_same_src_port_rate",
        "dst_host_srv_diff_host_rate",
        "dst_host_serror_rate",
        "dst_host_srv_serror_rate",
        "dst_host_rerror_rate",
        "dst_host_srv_rerror_rate",
    ],
    "categorical": CATEGORICAL_FEATURES,
    "derived": ENGINEERED,
}

OPERATIONAL_SLICES = ["protocol_type", "unseen_attack", CATEGORY_TARGET]
