"""Streamlit dashboard for network intrusion detection.

Run from the repository root:
    streamlit run dashboard/app.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from network_intrusion.evaluate import risk_tier
from network_intrusion.features import model_input
from network_intrusion.model import load_model
from network_intrusion.policy import action_for_tier

ARTIFACTS = ROOT / "artifacts"
FIGURES = ARTIFACTS / "figures"

st.set_page_config(page_title="Network Intrusion Detection", page_icon="🛰️", layout="wide")

st.markdown(
    """
    <style>
    .block-container {padding-top: 2rem; padding-bottom: 3rem;}
    .hero {background: linear-gradient(135deg, #123b4a, #1f6f8b); color: white;
           padding: 26px 30px; border-radius: 16px; margin-bottom: 18px;}
    .hero h1 {margin: 0 0 6px; font-size: 2rem;}
    .hero p {margin: 0; color: #d7eef5; max-width: 900px;}
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_data
def load_json(path: str) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


@st.cache_data
def load_csv(path: str) -> pd.DataFrame:
    return pd.read_csv(path)


@st.cache_resource
def load_assets():
    binary = load_model(ARTIFACTS / "network_model.joblib")
    attack_type = load_model(ARTIFACTS / "attack_type_model.joblib")
    template = load_json(str(ARTIFACTS / "dashboard" / "input_template.json"))
    return binary, attack_type, template


def predict_binary(model, template: dict, overrides: dict) -> float:
    row = dict(template)
    row.update(overrides)
    return float(model.predict_proba(model_input(pd.DataFrame([row])))[0, 1])


def predict_category(model, template: dict, overrides: dict) -> str:
    row = dict(template)
    row.update(overrides)
    return str(model.predict(model_input(pd.DataFrame([row])))[0])


feed = load_json(str(ARTIFACTS / "dashboard" / "feed.json"))
metrics = feed["metrics"]
summary = feed["summary"]
policy = feed["policy"]
comparison = pd.DataFrame(feed["comparison"])
groups = pd.DataFrame(feed["groups"])
tiers = pd.DataFrame(feed["tiers"])
importance = pd.DataFrame(feed["importance"])
category_metrics = feed["category_metrics"]
category_table = pd.DataFrame(category_metrics["per_class"])
novelty = pd.DataFrame(feed["novelty"])
policy_curve = load_csv(str(ARTIFACTS / "policy_curve.csv"))
slices = load_csv(str(ARTIFACTS / "operational_slices.csv"))
scored = load_csv(str(ARTIFACTS / "test_scores.csv"))
binary_model, attack_model, template = load_assets()

st.markdown(
    f"""
    <div class="hero">
      <h1>🛰️ Network Intrusion Detection Pipeline</h1>
      <p>Binary intrusion triage and attack-type classification on NSL-KDD.
      Selected model: <strong>{feed['model'].replace('_', ' ')}</strong>.</p>
    </div>
    """,
    unsafe_allow_html=True,
)

overview, eda, evaluation, categories, simulator, live = st.tabs(
    ["Overview", "Traffic EDA", "Detection", "Attack types", "Policy simulator", "Live connection"]
)

with overview:
    columns = st.columns(5)
    columns[0].metric("ROC-AUC", f"{metrics['roc_auc']:.3f}")
    columns[1].metric("PR-AUC", f"{metrics['pr_auc']:.3f}")
    columns[2].metric("Attack recall", f"{metrics['recall']:.1%}")
    columns[3].metric("Precision", f"{metrics['precision']:.1%}")
    columns[4].metric("Attack-type macro F1", f"{category_metrics['macro_f1']:.3f}")

    st.write(
        f"At threshold **{metrics['threshold']:.2f}**, the model flags **{metrics['flagged_rate']:.1%}** "
        f"of connections, catches **{metrics['recall']:.1%}** of attacks and misses "
        f"**{metrics['missed_attacks']}** of {summary['attacks']} attacks in the official test set."
    )

    left, right = st.columns([1.05, 1])
    with left:
        st.subheader("Risk tiers")
        view = tiers.copy()
        view["attack_rate"] = view["attack_rate"].map(lambda value: f"{value:.1%}")
        st.dataframe(view, use_container_width=True, hide_index=True)
        st.caption("Novel attacks can score below the allow threshold; the recall floor is designed to limit that gap.")
    with right:
        st.subheader("Dataset")
        st.write(
            f"{summary['rows']:,} connections - {summary['attacks']:,} attacks - "
            f"{summary['attack_rate']:.2%} attack rate"
        )
        st.write(
            "Features cover volume, connection behaviour, rate statistics, host statistics, "
            "protocol, service and flag. The official KDDTest+ split contains novel attack types."
        )
    st.image(str(FIGURES / "14_risk_tiers.png"), caption="Observed attack rate by risk tier")

    st.subheader("Novel versus known attacks")
    st.dataframe(novelty, use_container_width=True, hide_index=True)

with eda:
    st.subheader("Traffic behaviour")
    stats = pd.DataFrame(
        {
            "metric": ["Connections", "Attacks", "Attack rate", "Features", "Novel attacks", "Mean count"],
            "value": [
                f"{summary['rows']:,}",
                f"{summary['attacks']:,}",
                f"{summary['attack_rate']:.2%}",
                str(summary["features"]),
                f"{summary['novel_attacks']:,}",
                f"{summary['mean_connection_count']:.2f}",
            ],
        }
    )
    st.dataframe(stats, use_container_width=True, hide_index=True)
    first, second = st.columns(2)
    first.image(str(FIGURES / "01_class_balance.png"), caption="Class balance")
    second.image(str(FIGURES / "02_category_distribution.png"), caption="Attack-category distribution")
    st.image(str(FIGURES / "03_protocol_by_class.png"), caption="Attack rate by protocol")
    st.image(str(FIGURES / "04_traffic_distribution.png"), caption="Source-byte distribution")
    st.image(str(FIGURES / "05_correlation_heatmap.png"), caption="Correlation structure")

with evaluation:
    st.subheader("Model comparison")
    view = comparison.copy()
    for column in ["pr_auc_mean", "pr_auc_std", "roc_auc_mean", "roc_auc_std", "f1_mean", "balanced_accuracy_mean"]:
        view[column] = view[column].map(lambda value: f"{value:.4f}")
    st.dataframe(view, use_container_width=True, hide_index=True)

    st.subheader("Official test metrics")
    metric_table = pd.DataFrame(
        {
            "metric": [
                "Accuracy",
                "Precision",
                "Recall",
                "F1",
                "Balanced accuracy",
                "ROC-AUC",
                "PR-AUC",
                "Brier",
                "Flagged rate",
                "Missed attacks",
                "False alarms",
            ],
            "value": [
                f"{metrics['accuracy']:.4f}",
                f"{metrics['precision']:.4f}",
                f"{metrics['recall']:.4f}",
                f"{metrics['f1']:.4f}",
                f"{metrics['balanced_accuracy']:.4f}",
                f"{metrics['roc_auc']:.4f}",
                f"{metrics['pr_auc']:.4f}",
                f"{metrics['brier']:.4f}",
                f"{metrics['flagged_rate']:.4f}",
                str(metrics["missed_attacks"]),
                str(metrics["false_alarms"]),
            ],
        }
    )
    st.dataframe(metric_table, use_container_width=True, hide_index=True)

    first, second = st.columns(2)
    first.image(str(FIGURES / "07_roc_pr.png"), caption="ROC and precision-recall curves")
    second.image(str(FIGURES / "08_calibration.png"), caption="Reliability diagram")
    third, fourth = st.columns(2)
    third.image(str(FIGURES / "09_confusion_matrix.png"), caption="Confusion matrix")
    fourth.image(str(FIGURES / "10_policy_curve.png"), caption="Cost-sensitive policy")
    st.image(str(FIGURES / "13_feature_importance.png"), caption="Permutation importance")

    st.subheader("Feature groups")
    group_view = groups.copy()
    group_view["importance_mean"] = group_view["importance_mean"].map(lambda value: f"{value:.5f}")
    st.dataframe(group_view, use_container_width=True, hide_index=True)

    st.subheader("Operational slices")
    st.dataframe(slices, use_container_width=True, hide_index=True)

with categories:
    st.subheader("Attack-type classification")
    st.write(
        f"The attack-type model reaches **macro F1 {category_metrics['macro_f1']:.3f}** and "
        f"**weighted F1 {category_metrics['weighted_f1']:.3f}** on detected attacks in the official test set."
    )
    view = category_table.copy()
    for column in ["precision", "recall", "f1"]:
        view[column] = view[column].map(lambda value: f"{value:.4f}")
    st.dataframe(view, use_container_width=True, hide_index=True)
    first, second = st.columns(2)
    first.image(str(FIGURES / "11_attack_type_confusion.png"), caption="Attack-type confusion matrix")
    second.image(str(FIGURES / "12_per_class_metrics.png"), caption="Per-class precision, recall and F1")
    st.image(str(FIGURES / "15_operational_slices.png"), caption="Detection performance by protocol")

with simulator:
    st.subheader("Detection policy simulator")
    st.write(
        "Move the threshold to see the trade-off between missed attacks and false alarms. "
        "A missed attack is 10x costlier than a false alarm."
    )
    threshold = st.slider(
        "Probability threshold",
        min_value=0.01,
        max_value=0.99,
        value=float(policy["threshold"]),
        step=0.01,
    )
    row = policy_curve.iloc[(policy_curve["threshold"] - threshold).abs().argsort()[:1]].iloc[0]
    columns = st.columns(4)
    columns[0].metric("Recall", f"{row['recall']:.1%}")
    columns[1].metric("Precision", f"{row['precision']:.1%}")
    columns[2].metric("Flagged", f"{row['flagged_rate']:.1%}")
    columns[3].metric("Cost / 1,000", f"{row['cost_per_1000']:.0f}")
    st.write(
        f"At threshold **{row['threshold']:.2f}**, **{int(row['missed_attacks'])}** attacks are missed "
        f"and **{int(row['false_alarms'])}** normal connections are flagged."
    )
    st.line_chart(policy_curve.set_index("threshold")[["recall", "precision", "flagged_rate"]], height=260)
    st.line_chart(policy_curve.set_index("threshold")[["cost_per_1000"]], height=220)

with live:
    st.subheader("Live connection assessment")
    st.caption(
        "Adjust connection features; remaining fields use training medians. "
        "The score comes from the calibrated model in artifacts/network_model.joblib."
    )
    first, second, third = st.columns(3)
    protocol = first.selectbox("Protocol", sorted(scored["protocol_type"].dropna().unique()))
    service = second.selectbox("Service", sorted(scored["service"].dropna().unique()))
    flag = third.selectbox("TCP flag", sorted(scored["flag"].dropna().unique()))

    fourth, fifth, sixth = st.columns(3)
    src_bytes = fourth.number_input("Source bytes", min_value=0, max_value=10_000_000, value=200, step=100)
    dst_bytes = fifth.number_input("Destination bytes", min_value=0, max_value=10_000_000, value=0, step=100)
    duration = sixth.number_input("Duration (seconds)", min_value=0, max_value=100_000, value=0, step=1)

    seventh, eighth, ninth = st.columns(3)
    count = seventh.slider("Connection count", min_value=0, max_value=511, value=2)
    srv_count = eighth.slider("Service count", min_value=0, max_value=511, value=2)
    serror_rate = ninth.slider("SYN error rate", min_value=0.0, max_value=1.0, value=0.0, step=0.01)

    tenth, eleventh = st.columns(2)
    rerror_rate = tenth.slider("REJ error rate", min_value=0.0, max_value=1.0, value=0.0, step=0.01)
    same_srv_rate = eleventh.slider("Same-service rate", min_value=0.0, max_value=1.0, value=1.0, step=0.01)

    overrides = {
        "protocol_type": protocol,
        "service": service,
        "flag": flag,
        "src_bytes": float(src_bytes),
        "dst_bytes": float(dst_bytes),
        "duration": float(duration),
        "count": float(count),
        "srv_count": float(srv_count),
        "serror_rate": float(serror_rate),
        "rerror_rate": float(rerror_rate),
        "same_srv_rate": float(same_srv_rate),
    }
    probability = predict_binary(binary_model, template, overrides)
    tier = risk_tier(probability)
    predicted_category = (
        predict_category(attack_model, template, overrides)
        if probability >= policy["threshold"]
        else "Normal"
    )
    columns = st.columns(4)
    columns[0].metric("Attack probability", f"{probability:.1%}")
    columns[1].metric("Risk tier", tier)
    columns[2].metric("Predicted type", predicted_category)
    columns[3].metric("Action", action_for_tier(tier))
    st.progress(min(max(probability, 0.0), 1.0))

    scenario = []
    for value in [0, 1, 2, 5, 10, 20, 50, 100, 200, 400, 511]:
        scenario.append(
            {
                "count": value,
                "probability": predict_binary(binary_model, template, {**overrides, "count": float(value)}),
            }
        )
    st.line_chart(pd.DataFrame(scenario).set_index("count"), height=220)
    st.caption("Score sensitivity to connection count.")

    st.warning(
        "Decision support only. A production IDS needs live flow ingestion, allow-listing, "
        "analyst review, drift monitoring and adversarial robustness testing."
    )
