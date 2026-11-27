"""Matplotlib figures for network-intrusion EDA, evaluation and policy."""

from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from .config import TARGET

GOOD, BAD, INK, ACCENT = "#2A9D8F", "#D1495B", "#243447", "#1F6F8B"
AMBER = "#E9C46A"
GRID = {"alpha": 0.25, "linewidth": 0.6}


def _save(fig, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
    return path


def class_balance(frame: pd.DataFrame, path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(6, 4))
    counts = frame[TARGET].value_counts().sort_index()
    bars = ax.bar(["Normal", "Attack"], counts.values, color=[GOOD, BAD], width=0.55)
    for bar, value in zip(bars, counts.values, strict=True):
        ax.text(bar.get_x() + bar.get_width() / 2, value, f"{value:,}", ha="center", va="bottom")
    ax.set_ylabel("Connections")
    ax.set_title("Class balance")
    ax.grid(axis="y", **GRID)
    return _save(fig, path)


def category_distribution(frame: pd.DataFrame, path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(7, 4))
    counts = frame["attack_category"].value_counts().reindex(
        ["Normal", "DoS", "Probe", "R2L", "U2R"], fill_value=0
    )
    bars = ax.bar(counts.index, counts.values, color=[GOOD, BAD, ACCENT, AMBER, "#F4A261"])
    for bar, value in zip(bars, counts.values, strict=True):
        ax.text(bar.get_x() + bar.get_width() / 2, value, f"{value:,}", ha="center", va="bottom", fontsize=8)
    ax.set_ylabel("Connections")
    ax.set_title("Attack-category distribution")
    ax.grid(axis="y", **GRID)
    return _save(fig, path)


def protocol_by_class(frame: pd.DataFrame, path: Path) -> Path:
    table = pd.crosstab(frame["protocol_type"], frame[TARGET], normalize="index")
    fig, ax = plt.subplots(figsize=(7, 4))
    table.plot(kind="barh", stacked=True, ax=ax, color=[GOOD, BAD])
    ax.set_xlabel("Share of connections")
    ax.set_ylabel("Protocol")
    ax.set_title("Attack rate by protocol")
    ax.legend(["Normal", "Attack"], frameon=False, loc="lower right")
    ax.grid(axis="x", **GRID)
    return _save(fig, path)


def traffic_distribution(frame: pd.DataFrame, path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(7, 4))
    for label, color, value in (("Normal", GOOD, 0), ("Attack", BAD, 1)):
        subset = np.log1p(frame.loc[frame[TARGET] == value, "src_bytes"])
        ax.hist(subset, bins=40, alpha=0.65, label=label, color=color, density=True)
    ax.set_xlabel("log1p(source bytes)")
    ax.set_ylabel("Density")
    ax.set_title("Source-byte distribution")
    ax.legend(frameon=False)
    ax.grid(axis="y", **GRID)
    return _save(fig, path)


def correlation_heatmap(frame: pd.DataFrame, path: Path) -> Path:
    columns = [
        "src_bytes",
        "dst_bytes",
        "count",
        "srv_count",
        "serror_rate",
        "rerror_rate",
        "same_srv_rate",
        "dst_host_srv_count",
        TARGET,
    ]
    matrix = frame[columns].corr()
    fig, ax = plt.subplots(figsize=(7.5, 6))
    image = ax.imshow(matrix.values, cmap="RdBu_r", vmin=-1, vmax=1)
    ax.set_xticks(range(len(columns)), columns, rotation=40, ha="right", fontsize=8)
    ax.set_yticks(range(len(columns)), columns, fontsize=8)
    for row in range(len(columns)):
        for col in range(len(columns)):
            ax.text(col, row, f"{matrix.values[row, col]:.2f}", ha="center", va="center", fontsize=6)
    ax.set_title("Correlation structure")
    fig.colorbar(image, ax=ax, fraction=0.046, pad=0.04)
    return _save(fig, path)


def model_comparison(comparison: pd.DataFrame, path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(8.5, 4.2))
    x = np.arange(len(comparison))
    width = 0.38
    ax.bar(x - width / 2, comparison["pr_auc_mean"], width, label="PR-AUC", color=ACCENT)
    ax.bar(x + width / 2, comparison["roc_auc_mean"], width, label="ROC-AUC", color=GOOD)
    ax.set_xticks(x, [name.replace("_", " ") for name in comparison["model"]], rotation=15)
    ax.set_ylim(0, 1.05)
    ax.set_ylabel("Cross-validated score")
    ax.set_title("Model comparison")
    ax.legend(frameon=False)
    ax.grid(axis="y", **GRID)
    return _save(fig, path)


def roc_pr(curves: dict, path: Path) -> Path:
    fig, axes = plt.subplots(1, 2, figsize=(10, 4.2))
    axes[0].plot(curves["roc"]["fpr"], curves["roc"]["tpr"], color=BAD, label="ROC")
    axes[0].plot([0, 1], [0, 1], "--", color="grey", linewidth=1)
    axes[0].set_xlabel("False positive rate")
    axes[0].set_ylabel("True positive rate")
    axes[0].set_title("ROC curve")
    axes[1].plot(curves["pr"]["recall"], curves["pr"]["precision"], color=ACCENT)
    axes[1].set_xlabel("Recall")
    axes[1].set_ylabel("Precision")
    axes[1].set_title("Precision-recall curve")
    for ax in axes:
        ax.grid(**GRID)
    return _save(fig, path)


def calibration(table: pd.DataFrame, path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(5.2, 4.2))
    ax.plot([0, 1], [0, 1], "--", color="grey", linewidth=1, label="Perfect")
    ax.plot(table["predicted"], table["observed"], marker="o", color=ACCENT, label="Model")
    ax.set_xlabel("Mean predicted probability")
    ax.set_ylabel("Observed attack rate")
    ax.set_title("Reliability diagram")
    ax.legend(frameon=False)
    ax.grid(**GRID)
    return _save(fig, path)


def confusion(matrix: dict, path: Path) -> Path:
    values = np.array([[matrix["tn"], matrix["fp"]], [matrix["fn"], matrix["tp"]]])
    fig, ax = plt.subplots(figsize=(4.8, 4.2))
    image = ax.imshow(values, cmap="Blues")
    for row in range(2):
        for col in range(2):
            ax.text(col, row, f"{values[row, col]:,}", ha="center", va="center", fontsize=12)
    ax.set_xticks([0, 1], ["Predicted normal", "Predicted attack"])
    ax.set_yticks([0, 1], ["Actual normal", "Actual attack"])
    ax.set_title("Confusion matrix")
    fig.colorbar(image, ax=ax, fraction=0.046, pad=0.04)
    return _save(fig, path)


def policy_curve(curve: pd.DataFrame, chosen: dict, path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(7.5, 4.2))
    ax.plot(curve["threshold"], curve["cost_per_1000"], color=BAD, label="Expected cost per 1,000")
    ax.axvline(chosen["threshold"], color=INK, linestyle="--", linewidth=1, label=f"Chosen {chosen['threshold']:.2f}")
    ax.set_xlabel("Probability threshold")
    ax.set_ylabel("Cost per 1,000 connections")
    ax.set_title("Cost-sensitive intrusion policy")
    ax.legend(frameon=False)
    ax.grid(**GRID)
    return _save(fig, path)


def attack_type_confusion(metrics: dict, path: Path) -> Path:
    labels = metrics["labels"]
    matrix = np.array(metrics["confusion_matrix"])
    fig, ax = plt.subplots(figsize=(6, 5))
    image = ax.imshow(matrix, cmap="Blues")
    ax.set_xticks(range(len(labels)), labels, rotation=25, ha="right")
    ax.set_yticks(range(len(labels)), labels)
    for row in range(len(labels)):
        for col in range(len(labels)):
            ax.text(col, row, f"{matrix[row, col]:,}", ha="center", va="center", fontsize=9)
    ax.set_xlabel("Predicted category")
    ax.set_ylabel("Actual category")
    ax.set_title("Attack-type confusion matrix")
    fig.colorbar(image, ax=ax, fraction=0.046, pad=0.04)
    return _save(fig, path)


def per_class_metrics(per_class: pd.DataFrame, path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(7, 4))
    x = np.arange(len(per_class))
    width = 0.26
    ax.bar(x - width, per_class["precision"], width, label="Precision", color=GOOD)
    ax.bar(x, per_class["recall"], width, label="Recall", color=ACCENT)
    ax.bar(x + width, per_class["f1"], width, label="F1", color=AMBER)
    ax.set_xticks(x, per_class["category"])
    ax.set_ylim(0, 1.05)
    ax.set_ylabel("Score")
    ax.set_title("Attack-type performance")
    ax.legend(frameon=False)
    ax.grid(axis="y", **GRID)
    return _save(fig, path)


def feature_importance(table: pd.DataFrame, path: Path, top: int = 15) -> Path:
    subset = table.head(top).sort_values("importance_mean")
    fig, ax = plt.subplots(figsize=(8, 5.2))
    ax.barh(subset["feature"], subset["importance_mean"], xerr=subset["importance_std"], color=ACCENT)
    ax.set_xlabel("Drop in average precision when shuffled")
    ax.set_title("Permutation importance (test set)")
    ax.grid(axis="x", **GRID)
    return _save(fig, path)


def risk_tiers(table: pd.DataFrame, path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(7, 4))
    bars = ax.bar(table["tier"], table["attack_rate"], color=[GOOD, AMBER, "#F4A261", BAD], width=0.6)
    for bar, value, count in zip(bars, table["attack_rate"], table["connections"], strict=True):
        ax.text(bar.get_x() + bar.get_width() / 2, value, f"{value:.1%}\n(n={count})", ha="center", va="bottom", fontsize=8)
    ax.set_ylabel("Observed attack rate")
    ax.set_title("Risk tiers on the official test set")
    ax.set_ylim(0, min(1.0, max(table["attack_rate"]) * 1.35 + 0.05))
    ax.grid(axis="y", **GRID)
    return _save(fig, path)


def operational_slices(table: pd.DataFrame, path: Path) -> Path:
    subset = table[table["slice"] == "protocol_type"]
    fig, ax = plt.subplots(figsize=(7, 4))
    x = np.arange(len(subset))
    width = 0.36
    ax.bar(x - width / 2, subset["recall"], width, label="Recall", color=GOOD)
    ax.bar(x + width / 2, subset["precision"], width, label="Precision", color=ACCENT)
    ax.set_xticks(x, subset["group"])
    ax.set_ylim(0, 1.05)
    ax.set_xlabel("Protocol")
    ax.set_ylabel("Score")
    ax.set_title("Performance by protocol")
    ax.legend(frameon=False)
    ax.grid(axis="y", **GRID)
    return _save(fig, path)


def make_all(
    frame: pd.DataFrame,
    comparison: pd.DataFrame,
    curves: dict,
    calibration_table: pd.DataFrame,
    metrics: dict,
    policy: pd.DataFrame,
    chosen: dict,
    importance: pd.DataFrame,
    slices: pd.DataFrame,
    tiers: pd.DataFrame,
    category_metrics: dict,
    out_dir: Path,
) -> dict[str, Path]:
    return {
        "01_class_balance": class_balance(frame, out_dir / "01_class_balance.png"),
        "02_category_distribution": category_distribution(frame, out_dir / "02_category_distribution.png"),
        "03_protocol_by_class": protocol_by_class(frame, out_dir / "03_protocol_by_class.png"),
        "04_traffic_distribution": traffic_distribution(frame, out_dir / "04_traffic_distribution.png"),
        "05_correlation_heatmap": correlation_heatmap(frame, out_dir / "05_correlation_heatmap.png"),
        "06_model_comparison": model_comparison(comparison, out_dir / "06_model_comparison.png"),
        "07_roc_pr": roc_pr(curves, out_dir / "07_roc_pr.png"),
        "08_calibration": calibration(calibration_table, out_dir / "08_calibration.png"),
        "09_confusion_matrix": confusion(metrics["confusion_matrix"], out_dir / "09_confusion_matrix.png"),
        "10_policy_curve": policy_curve(policy, chosen, out_dir / "10_policy_curve.png"),
        "11_attack_type_confusion": attack_type_confusion(category_metrics, out_dir / "11_attack_type_confusion.png"),
        "12_per_class_metrics": per_class_metrics(category_metrics["per_class"], out_dir / "12_per_class_metrics.png"),
        "13_feature_importance": feature_importance(importance, out_dir / "13_feature_importance.png"),
        "14_risk_tiers": risk_tiers(tiers, out_dir / "14_risk_tiers.png"),
        "15_operational_slices": operational_slices(slices, out_dir / "15_operational_slices.png"),
    }
