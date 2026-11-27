"""End-to-end orchestration for the network-intrusion pipeline."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import numpy as np
import pandas as pd

from . import __version__
from .config import (
    ARTIFACTS,
    ATTACK_MODEL_PATH,
    ATTACK_TYPES,
    CATEGORY_TARGET,
    CV_FOLDS,
    DASHBOARD_DIR,
    DOCS_DIR,
    DOCS_FIGURES_DIR,
    FIGURES_DIR,
    MANIFEST_PATH,
    MODEL_PATH,
    RANDOM_STATE,
    REPORT_FIGURES_DIR,
    REPORTS_DIR,
    ROOT,
    SELECT_SAMPLE,
    TARGET,
)
from .data import dataset_summary, load_data, median_template, split_validation
from .evaluate import (
    calibration_table,
    curve_data,
    metrics_at_threshold,
    multiclass_metrics,
    probabilities,
    risk_tier_table,
    score_frame,
)
from .explain import permutation_importance_table
from .features import model_input
from .manifest import build_manifest, write_manifest
from .model import (
    IsotonicCalibrator,
    fit_attack_type_model,
    fit_model,
    predict_attack_type,
    save_model,
    select_model,
)
from .plots import make_all
from .policy import (
    choose_policy,
    feature_group_importance,
    novel_attack_summary,
    operational_slices,
    policy_curve,
)
from .report import write_model_card, write_report, write_site


def _jsonable(value):
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, np.integer):
        return int(value)
    if isinstance(value, np.floating):
        return None if np.isnan(value) else float(value)
    if isinstance(value, np.bool_):
        return bool(value)
    if isinstance(value, float) and np.isnan(value):
        return None
    return value


def _split_summary(train: pd.DataFrame, validation: pd.DataFrame, test: pd.DataFrame) -> dict:
    return {
        "train_rows": len(train),
        "train_attacks": int(train[TARGET].sum()),
        "train_rate": round(float(train[TARGET].mean()), 4),
        "val_rows": len(validation),
        "val_attacks": int(validation[TARGET].sum()),
        "val_rate": round(float(validation[TARGET].mean()), 4),
        "test_rows": len(test),
        "test_attacks": int(test[TARGET].sum()),
        "test_rate": round(float(test[TARGET].mean()), 4),
    }


def _prepare_directories() -> dict[str, Path]:
    paths = {
        "root": ROOT,
        "artifacts": ARTIFACTS,
        "figures": FIGURES_DIR,
        "dashboard": DASHBOARD_DIR,
        "reports": REPORTS_DIR,
        "report_figures": REPORT_FIGURES_DIR,
        "docs": DOCS_DIR,
        "docs_figures": DOCS_FIGURES_DIR,
        "model": MODEL_PATH,
        "attack_model": ATTACK_MODEL_PATH,
        "manifest": MANIFEST_PATH,
    }
    for key in [
        "artifacts",
        "figures",
        "dashboard",
        "reports",
        "report_figures",
        "docs",
        "docs_figures",
    ]:
        paths[key].mkdir(parents=True, exist_ok=True)
    return paths


def run_pipeline(
    *,
    folds: int = CV_FOLDS,
    seed: int = RANDOM_STATE,
    sample_size: int = SELECT_SAMPLE,
    make_plots: bool = True,
) -> dict:
    paths = _prepare_directories()
    train, test = load_data()
    train, validation = split_validation(train, seed=seed)
    full = pd.concat([train, validation, test], ignore_index=True)
    summary = dataset_summary(full)
    split_summary = _split_summary(train, validation, test)

    model_name, comparison = select_model(
        train,
        folds=folds,
        sample_size=sample_size,
        seed=seed,
    )
    binary_model = fit_model(model_name, train)
    calibrated = IsotonicCalibrator(binary_model).fit(
        model_input(validation),
        validation[TARGET].to_numpy(),
    )

    validation_scores = probabilities(calibrated, validation)
    validation_curve = policy_curve(validation[TARGET].to_numpy(), validation_scores)
    policy = choose_policy(validation_curve)

    test_scores = probabilities(calibrated, test)
    metrics = metrics_at_threshold(test[TARGET].to_numpy(), test_scores, policy["threshold"])
    metrics["model"] = model_name
    metrics["calibration"] = "isotonic"
    test_curve = policy_curve(test[TARGET].to_numpy(), test_scores)
    test_optimal = choose_policy(test_curve)

    calibration = calibration_table(test[TARGET].to_numpy(), test_scores)
    curves = curve_data(test[TARGET].to_numpy(), test_scores)
    tiers = risk_tier_table(test, test_scores)
    scored = score_frame(test, test_scores, policy["threshold"])
    slices = pd.concat(
        [
            operational_slices(scored, "protocol_type"),
            operational_slices(scored, "unseen_attack"),
            operational_slices(scored, CATEGORY_TARGET),
        ],
        ignore_index=True,
    )
    novelty = novel_attack_summary(scored)

    attack_model = fit_attack_type_model(train)
    attack_test = test[test[TARGET] == 1].copy()
    category_predictions = predict_attack_type(attack_model, attack_test)
    category_metrics = multiclass_metrics(
        attack_test[CATEGORY_TARGET].to_numpy(),
        category_predictions,
        ATTACK_TYPES,
    )

    importance_sample = test.sample(n=min(6000, len(test)), random_state=seed)
    importance = permutation_importance_table(
        calibrated,
        importance_sample,
        repeats=3,
        seed=seed,
    )
    groups = feature_group_importance(importance)

    save_model(calibrated, paths["model"])
    save_model(attack_model, paths["attack_model"])
    comparison.to_csv(paths["artifacts"] / "model_comparison.csv", index=False)
    test_curve.to_csv(paths["artifacts"] / "policy_curve.csv", index=False)
    calibration.to_csv(paths["artifacts"] / "calibration.csv", index=False)
    tiers.to_csv(paths["artifacts"] / "risk_tiers.csv", index=False)
    groups.to_csv(paths["artifacts"] / "feature_groups.csv", index=False)
    importance.to_csv(paths["artifacts"] / "feature_importance.csv", index=False)
    scored.to_csv(paths["artifacts"] / "test_scores.csv", index=False)
    slices.to_csv(paths["artifacts"] / "operational_slices.csv", index=False)
    novelty.to_csv(paths["artifacts"] / "novel_attacks.csv", index=False)
    category_metrics["per_class"].to_csv(paths["artifacts"] / "category_metrics.csv", index=False)
    (paths["dashboard"] / "input_template.json").write_text(
        json.dumps(_jsonable(median_template(train)), indent=2), encoding="utf-8"
    )

    metrics_payload = {
        "project": "network-intrusion-pipeline",
        "version": __version__,
        "dataset": "NSL-KDD",
        "summary": summary,
        "splits": split_summary,
        "model": model_name,
        "comparison": comparison.to_dict(orient="records"),
        "policy": policy,
        "test_optimal": test_optimal,
        "test_metrics": metrics,
        "feature_groups": groups.to_dict(orient="records"),
        "risk_tiers": tiers.to_dict(orient="records"),
        "top_features": importance.head(12).to_dict(orient="records"),
        "category_metrics": {
            "accuracy": category_metrics["accuracy"],
            "balanced_accuracy": category_metrics["balanced_accuracy"],
            "macro_f1": category_metrics["macro_f1"],
            "weighted_f1": category_metrics["weighted_f1"],
            "per_class": category_metrics["per_class"].to_dict(orient="records"),
            "confusion_matrix": category_metrics["confusion_matrix"],
            "labels": category_metrics["labels"],
        },
        "novel_attacks": novelty.to_dict(orient="records"),
    }
    metrics_path = paths["artifacts"] / "metrics.json"
    metrics_path.write_text(json.dumps(_jsonable(metrics_payload), indent=2), encoding="utf-8")

    if make_plots:
        figure_paths = make_all(
            full,
            comparison,
            curves,
            calibration,
            metrics,
            test_curve,
            policy,
            importance,
            slices,
            tiers,
            category_metrics,
            paths["figures"],
        )
        for figure in figure_paths.values():
            shutil.copy2(figure, paths["docs_figures"] / figure.name)
            shutil.copy2(figure, paths["report_figures"] / figure.name)
        figure_paths = list(figure_paths.values())
    else:
        figure_paths = []

    write_report(
        summary=summary,
        split_summary=split_summary,
        model_name=model_name,
        comparison=comparison,
        policy=policy,
        test_optimal=test_optimal,
        metrics=metrics,
        groups=groups,
        slices=slices,
        tiers=tiers,
        importance=importance,
        category_metrics=category_metrics,
        novelty=novelty,
        paths=paths,
    )
    write_model_card(
        summary=summary,
        model_name=model_name,
        metrics=metrics,
        policy=policy,
        groups=groups,
        category_metrics=category_metrics,
        paths=paths,
    )
    write_site(
        summary=summary,
        model_name=model_name,
        metrics=metrics,
        comparison=comparison,
        policy=policy,
        groups=groups,
        tiers=tiers,
        importance=importance,
        category_metrics=category_metrics,
        novelty=novelty,
        paths=paths,
    )

    manifest_paths = [
        paths["model"],
        paths["attack_model"],
        metrics_path,
        paths["artifacts"] / "model_comparison.csv",
        paths["artifacts"] / "policy_curve.csv",
        paths["artifacts"] / "calibration.csv",
        paths["artifacts"] / "risk_tiers.csv",
        paths["artifacts"] / "feature_groups.csv",
        paths["artifacts"] / "feature_importance.csv",
        paths["artifacts"] / "test_scores.csv",
        paths["artifacts"] / "operational_slices.csv",
        paths["artifacts"] / "novel_attacks.csv",
        paths["artifacts"] / "category_metrics.csv",
        paths["dashboard"] / "input_template.json",
        paths["dashboard"] / "feed.json",
        paths["reports"] / "REPORT.md",
        paths["reports"] / "MODEL_CARD.md",
        paths["docs"] / "index.html",
        paths["docs"] / "RESULTS.md",
        paths["docs"] / "MODEL_CARD.md",
        *figure_paths,
    ]
    manifest = build_manifest(
        manifest_paths,
        ROOT,
        metadata={
            "project": "network-intrusion-pipeline",
            "version": __version__,
            "model": model_name,
            "test_roc_auc": metrics["roc_auc"],
            "test_pr_auc": metrics["pr_auc"],
            "test_macro_f1": category_metrics["macro_f1"],
            "rows": summary["rows"],
        },
    )
    write_manifest(manifest, paths["manifest"])

    return {
        "model": model_name,
        "policy": policy,
        "metrics": metrics,
        "category_metrics": {
            "macro_f1": category_metrics["macro_f1"],
            "weighted_f1": category_metrics["weighted_f1"],
        },
        "summary": summary,
        "splits": split_summary,
        "artifacts": str(paths["artifacts"]),
        "manifest": str(paths["manifest"]),
    }


def main() -> None:
    result = run_pipeline()
    metrics = result["metrics"]
    print(f"model={result['model']}")
    print(f"threshold={metrics['threshold']}")
    print(f"roc_auc={metrics['roc_auc']} pr_auc={metrics['pr_auc']} recall={metrics['recall']}")
    print(f"macro_f1={result['category_metrics']['macro_f1']}")
    print(f"artifacts={result['artifacts']}")


if __name__ == "__main__":
    main()
