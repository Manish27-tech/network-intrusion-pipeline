"""Markdown reports, model card and static results site."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd


def _pct(value: float) -> str:
    return f"{100 * float(value):.2f}%"


def _markdown_table(frame: pd.DataFrame, columns: list[str] | None = None) -> str:
    view = frame[columns] if columns else frame
    header = "| " + " | ".join(str(column) for column in view.columns) + " |"
    divider = "| " + " | ".join("---" for _ in view.columns) + " |"
    rows = [
        "| " + " | ".join("" if pd.isna(value) else str(value) for value in row) + " |"
        for row in view.itertuples(index=False, name=None)
    ]
    return "\n".join([header, divider, *rows])


def _comparison_table(comparison: pd.DataFrame) -> str:
    view = comparison.copy()
    for column in [
        "pr_auc_mean",
        "pr_auc_std",
        "roc_auc_mean",
        "roc_auc_std",
        "f1_mean",
        "balanced_accuracy_mean",
    ]:
        view[column] = view[column].map(lambda value: f"{value:.4f}")
    return _markdown_table(view)


def _group_table(groups: pd.DataFrame) -> str:
    view = groups.copy()
    view["importance_mean"] = view["importance_mean"].map(lambda value: f"{value:.5f}")
    view["importance_std"] = view["importance_std"].map(lambda value: f"{value:.5f}")
    return _markdown_table(view)


def _tier_table(tiers: pd.DataFrame) -> str:
    view = tiers.copy()
    view["attack_rate"] = view["attack_rate"].map(lambda value: _pct(value))
    return _markdown_table(view)


def _slice_table(slices: pd.DataFrame) -> str:
    view = slices.copy()
    for column in ["flag_rate", "recall", "precision", "mean_score"]:
        view[column] = view[column].map(lambda value: "" if pd.isna(value) else f"{value:.4f}")
    return _markdown_table(view)


def _category_table(category_metrics: dict) -> str:
    view = category_metrics["per_class"].copy()
    for column in ["precision", "recall", "f1"]:
        view[column] = view[column].map(lambda value: f"{value:.4f}")
    return _markdown_table(view)


def write_report(
    *,
    summary: dict,
    split_summary: dict,
    model_name: str,
    comparison: pd.DataFrame,
    policy: dict,
    test_optimal: dict,
    metrics: dict,
    groups: pd.DataFrame,
    slices: pd.DataFrame,
    tiers: pd.DataFrame,
    importance: pd.DataFrame,
    category_metrics: dict,
    novelty: pd.DataFrame,
    paths: dict[str, Path],
) -> Path:
    top = importance.head(10)
    report = f"""# Network Intrusion Detection Pipeline

**Dataset:** NSL-KDD - {summary['rows']:,} connections, {summary['attacks']:,} attacks ({_pct(summary['attack_rate'])}).
**Task:** detect intrusions from connection records and categorise attacks into DoS, Probe, R2L and U2R.
**Operating model:** {model_name.replace('_', ' ')} with isotonic calibration and a cost-sensitive threshold.

## 1. Executive summary

- Official test-set **ROC-AUC {metrics['roc_auc']:.4f}**, **PR-AUC {metrics['pr_auc']:.4f}**, **recall {_pct(metrics['recall'])}** and **precision {_pct(metrics['precision'])}**.
- At threshold **{metrics['threshold']:.2f}**, **{_pct(metrics['flagged_rate'])}** of connections are flagged and **{metrics['missed_attacks']}** attacks are missed.
- The policy minimises `{policy['fn_cost']:.0f} x missed attack + {policy['fp_cost']:.0f} x false alarm`, then chooses the lowest threshold within 2x of the minimum cost that keeps validation recall at or above 99.9%.
- Attack-type classification reaches **macro F1 {category_metrics['macro_f1']:.4f}** across DoS, Probe, R2L and U2R.
- Novel attack types in the official test set are reported separately from known attacks.

## 2. Dataset and splits

| Split | Connections | Attacks | Attack rate |
| --- | ---: | ---: | ---: |
| Train | {split_summary['train_rows']:,} | {split_summary['train_attacks']:,} | {_pct(split_summary['train_rate'])} |
| Validation | {split_summary['val_rows']:,} | {split_summary['val_attacks']:,} | {_pct(split_summary['val_rate'])} |
| Test | {split_summary['test_rows']:,} | {split_summary['test_attacks']:,} | {_pct(split_summary['test_rate'])} |

The official KDDTrain+ and KDDTest+ files are kept separate. Validation is a stratified 15% slice of KDDTrain+. The test set contains attack types that never appear in training, which makes the evaluation harder than a random split.

## 3. Method

1. **Cleaning:** map 39 attack labels into Normal, DoS, Probe, R2L and U2R; clip rates and non-negative counters.
2. **Feature engineering:** total bytes, byte ratio, log byte volumes, error rates, service ratios, connection intensity, privilege score, file activity and failed-login ratio.
3. **Preprocessing:** median imputation and scaling for numeric fields; one-hot encoding for protocol, service and flag.
4. **Model selection:** 3-fold stratified CV over logistic regression, random forest, extra trees and histogram gradient boosting, ranked by PR-AUC.
5. **Calibration:** isotonic calibration of the winning binary model on validation.
6. **Thresholding:** a cost-sensitive policy with a recall floor chooses the lowest threshold within 2x of the minimum validation cost that keeps recall at or above 99.9%. This protects recall when the official test set contains novel attacks.
7. **Attack typing:** a second histogram gradient-boosted model assigns DoS, Probe, R2L or U2R to detected attacks.

### Model comparison

{_comparison_table(comparison)}

## 4. Binary detection performance

| Metric | Value |
| --- | ---: |
| ROC-AUC | {metrics['roc_auc']:.4f} |
| PR-AUC | {metrics['pr_auc']:.4f} |
| Accuracy | {_pct(metrics['accuracy'])} |
| Precision | {_pct(metrics['precision'])} |
| Recall | {_pct(metrics['recall'])} |
| F1 | {metrics['f1']:.4f} |
| Balanced accuracy | {_pct(metrics['balanced_accuracy'])} |
| Brier score | {metrics['brier']:.4f} |
| Log loss | {metrics['log_loss']:.4f} |
| Flagged rate | {_pct(metrics['flagged_rate'])} |
| Missed attacks | {metrics['missed_attacks']} |
| False alarms | {metrics['false_alarms']} |
| Expected cost | {metrics['cost']:.0f} |

Confusion matrix: TN {metrics['confusion_matrix']['tn']:,}, FP {metrics['confusion_matrix']['fp']:,}, FN {metrics['confusion_matrix']['fn']:,}, TP {metrics['confusion_matrix']['tp']:,}.

Validation chose **{policy['threshold']:.2f}** with expected cost **{policy['cost_per_1000']:.2f} per 1,000**. The test-optimal threshold would be {test_optimal['threshold']:.2f} with cost {test_optimal['cost_per_1000']:.2f}; it is reported, not used. The chosen policy is deliberately recall-heavy because the official test set contains novel attack types that score lower than known attacks.

![ROC and PR curves](figures/07_roc_pr.png)

![Calibration](figures/08_calibration.png)

## 5. Attack-type performance

| Metric | Value |
| --- | ---: |
| Accuracy | {category_metrics['accuracy']:.4f} |
| Balanced accuracy | {category_metrics['balanced_accuracy']:.4f} |
| Macro F1 | {category_metrics['macro_f1']:.4f} |
| Weighted F1 | {category_metrics['weighted_f1']:.4f} |

{_category_table(category_metrics)}

![Attack-type confusion](figures/11_attack_type_confusion.png)

## 6. Risk tiers

{_tier_table(tiers)}

![Risk tiers](figures/14_risk_tiers.png)

## 7. Novel attacks

{_markdown_table(novelty)}

## 8. Feature importance

Top individual indicators:

{_markdown_table(top[['feature', 'importance_mean', 'importance_std']])}

Feature-family contribution:

{_group_table(groups)}

![Feature importance](figures/13_feature_importance.png)

## 9. Operational slices

{_slice_table(slices)}

## 10. Limitations

- NSL-KDD is a 1999-derived benchmark, not live enterprise traffic.
- Labels are simulated and do not reflect modern encrypted or cloud-native protocols.
- The official test set contains novel attacks, but it is still a fixed distribution.
- Cost weights are illustrative and should come from SOC economics.
- The model predicts intrusion likelihood, not attribution or intent.

## 11. Reproducibility

```bash
python scripts/fetch_data.py
python -m network_intrusion.pipeline
python -m network_intrusion.cli check
streamlit run dashboard/app.py
```

All metrics, figures, predictions and fitted models are regenerated from `data/raw/KDDTrain+.txt` and `data/raw/KDDTest+.txt`. Checksums are in `artifacts/manifest.json`.

## 12. Next steps

1. Evaluate on CICIDS2017 or UNSW-NB15.
2. Add flow-level drift monitoring.
3. Test adversarial evasion and class imbalance strategies.
4. Calibrate the cost model with SOC review data.
"""
    path = paths["reports"] / "REPORT.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(report, encoding="utf-8")
    return path


def write_model_card(
    *,
    summary: dict,
    model_name: str,
    metrics: dict,
    policy: dict,
    groups: pd.DataFrame,
    category_metrics: dict,
    paths: dict[str, Path],
) -> Path:
    card = f"""# Model Card - Network Intrusion Detector

## Model details

- **Name:** network-intrusion-pipeline
- **Version:** 0.1.0
- **Type:** {model_name.replace('_', ' ')} with isotonic calibration; histogram gradient boosting for attack type
- **Target:** probability that a connection is an attack (`attack = 1`)
- **Training data:** NSL-KDD, {summary['rows']:,} connections, {summary['attack_rate']:.2%} attacks
- **License:** MIT for code; NSL-KDD usage terms for the dataset

## Intended use

Network security triage, IDS research and connection-risk scoring on NSL-KDD-style features.

## Out-of-scope use

- Autonomous blocking without analyst review or allow-listing.
- Applying the score to encrypted or cloud-native traffic without retraining.
- Attribution of attacks to actors or intent.
- Legal or disciplinary determinations.

## Inputs

Forty-one NSL-KDD connection features covering volume, connection behaviour, rate statistics, host statistics, protocol, service and flag.

## Metrics (official test set)

| Metric | Value |
| --- | ---: |
| ROC-AUC | {metrics['roc_auc']:.4f} |
| PR-AUC | {metrics['pr_auc']:.4f} |
| Recall | {metrics['recall']:.4f} |
| Precision | {metrics['precision']:.4f} |
| F1 | {metrics['f1']:.4f} |
| Brier | {metrics['brier']:.4f} |
| Attack-type macro F1 | {category_metrics['macro_f1']:.4f} |

## Policy

- Operating threshold: **{policy['threshold']:.2f}**
- Cost ratio: **{policy['fn_cost']:.0f}:{policy['fp_cost']:.0f}** (missed attack : false alarm)
- Expected cost per 1,000 connections: **{policy['cost_per_1000']:.0f}**

## Feature-group contribution

{_group_table(groups)}

## Limitations

- NSL-KDD is a static, 1999-derived benchmark.
- Modern encrypted and cloud-native traffic is out of distribution.
- Cost weights are illustrative.
- No adversarial robustness evaluation.
- Attack-type labels are coarse and may hide attack variants.

## Maintenance

Retrain on recent flow data, re-check calibration and feature-group importance, and archive the manifest for every release.
"""
    path = paths["reports"] / "MODEL_CARD.md"
    path.write_text(card, encoding="utf-8")
    return path


def write_site(
    *,
    summary: dict,
    model_name: str,
    metrics: dict,
    comparison: pd.DataFrame,
    policy: dict,
    groups: pd.DataFrame,
    tiers: pd.DataFrame,
    importance: pd.DataFrame,
    category_metrics: dict,
    novelty: pd.DataFrame,
    paths: dict[str, Path],
) -> Path:
    comparison_rows = "".join(
        f"<tr><td>{row.model.replace('_', ' ')}</td><td>{row.pr_auc_mean:.4f}</td><td>{row.roc_auc_mean:.4f}</td><td>{row.f1_mean:.4f}</td></tr>"
        for row in comparison.itertuples()
    )
    group_rows = "".join(
        f"<tr><td>{row.group}</td><td>{row.features}</td><td>{row.importance_mean:.5f}</td><td>{row.top_feature}</td></tr>"
        for row in groups.itertuples()
    )
    tier_rows = "".join(
        f"<tr><td>{row.tier}</td><td>{row.connections:,}</td><td>{row.attacks:,}</td><td>{row.attack_rate:.2%}</td></tr>"
        for row in tiers.itertuples()
    )
    importance_rows = "".join(
        f"<tr><td>{row.feature}</td><td>{row.importance_mean:.5f}</td><td>{row.importance_std:.5f}</td></tr>"
        for row in importance.head(12).itertuples()
    )
    category_rows = "".join(
        f"<tr><td>{row.category}</td><td>{row.precision:.4f}</td><td>{row.recall:.4f}</td><td>{row.f1:.4f}</td><td>{row.support:,}</td></tr>"
        for row in category_metrics["per_class"].itertuples()
    )
    novelty_rows = "".join(
        f"<tr><td>{row.group}</td><td>{row.connections:,}</td><td>{row.attacks:,}</td><td>{'' if pd.isna(row.recall) else f'{row.recall:.4f}'}</td><td>{row.mean_score:.4f}</td></tr>"
        for row in novelty.itertuples()
    )
    html = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Network Intrusion Detection Pipeline - Results</title>
<style>
:root {{ color-scheme: light; --ink:#17212b; --muted:#5c6b7a; --accent:#1f6f8b; --bg:#f6f8fa; --card:#fff; --line:#dce3ea; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; color:var(--ink); background:var(--bg); line-height:1.55; }}
header {{ background:linear-gradient(135deg,#123b4a,#1f6f8b); color:#fff; padding:56px 24px; }}
header .wrap, main {{ max-width:1080px; margin:0 auto; }}
h1 {{ margin:0 0 8px; font-size:2.2rem; }}
header p {{ margin:0; color:#d7eef5; max-width:820px; }}
.kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:14px; margin:-30px auto 30px; max-width:1080px; padding:0 24px; }}
.kpi {{ background:var(--card); border:1px solid var(--line); border-radius:14px; padding:18px; box-shadow:0 8px 24px rgba(20,40,60,.07); }}
.kpi b {{ display:block; font-size:1.55rem; color:var(--accent); }}
.kpi span {{ color:var(--muted); font-size:.86rem; }}
main {{ padding:0 24px 60px; }}
section {{ background:var(--card); border:1px solid var(--line); border-radius:14px; padding:24px; margin:20px 0; }}
h2 {{ margin-top:0; font-size:1.35rem; }}
table {{ width:100%; border-collapse:collapse; font-size:.92rem; }}
th, td {{ text-align:left; padding:8px 10px; border-bottom:1px solid var(--line); }}
th {{ color:var(--muted); font-weight:600; }}
img {{ width:100%; height:auto; border-radius:10px; border:1px solid var(--line); margin-top:12px; }}
.grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(320px,1fr)); gap:16px; }}
a {{ color:var(--accent); }}
code {{ background:#eef3f7; padding:2px 6px; border-radius:5px; }}
footer {{ color:var(--muted); text-align:center; padding:30px 24px 50px; font-size:.86rem; }}
</style>
</head>
<body>
<header><div class="wrap">
<h1>Network Intrusion Detection Pipeline</h1>
<p>Binary intrusion triage and attack-type classification on NSL-KDD, with calibrated probabilities, a 10:1 cost-sensitive threshold and novel-attack reporting.</p>
</div></header>
<div class="kpis">
<div class="kpi"><b>{metrics['roc_auc']:.3f}</b><span>ROC-AUC</span></div>
<div class="kpi"><b>{metrics['pr_auc']:.3f}</b><span>PR-AUC</span></div>
<div class="kpi"><b>{metrics['recall']:.1%}</b><span>Attack recall</span></div>
<div class="kpi"><b>{metrics['precision']:.1%}</b><span>Precision</span></div>
<div class="kpi"><b>{category_metrics['macro_f1']:.3f}</b><span>Attack-type macro F1</span></div>
</div>
<main>
<section>
<h2>What this project demonstrates</h2>
<p>Forty-one connection features are enriched with volume, error-rate, host-ratio and privilege features. Four binary classifiers are compared, the winner is calibrated and a cost-sensitive threshold is selected on validation. A second model categorises detected attacks into DoS, Probe, R2L and U2R. The official test split contains novel attack types, which are reported separately.</p>
<p><strong>Selected model:</strong> {model_name.replace('_', ' ')} - <strong>Threshold:</strong> {metrics['threshold']:.2f} - <strong>Cost ratio:</strong> {policy['fn_cost']:.0f}:{policy['fp_cost']:.0f}</p>
</section>
<section>
<h2>Model comparison</h2>
<table><thead><tr><th>Model</th><th>CV PR-AUC</th><th>CV ROC-AUC</th><th>CV F1</th></tr></thead><tbody>{comparison_rows}</tbody></table>
<img src="figures/06_model_comparison.png" alt="Model comparison">
</section>
<section>
<h2>Binary evaluation</h2>
<div class="grid">
<div><img src="figures/07_roc_pr.png" alt="ROC and precision-recall curves"></div>
<div><img src="figures/08_calibration.png" alt="Calibration curve"></div>
</div>
<img src="figures/09_confusion_matrix.png" alt="Confusion matrix">
<img src="figures/10_policy_curve.png" alt="Policy curve">
</section>
<section>
<h2>Attack-type performance</h2>
<table><thead><tr><th>Category</th><th>Precision</th><th>Recall</th><th>F1</th><th>Support</th></tr></thead><tbody>{category_rows}</tbody></table>
<img src="figures/11_attack_type_confusion.png" alt="Attack-type confusion matrix">
<img src="figures/12_per_class_metrics.png" alt="Per-class metrics">
</section>
<section>
<h2>Risk tiers</h2>
<table><thead><tr><th>Tier</th><th>Connections</th><th>Attacks</th><th>Observed attack rate</th></tr></thead><tbody>{tier_rows}</tbody></table>
<img src="figures/14_risk_tiers.png" alt="Risk tiers">
</section>
<section>
<h2>Novel attacks</h2>
<table><thead><tr><th>Group</th><th>Connections</th><th>Attacks</th><th>Recall</th><th>Mean score</th></tr></thead><tbody>{novelty_rows}</tbody></table>
</section>
<section>
<h2>Feature groups</h2>
<table><thead><tr><th>Group</th><th>Features</th><th>Importance</th><th>Top feature</th></tr></thead><tbody>{group_rows}</tbody></table>
<img src="figures/13_feature_importance.png" alt="Permutation importance">
</section>
<section>
<h2>Top indicators</h2>
<table><thead><tr><th>Feature</th><th>Mean drop in AP</th><th>Std</th></tr></thead><tbody>{importance_rows}</tbody></table>
</section>
<section>
<h2>Reproduce</h2>
<p><code>python scripts/fetch_data.py</code><br><code>python -m network_intrusion.pipeline</code><br><code>python -m network_intrusion.cli check</code><br><code>streamlit run dashboard/app.py</code></p>
<p>Full write-up: <a href="RESULTS.md">RESULTS.md</a> - <a href="METHODOLOGY.md">METHODOLOGY.md</a> - <a href="MODEL_CARD.md">MODEL_CARD.md</a></p>
</section>
</main>
<footer>Dataset: NSL-KDD. Code: MIT. Metrics come from the official test split; see the manifest for checksums.</footer>
</body>
</html>
"""
    path = paths["docs"] / "index.html"
    path.write_text(html, encoding="utf-8")

    results = f"""# Results

**Selected model:** {model_name.replace('_', ' ')} (isotonic calibration)
**Operating threshold:** {metrics['threshold']:.2f}

| Metric | Value |
| --- | ---: |
| ROC-AUC | {metrics['roc_auc']:.4f} |
| PR-AUC | {metrics['pr_auc']:.4f} |
| Accuracy | {metrics['accuracy']:.4f} |
| Precision | {metrics['precision']:.4f} |
| Recall | {metrics['recall']:.4f} |
| F1 | {metrics['f1']:.4f} |
| Balanced accuracy | {metrics['balanced_accuracy']:.4f} |
| Brier | {metrics['brier']:.4f} |
| Log loss | {metrics['log_loss']:.4f} |
| Flagged rate | {metrics['flagged_rate']:.4f} |

Confusion matrix: TN {metrics['confusion_matrix']['tn']:,} - FP {metrics['confusion_matrix']['fp']:,} - FN {metrics['confusion_matrix']['fn']:,} - TP {metrics['confusion_matrix']['tp']:,}.

## Model comparison

{_comparison_table(comparison)}

## Policy

- Threshold: {policy['threshold']:.2f}
- Cost ratio: {policy['fn_cost']:.0f}:{policy['fp_cost']:.0f}
- Expected cost per 1,000: {policy['cost_per_1000']:.0f}
- Recall: {policy['recall']:.4f}
- Precision: {policy['precision']:.4f}

## Attack-type performance

{_category_table(category_metrics)}

## Feature groups

{_group_table(groups)}

## Risk tiers

{_tier_table(tiers)}

## Novel attacks

{_markdown_table(novelty)}

## Top indicators

{_markdown_table(importance.head(12)[['feature', 'importance_mean', 'importance_std']])}
"""
    (paths["docs"] / "RESULTS.md").write_text(results, encoding="utf-8")
    (paths["docs"] / "MODEL_CARD.md").write_text(
        (paths["reports"] / "MODEL_CARD.md").read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    feed = {
        "summary": summary,
        "model": model_name,
        "metrics": metrics,
        "comparison": comparison.to_dict(orient="records"),
        "policy": policy,
        "groups": groups.to_dict(orient="records"),
        "tiers": tiers.to_dict(orient="records"),
        "importance": importance.head(15).to_dict(orient="records"),
        "category_metrics": {
            "accuracy": category_metrics["accuracy"],
            "balanced_accuracy": category_metrics["balanced_accuracy"],
            "macro_f1": category_metrics["macro_f1"],
            "weighted_f1": category_metrics["weighted_f1"],
            "per_class": category_metrics["per_class"].to_dict(orient="records"),
        },
        "novelty": novelty.to_dict(orient="records"),
    }
    (paths["dashboard"] / "feed.json").write_text(json.dumps(feed, indent=2), encoding="utf-8")
    return path
