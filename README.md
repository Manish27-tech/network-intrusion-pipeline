# Network Intrusion Detection Pipeline

[![CI](https://github.com/Manish27-tech/network-intrusion-pipeline/actions/workflows/ci.yml/badge.svg)](https://github.com/Manish27-tech/network-intrusion-pipeline/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

An end-to-end network intrusion detection pipeline on NSL-KDD. It detects attacks from 41 connection features, categorises them into DoS, Probe, R2L and U2R, calibrates probabilities, applies a cost-sensitive policy with a recall floor, and reports performance on known and novel attack types separately.

**Live results:** https://manish27-tech.github.io/network-intrusion-pipeline/

## Results

| Metric | Value |
| --- | ---: |
| Selected model | Random forest |
| ROC-AUC | 0.9042 |
| PR-AUC | 0.9068 |
| Accuracy | 0.8941 |
| Precision | 0.9638 |
| Recall | 0.8457 |
| F1 | 0.9009 |
| Balanced accuracy | 0.9018 |
| Brier score | 0.1719 |
| Operating threshold | 0.01 |
| Flagged rate | 49.95% |
| Missed attacks | 1,980 of 12,833 |
| False alarms | 408 |
| Attack-type macro F1 | 0.7470 |

Attack-type performance on detected attacks:

| Category | Precision | Recall | F1 | Support |
| --- | ---: | ---: | ---: | ---: |
| DoS | 0.9738 | 0.8664 | 0.9169 | 7,460 |
| Probe | 0.5390 | 0.9314 | 0.6828 | 2,421 |
| R2L | 0.9596 | 0.6503 | 0.7752 | 2,885 |
| U2R | 0.6667 | 0.5672 | 0.6129 | 67 |

Novel versus known attacks:

| Group | Connections | Attacks | Recall | Mean score |
| --- | ---: | ---: | ---: | ---: |
| Known | 9,083 | 9,083 | 85.26% | 0.7794 |
| Novel | 3,750 | 3,750 | 82.91% | 0.4714 |

## Why this project

Network intrusion detection is a class-imbalanced, cost-sensitive problem with distribution shift: the official NSL-KDD test set contains attack types that never appear in training. This repository makes that shift visible instead of hiding it behind a random split.

- **Binary triage** catches attacks at a recall-heavy operating point.
- **Attack typing** separates DoS, Probe, R2L and U2R for response playbooks.
- **Calibration** makes probabilities usable for risk tiers.
- **Novel-attack reporting** shows where the model degrades.
- **Cost-sensitive policy** weights a missed attack 10x more than a false alarm, with a recall floor for robustness.

## Architecture

```text
KDDTrain+.txt + KDDTest+.txt
        |
        v
clean + attack-category mapping -> official train/test split
        |
        v
volume / rate / host / privilege features -> one-hot + scaling
        |
        v
select_model (3-fold CV: logistic, random forest, extra trees, HGB)
        |
        v
calibrate_model (isotonic) -> recall-floor cost policy
        |
        v
binary test evaluation -> attack-type model -> novel-attack slices
        |
        v
artifacts/  reports/  docs/  dashboard/
```

## Project layout

```text
network-intrusion-pipeline/
  src/network_intrusion/   data, features, models, evaluation, policy, plots, reports, pipeline
  dashboard/app.py         Streamlit app with policy simulator and live connection assessment
  docs/                    GitHub Pages site, methodology, policy, data dictionary
  reports/                 Markdown report and model card
  artifacts/               metrics, figures, predictions, manifest, fitted models
  scripts/fetch_data.py    reproducible NSL-KDD download
  tests/                   34 tests covering data, features, models, evaluation, policy and manifest
```

## Quickstart

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
source .venv/bin/activate
pip install -e ".[dev]"
python -m network_intrusion.pipeline
streamlit run dashboard/app.py
```

The raw files are committed, so the pipeline runs offline. `python scripts/fetch_data.py` re-downloads them for provenance.

## Reproduce the published numbers

```bash
python -m network_intrusion.pipeline
python -m network_intrusion.cli check
ruff check src tests scripts dashboard
pytest
```

Every metric, figure and prediction is regenerated from `data/raw/KDDTrain+.txt` and `data/raw/KDDTest+.txt`. Checksums are stored in `artifacts/manifest.json`.

## Operating policy

A missed attack is weighted **10x** more heavily than a false alarm. The policy also requires at least **99.9% validation recall** and chooses the lowest threshold within **2x** of the minimum validation cost.

| Threshold | Validation recall | Validation precision | Validation cost / 1,000 |
| ---: | ---: | ---: | ---: |
| 0.01 (chosen) | 100.00% | 99.50% | 2.33 |

The official test set is harder because it contains novel attacks. At the chosen threshold, test recall is 84.57%, precision 96.38% and F1 0.9009.

## Feature-group attribution

| Group | Features | Importance | Top feature |
| --- | ---: | ---: | --- |
| Categorical | 3 | 0.01448 | service |
| Connection | 16 | 0.00898 | logged_in |
| Host | 10 | 0.00312 | dst_host_same_src_port_rate |
| Rate | 9 | 0.00192 | srv_count |
| Volume | 3 | -0.00164 | dst_bytes |
| Derived | 14 | -0.02953 | log_dst_bytes |

Negative group sums mean that permuting those features improves the metric on this sample, which is a sign of redundancy rather than usefulness. The categorical and connection groups carry the clearest signal.

## Key design choices

- **Official split**, not a random split, so novel attacks are evaluated honestly.
- **Random forest** won the 3-fold CV on PR-AUC; histogram gradient boosting was a close second.
- **Isotonic calibration** makes probabilities usable for risk tiers.
- **Recall-floor policy** protects recall under novel-attack distribution shift.
- **Attack-type model** turns a detection into a response category.
- **Raw data is committed** so the project runs without network access.

## Dataset

NSL-KDD, a cleaned version of KDD Cup 1999. 125,973 training connections and 22,544 official test connections. 41 features. Attack labels are mapped to Normal, DoS, Probe, R2L and U2R.

> Tavallaee, M., Bagheri, E., Lu, W. and Ghorbani, A. A. (2009). A detailed analysis of the KDD CUP 99 data set. IEEE Symposium on Computational Intelligence for Security and Defense Applications.

## License

Code is released under the MIT license. See [LICENSE](LICENSE). The dataset retains its original usage terms.
