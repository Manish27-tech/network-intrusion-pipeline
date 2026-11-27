# Network Intrusion Detection Pipeline

**Dataset:** NSL-KDD - 148,517 connections, 71,463 attacks (48.12%).
**Task:** detect intrusions from connection records and categorise attacks into DoS, Probe, R2L and U2R.
**Operating model:** random forest with isotonic calibration and a cost-sensitive threshold.

## 1. Executive summary

- Official test-set **ROC-AUC 0.9042**, **PR-AUC 0.9068**, **recall 84.57%** and **precision 96.38%**.
- At threshold **0.01**, **49.95%** of connections are flagged and **1980** attacks are missed.
- The policy minimises `10 x missed attack + 1 x false alarm`, then chooses the lowest threshold within 2x of the minimum cost that keeps validation recall at or above 99.9%.
- Attack-type classification reaches **macro F1 0.7470** across DoS, Probe, R2L and U2R.
- Novel attack types in the official test set are reported separately from known attacks.

## 2. Dataset and splits

| Split | Connections | Attacks | Attack rate |
| --- | ---: | ---: | ---: |
| Train | 107,077 | 49,836 | 46.54% |
| Validation | 18,896 | 8,794 | 46.54% |
| Test | 22,544 | 12,833 | 56.92% |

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

| model | pr_auc_mean | pr_auc_std | roc_auc_mean | roc_auc_std | f1_mean | balanced_accuracy_mean |
| --- | --- | --- | --- | --- | --- | --- |
| random_forest | 0.9999 | 0.0000 | 0.9999 | 0.0000 | 0.9974 | 0.9975 |
| hist_gradient_boosting | 0.9999 | 0.0000 | 0.9999 | 0.0000 | 0.9977 | 0.9978 |
| extra_trees | 0.9999 | 0.0000 | 0.9999 | 0.0000 | 0.9970 | 0.9971 |
| logistic_regression | 0.9958 | 0.0009 | 0.9961 | 0.0003 | 0.9697 | 0.9715 |

## 4. Binary detection performance

| Metric | Value |
| --- | ---: |
| ROC-AUC | 0.9042 |
| PR-AUC | 0.9068 |
| Accuracy | 89.41% |
| Precision | 96.38% |
| Recall | 84.57% |
| F1 | 0.9009 |
| Balanced accuracy | 90.18% |
| Brier score | 0.1719 |
| Log loss | 1.6162 |
| Flagged rate | 49.95% |
| Missed attacks | 1980 |
| False alarms | 408 |
| Expected cost | 20208 |

Confusion matrix: TN 9,303, FP 408, FN 1,980, TP 10,853.

Validation chose **0.01** with expected cost **2.33 per 1,000**. The test-optimal threshold would be 0.01 with cost 896.38; it is reported, not used. The chosen policy is deliberately recall-heavy because the official test set contains novel attack types that score lower than known attacks.

![ROC and PR curves](figures/07_roc_pr.png)

![Calibration](figures/08_calibration.png)

## 5. Attack-type performance

| Metric | Value |
| --- | ---: |
| Accuracy | 0.8285 |
| Balanced accuracy | 0.7538 |
| Macro F1 | 0.7470 |
| Weighted F1 | 0.8393 |

| category | precision | recall | f1 | support |
| --- | --- | --- | --- | --- |
| DoS | 0.9738 | 0.8664 | 0.9169 | 7460 |
| Probe | 0.5390 | 0.9314 | 0.6828 | 2421 |
| R2L | 0.9596 | 0.6503 | 0.7752 | 2885 |
| U2R | 0.6667 | 0.5672 | 0.6129 | 67 |

![Attack-type confusion](figures/11_attack_type_confusion.png)

## 6. Risk tiers

| tier | connections | attacks | attack_rate |
| --- | --- | --- | --- |
| Low | 12846 | 3449 | 26.85% |
| Moderate | 176 | 171 | 97.16% |
| High | 905 | 863 | 95.36% |
| Critical | 8617 | 8350 | 96.90% |

![Risk tiers](figures/14_risk_tiers.png)

## 7. Novel attacks

| group | connections | attacks | recall | mean_score |
| --- | --- | --- | --- | --- |
| Known | 9083 | 9083 | 0.8526 | 0.7794 |
| Normal | 9711 | 0 |  | 0.0303 |
| Novel | 3750 | 3750 | 0.8291 | 0.4714 |

## 8. Feature importance

Top individual indicators:

| feature | importance_mean | importance_std |
| --- | --- | --- |
| service | 0.00828 | 0.00109 |
| protocol_type | 0.00647 | 0.00013 |
| log_dst_bytes | 0.00584 | 0.00053 |
| dst_bytes | 0.00578 | 0.00042 |
| logged_in | 0.00387 | 0.00026 |
| dst_host_same_src_port_rate | 0.00304 | 0.00019 |
| dst_host_srv_diff_host_rate | 0.00295 | 0.00036 |
| srv_count | 0.00268 | 0.0004 |
| is_guest_login | 0.00248 | 0.00017 |
| dst_host_srv_rerror_rate | 0.0021 | 0.00052 |

Feature-family contribution:

| group | features | importance_mean | importance_std | top_feature |
| --- | --- | --- | --- | --- |
| categorical | 3 | 0.01448 | 0.00135 | service |
| connection | 16 | 0.00898 | 0.00101 | logged_in |
| host | 10 | 0.00312 | 0.00336 | dst_host_same_src_port_rate |
| rate | 9 | 0.00192 | 0.00242 | srv_count |
| volume | 3 | -0.00164 | 0.00147 | dst_bytes |
| derived | 14 | -0.02953 | 0.00675 | log_dst_bytes |

![Feature importance](figures/13_feature_importance.png)

## 9. Operational slices

| slice | group | connections | attacks | flag_rate | recall | precision | mean_score |
| --- | --- | --- | --- | --- | --- | --- | --- |
| protocol_type | icmp | 1043 | 950 | 0.9511 | 0.9968 | 0.9546 | 0.9395 |
| protocol_type | tcp | 18880 | 11038 | 0.5045 | 0.8469 | 0.9814 | 0.4047 |
| protocol_type | udp | 2621 | 845 | 0.2839 | 0.6604 | 0.7500 | 0.1985 |
| unseen_attack | Known | 9083 | 9083 | 0.8526 | 0.8526 | 1.0000 | 0.7794 |
| unseen_attack | Normal | 9711 | 0 | 0.0420 |  | 0.0000 | 0.0303 |
| unseen_attack | Novel | 3750 | 3750 | 0.8291 | 0.8291 | 1.0000 | 0.4714 |
| attack_category | DoS | 7460 | 7460 | 0.9609 | 0.9609 | 1.0000 | 0.8565 |
| attack_category | Normal | 9711 | 0 | 0.0420 |  | 0.0000 | 0.0303 |
| attack_category | Probe | 2421 | 2421 | 0.9971 | 0.9971 | 1.0000 | 0.8991 |
| attack_category | R2L | 2885 | 2885 | 0.4239 | 0.4239 | 1.0000 | 0.0916 |
| attack_category | U2R | 67 | 67 | 0.7164 | 0.7164 | 1.0000 | 0.2533 |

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
