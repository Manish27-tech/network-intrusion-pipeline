# Results

**Selected model:** random forest (isotonic calibration)
**Operating threshold:** 0.01

| Metric | Value |
| --- | ---: |
| ROC-AUC | 0.9042 |
| PR-AUC | 0.9068 |
| Accuracy | 0.8941 |
| Precision | 0.9638 |
| Recall | 0.8457 |
| F1 | 0.9009 |
| Balanced accuracy | 0.9018 |
| Brier | 0.1719 |
| Log loss | 1.6162 |
| Flagged rate | 0.4995 |

Confusion matrix: TN 9,303 - FP 408 - FN 1,980 - TP 10,853.

## Model comparison

| model | pr_auc_mean | pr_auc_std | roc_auc_mean | roc_auc_std | f1_mean | balanced_accuracy_mean |
| --- | --- | --- | --- | --- | --- | --- |
| random_forest | 0.9999 | 0.0000 | 0.9999 | 0.0000 | 0.9974 | 0.9975 |
| hist_gradient_boosting | 0.9999 | 0.0000 | 0.9999 | 0.0000 | 0.9977 | 0.9978 |
| extra_trees | 0.9999 | 0.0000 | 0.9999 | 0.0000 | 0.9970 | 0.9971 |
| logistic_regression | 0.9958 | 0.0009 | 0.9961 | 0.0003 | 0.9697 | 0.9715 |

## Policy

- Threshold: 0.01
- Cost ratio: 10:1
- Expected cost per 1,000: 2
- Recall: 1.0000
- Precision: 0.9950

## Attack-type performance

| category | precision | recall | f1 | support |
| --- | --- | --- | --- | --- |
| DoS | 0.9738 | 0.8664 | 0.9169 | 7460 |
| Probe | 0.5390 | 0.9314 | 0.6828 | 2421 |
| R2L | 0.9596 | 0.6503 | 0.7752 | 2885 |
| U2R | 0.6667 | 0.5672 | 0.6129 | 67 |

## Feature groups

| group | features | importance_mean | importance_std | top_feature |
| --- | --- | --- | --- | --- |
| categorical | 3 | 0.01448 | 0.00135 | service |
| connection | 16 | 0.00898 | 0.00101 | logged_in |
| host | 10 | 0.00312 | 0.00336 | dst_host_same_src_port_rate |
| rate | 9 | 0.00192 | 0.00242 | srv_count |
| volume | 3 | -0.00164 | 0.00147 | dst_bytes |
| derived | 14 | -0.02953 | 0.00675 | log_dst_bytes |

## Risk tiers

| tier | connections | attacks | attack_rate |
| --- | --- | --- | --- |
| Low | 12846 | 3449 | 26.85% |
| Moderate | 176 | 171 | 97.16% |
| High | 905 | 863 | 95.36% |
| Critical | 8617 | 8350 | 96.90% |

## Novel attacks

| group | connections | attacks | recall | mean_score |
| --- | --- | --- | --- | --- |
| Known | 9083 | 9083 | 0.8526 | 0.7794 |
| Normal | 9711 | 0 |  | 0.0303 |
| Novel | 3750 | 3750 | 0.8291 | 0.4714 |

## Top indicators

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
| hot | 0.00206 | 0.00036 |
| srv_diff_host_rate | 0.00173 | 0.0002 |
