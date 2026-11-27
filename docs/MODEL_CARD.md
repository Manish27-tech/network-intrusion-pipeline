# Model Card - Network Intrusion Detector

## Model details

- **Name:** network-intrusion-pipeline
- **Version:** 0.1.0
- **Type:** random forest with isotonic calibration; histogram gradient boosting for attack type
- **Target:** probability that a connection is an attack (`attack = 1`)
- **Training data:** NSL-KDD, 148,517 connections, 48.12% attacks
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
| ROC-AUC | 0.9042 |
| PR-AUC | 0.9068 |
| Recall | 0.8457 |
| Precision | 0.9638 |
| F1 | 0.9009 |
| Brier | 0.1719 |
| Attack-type macro F1 | 0.7470 |

## Policy

- Operating threshold: **0.01**
- Cost ratio: **10:1** (missed attack : false alarm)
- Expected cost per 1,000 connections: **2**

## Feature-group contribution

| group | features | importance_mean | importance_std | top_feature |
| --- | --- | --- | --- | --- |
| categorical | 3 | 0.01448 | 0.00135 | service |
| connection | 16 | 0.00898 | 0.00101 | logged_in |
| host | 10 | 0.00312 | 0.00336 | dst_host_same_src_port_rate |
| rate | 9 | 0.00192 | 0.00242 | srv_count |
| volume | 3 | -0.00164 | 0.00147 | dst_bytes |
| derived | 14 | -0.02953 | 0.00675 | log_dst_bytes |

## Limitations

- NSL-KDD is a static, 1999-derived benchmark.
- Modern encrypted and cloud-native traffic is out of distribution.
- Cost weights are illustrative.
- No adversarial robustness evaluation.
- Attack-type labels are coarse and may hide attack variants.

## Maintenance

Retrain on recent flow data, re-check calibration and feature-group importance, and archive the manifest for every release.
