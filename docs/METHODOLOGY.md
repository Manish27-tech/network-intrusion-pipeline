# Methodology

## Data

- **Source:** NSL-KDD `KDDTrain+.txt` (125,973 connections) and `KDDTest+.txt` (22,544 connections).
- **Target:** `attack = 1` for any non-normal connection.
- **Attack categories:** DoS, Probe, R2L and U2R, mapped from 39 raw labels.
- **Split:** the official train/test files are kept separate. Validation is a stratified 15% slice of KDDTrain+.
- **Novelty:** an attack type in KDDTest+ that never appears in KDDTrain+ is marked `Novel`.

## Feature engineering

- `total_bytes`, `byte_ratio`, `log_src_bytes`, `log_dst_bytes`
- `error_rate`, `srv_error_rate`, `host_error_rate`
- `same_srv_ratio`, `host_srv_ratio`
- `connection_intensity`, `bytes_per_second`
- `privilege_score`, `file_activity`, `failed_login_ratio`
- One-hot encoding for `protocol_type`, `service` and `flag`
- Median imputation and standard scaling for numeric fields

## Model selection

Four candidates are compared with 3-fold stratified cross-validation on a 30,000-row stratified sample, ranked by PR-AUC:

1. Logistic regression with balanced class weights.
2. Random forest with balanced subsample weights.
3. Extra trees with balanced weights.
4. Histogram gradient boosting.

Random forest won with CV PR-AUC 0.99995. Histogram gradient boosting was a close second on PR-AUC but slightly ahead on F1. The final random forest is refit on the full training split.

## Calibration and policy

- The binary model is calibrated with isotonic regression on the validation split.
- The policy minimises `10 * missed attack + 1 * false alarm`.
- To protect recall under novel-attack shift, it chooses the lowest threshold within **2x** of the minimum validation cost that keeps validation recall at or above **99.9%**.
- The chosen threshold is **0.01**, with validation cost **2.33 per 1,000** and validation recall **100%**.
- A policy curve reports recall, precision, flagged rate, missed attacks, false alarms and cost for every threshold from 0.01 to 0.99.

## Evaluation

- Binary discrimination: ROC-AUC and PR-AUC.
- Operating point: accuracy, precision, recall, F1, balanced accuracy, flagged rate, missed attacks, false alarms.
- Probability quality: Brier score and log loss.
- Attack typing: per-class precision, recall, F1, macro F1, weighted F1 and a 4x4 confusion matrix.
- Risk tiers: low, moderate, high, critical.
- Operational slices: protocol, known/novel attack status and attack category.
- Feature-group attribution: categorical, connection, host, rate, volume and derived.

## Reproducibility

```bash
python scripts/fetch_data.py
python -m network_intrusion.pipeline
python -m network_intrusion.cli check
```

All metrics, figures, predictions and fitted models are regenerated from the two raw NSL-KDD files. Checksums are stored in `artifacts/manifest.json`.
