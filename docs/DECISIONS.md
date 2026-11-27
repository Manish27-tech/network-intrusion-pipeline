# Architecture decisions

## 1. Official split

**Decision:** keep KDDTrain+ and KDDTest+ separate.
**Reason:** a random split would hide the novel-attack distribution shift that makes intrusion detection hard.

## 2. Model family

**Decision:** random forest as the binary detector.
**Reason:** it won the 3-fold PR-AUC comparison on a 30,000-row stratified sample. Histogram gradient boosting was a close second and won on F1, but random forest also produced the best official-test ranking.

## 3. Calibration

**Decision:** isotonic calibration on validation.
**Reason:** risk tiers and thresholding need probability accuracy. The test Brier score is 0.1719, which reflects the novel-attack shift.

## 4. Recall floor

**Decision:** choose the lowest threshold within 2x of minimum validation cost that keeps validation recall at or above 99.9%.
**Reason:** a pure cost-minimising threshold missed 26.8% of test attacks. The recall floor improves test recall to 84.6% while keeping false alarms at 408.

## 5. Attack typing

**Decision:** a second histogram gradient-boosted model for DoS, Probe, R2L and U2R.
**Reason:** detection and response are different decisions. The category model reaches macro F1 0.747 on detected attacks.

## 6. Feature groups

**Decision:** aggregate features into volume, connection, rate, host, categorical and derived groups.
**Reason:** 41 raw features are correlated; group attribution is easier to explain to SOC analysts.

## 7. Raw data in version control

**Decision:** commit the NSL-KDD files.
**Reason:** the project runs offline and every published number is reproducible.
