# Policy

## Cost model

A missed attack is treated as **10x** costlier than a false alarm:

```text
expected cost = 10 * false negatives + 1 * false positive
```

The ratio is a planning assumption. Replace it with SOC review cost and incident-impact estimates before deployment.

## Threshold selection

1. Score every validation connection with the calibrated model.
2. Compute expected cost for thresholds from 0.01 to 0.99.
3. Find the minimum validation cost.
4. Keep thresholds within **2x** of that minimum.
5. Among them, choose the **lowest threshold** that achieves at least **99.9% validation recall**.
6. Freeze the threshold and evaluate the official test set once.

The recall floor is deliberate: KDDTest+ contains novel attack types that score lower than known attacks, so a pure cost-minimising threshold can under-detect them.

## Operating point

| Measure | Validation | Official test |
| --- | ---: | ---: |
| Threshold | 0.01 | 0.01 |
| Recall | 100.00% | 84.57% |
| Precision | 99.50% | 96.38% |
| Flagged rate | 46.77% | 49.95% |
| Missed attacks | 0 | 1,980 |
| False alarms | 44 | 408 |
| Expected cost / 1,000 | 2.33 | 896.38 |

The gap between validation and test is the distribution shift from novel attacks. Known-attack recall is 85.26%; novel-attack recall is 82.91%.

## Risk tiers

| Tier | Probability | Action |
| --- | --- | --- |
| Low | 0-10% | Allow with normal monitoring |
| Moderate | 10-40% | Enrich with flow telemetry |
| High | 40-70% | Quarantine and investigate |
| Critical | 70%+ | Block immediately and escalate |

The low tier contains most missed novel attacks because their calibrated scores are below 10%. Treat the low tier as an allow band with residual risk, not as a guarantee.

## Attack-type policy

| Category | Response |
| --- | --- |
| DoS | Rate-limit and protect availability |
| Probe | Block scanner and review exposed services |
| R2L | Force credential reset and review access logs |
| U2R | Isolate host and escalate to incident response |

## Limitations

- NSL-KDD is a 1999-derived benchmark.
- Modern encrypted and cloud-native traffic is out of distribution.
- Cost weights and the recall floor are illustrative.
- No adversarial robustness testing.
- Attack-type labels are coarse.

## Review cadence

- Refresh with recent flow data.
- Re-check calibration and novel-attack recall.
- Track false-alarm burden on analysts.
- Update the cost ratio with SOC data.
- Revisit the recall floor after every drift review.
