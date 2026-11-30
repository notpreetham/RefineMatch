# RefineMatch on LANL cyber1 auth

Chronological split: 24 training hours (before the first attack, unlabelled), 6 test hours (3 with red-team events, 1 episodes). 120,000 test events. Threshold 0.65 fixed before testing; baselines calibrated on training hours only. Seed 0, label-blind subsample of 20,000 events per hour.

## Window level (1 hour)

| Method | AUC | PR-AUC | Precision | Recall | F1 | FPR | ms/window | events/s |
|---|---|---|---|---|---|---|---|---|
| RefineMatch (full) | 0.333 | 0.639 | 0.50 | 1.00 | 0.67 | 1.00 | 2337 | 8558 |
| Threshold rules (Sigma-style) | 0.500 | 1.000 | 0.50 | 1.00 | 0.67 | 1.00 | 8 | 2415741 |
| Per-host z-score | 0.222 | 0.467 | 0.00 | 0.00 | 0.00 | 0.00 | 71 | 281136 |
| WL-histogram anomaly (UNICORN-style) | 1.000 | 1.000 | 0.50 | 1.00 | 0.67 | 1.00 | 92 | 218485 |
| TCR-histogram anomaly | 0.889 | 0.917 | 0.50 | 1.00 | 0.67 | 1.00 | 315 | 63503 |

## Host level ((hour, computer) pairs; RefineMatch variants only)

| Method | Precision | Recall | F1 | TP | FP | FN |
|---|---|---|---|---|---|---|
| RefineMatch (full) | 0.00 | 0.00 | 0.00 | 0 | 128 | 13 |

## Episode level (consecutive red-team hours)

| Method | Detected | Recall | Median latency (s) | Max latency (s) |
|---|---|---|---|---|
| RefineMatch (full) | 1/1 | 1.00 | 315 | 315 |
| Threshold rules (Sigma-style) | 1/1 | 1.00 | 315 | 315 |
| Per-host z-score | 0/1 | 0.00 | n/a | n/a |
| WL-histogram anomaly (UNICORN-style) | 1/1 | 1.00 | 315 | 315 |
| TCR-histogram anomaly | 1/1 | 1.00 | 315 | 315 |

## Data and resources

- Rows read 33,890,842; kept 7,910,578; outside the selected hours 12,710,247; dropped: malformed 0, unknown_host 0, self_auth 11,372,287, failure 36,122, unsupported_type 1,861,607, out_of_order 0.
- Inferred roles (training hours): server 29, unknown 9712.
- Load 45s, fit 38s, wall 100s. Peak RSS 433 MB (process-wide, all methods).
- Detections by the full system: 6 (0 touch a red-team host).
