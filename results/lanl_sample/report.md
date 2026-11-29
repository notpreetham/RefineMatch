# RefineMatch on SYNTHETIC SAMPLE in LANL format (not real data)

> **This run uses synthetic traffic written in LANL format. It checks the pipeline only; these are not real-world results.**

Chronological split: 6 training hours (before the first attack, unlabelled), 12 test hours (4 with red-team events, 3 episodes). 1,199 test events. Threshold 0.65 fixed before testing; baselines calibrated on training hours only. Seed 0.

## Window level (1 hour)

| Method | AUC | PR-AUC | Precision | Recall | F1 | FPR | ms/window | events/s |
|---|---|---|---|---|---|---|---|---|
| RefineMatch (full) | 0.891 | 0.804 | 0.80 | 1.00 | 0.89 | 0.12 | 4 | 26095 |
| - no benign contrast | 0.891 | 0.804 | 0.80 | 1.00 | 0.89 | 0.12 | 2 | 51133 |
| - no temporal order | 0.891 | 0.804 | 0.80 | 1.00 | 0.89 | 0.12 | 4 | 25978 |
| - no TCR novelty term | 0.938 | 1.000 | 0.80 | 1.00 | 0.89 | 0.12 | 3 | 29497 |
| - no individualization | 0.859 | 0.804 | 0.75 | 0.75 | 0.75 | 0.12 | 3 | 35470 |
| Threshold rules (Sigma-style) | 0.938 | 1.000 | 0.80 | 1.00 | 0.89 | 0.12 | 0 | 6285746 |
| Per-host z-score | 0.812 | 0.710 | 0.50 | 0.25 | 0.33 | 0.12 | 0 | 566234 |
| WL-histogram anomaly (UNICORN-style) | 0.281 | 0.287 | 0.33 | 1.00 | 0.50 | 1.00 | 0 | 233869 |
| TCR-histogram anomaly | 0.375 | 0.318 | 0.33 | 1.00 | 0.50 | 1.00 | 1 | 84195 |

## Host level ((hour, computer) pairs; RefineMatch variants only)

| Method | Precision | Recall | F1 | TP | FP | FN |
|---|---|---|---|---|---|---|
| RefineMatch (full) | 0.43 | 1.00 | 0.60 | 16 | 21 | 0 |
| - no benign contrast | 0.43 | 1.00 | 0.60 | 16 | 21 | 0 |
| - no temporal order | 0.43 | 1.00 | 0.60 | 16 | 21 | 0 |
| - no TCR novelty term | 0.43 | 1.00 | 0.60 | 16 | 21 | 0 |
| - no individualization | 0.41 | 0.44 | 0.42 | 7 | 10 | 9 |

## Episode level (consecutive red-team hours)

| Method | Detected | Recall | Median latency (s) | Max latency (s) |
|---|---|---|---|---|
| RefineMatch (full) | 3/3 | 1.00 | 3121 | 3155 |
| - no benign contrast | 3/3 | 1.00 | 3121 | 3155 |
| - no temporal order | 3/3 | 1.00 | 3121 | 3155 |
| - no TCR novelty term | 3/3 | 1.00 | 3121 | 3155 |
| - no individualization | 3/3 | 1.00 | 3155 | 6721 |
| Threshold rules (Sigma-style) | 3/3 | 1.00 | 3121 | 3155 |
| Per-host z-score | 1/3 | 0.33 | 6721 | 6721 |
| WL-histogram anomaly (UNICORN-style) | 3/3 | 1.00 | 3121 | 3155 |
| TCR-histogram anomaly | 3/3 | 1.00 | 3121 | 3155 |

## Data and resources

- Rows read 4,939; kept 2,178; outside the selected hours 2,761; dropped: malformed 0, unknown_host 0, self_auth 0, failure 0, unsupported_type 0, out_of_order 0.
- Inferred roles (training hours): dc 1, unknown 50.
- Load 0s, fit 0s, wall 0s. Peak RSS 60 MB (process-wide, all methods).
- Detections by the full system: 7 (3 touch a red-team host).
