# RefineMatch on LANL cyber1 auth

Chronological split: 24 training hours (before the first attack, unlabelled), 132 test hours (84 with red-team events, 29 episodes). 6,600,000 test events. Threshold 0.65 fixed before testing; baselines calibrated on training hours only. Seed 0, label-blind subsample of 50,000 events per hour.

## Window level (1 hour)

| Method | AUC | PR-AUC | Precision | Recall | F1 | FPR | ms/window | events/s |
|---|---|---|---|---|---|---|---|---|
| RefineMatch (full) | 0.692 | 0.804 | 0.64 | 1.00 | 0.78 | 1.00 | 4399 | 11365 |
| - no benign contrast | 0.692 | 0.804 | 0.64 | 1.00 | 0.78 | 1.00 | 2429 | 20586 |
| - no temporal order | 0.653 | 0.751 | 0.64 | 1.00 | 0.78 | 1.00 | 4103 | 12186 |
| - no TCR novelty term | 0.500 | 0.680 | 0.64 | 1.00 | 0.78 | 1.00 | 3845 | 13003 |
| - no individualization | 0.498 | 0.715 | 0.62 | 0.65 | 0.64 | 0.71 | 2001 | 24993 |
| Threshold rules (Sigma-style) | 0.500 | 0.680 | 0.64 | 1.00 | 0.78 | 1.00 | 13 | 3824033 |
| Per-host z-score | 0.255 | 0.520 | 0.41 | 0.08 | 0.14 | 0.21 | 408 | 122613 |
| WL-histogram anomaly (UNICORN-style) | 0.671 | 0.745 | 0.64 | 1.00 | 0.78 | 1.00 | 250 | 199695 |
| TCR-histogram anomaly | 0.586 | 0.688 | 0.64 | 1.00 | 0.78 | 1.00 | 1039 | 48103 |

## Host level ((hour, computer) pairs; RefineMatch variants only)

| Method | Precision | Recall | F1 | TP | FP | FN |
|---|---|---|---|---|---|---|
| RefineMatch (full) | 0.01 | 0.04 | 0.01 | 24 | 2924 | 574 |
| - no benign contrast | 0.01 | 0.04 | 0.01 | 24 | 2924 | 574 |
| - no temporal order | 0.01 | 0.05 | 0.02 | 30 | 3044 | 568 |
| - no TCR novelty term | 0.01 | 0.04 | 0.01 | 24 | 2924 | 574 |
| - no individualization | 0.00 | 0.00 | 0.00 | 1 | 411 | 597 |

## Episode level (consecutive red-team hours)

| Method | Detected | Recall | Median latency (s) | Max latency (s) |
|---|---|---|---|---|
| RefineMatch (full) | 29/29 | 1.00 | 1921 | 3348 |
| - no benign contrast | 29/29 | 1.00 | 1921 | 3348 |
| - no temporal order | 29/29 | 1.00 | 1921 | 3348 |
| - no TCR novelty term | 29/29 | 1.00 | 1921 | 3348 |
| - no individualization | 22/29 | 0.76 | 2217 | 11408 |
| Threshold rules (Sigma-style) | 29/29 | 1.00 | 1921 | 3348 |
| Per-host z-score | 5/29 | 0.17 | 2249 | 34112 |
| WL-histogram anomaly (UNICORN-style) | 29/29 | 1.00 | 1921 | 3348 |
| TCR-histogram anomaly | 29/29 | 1.00 | 1921 | 3348 |

## Data and resources

- Rows read 625,416,638; kept 47,694,672; outside the selected hours 496,089,813; dropped: malformed 0, unknown_host 0, self_auth 68,806,039, failure 262,786, unsupported_type 12,563,327, out_of_order 0.
- Inferred roles (training hours): server 19, unknown 9884.
- Load 542s, fit 149s, wall 3142s. Peak RSS 3042 MB (process-wide, all methods).
- Detections by the full system: 132 (5 touch a red-team host).
