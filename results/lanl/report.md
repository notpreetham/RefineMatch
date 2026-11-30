# RefineMatch on LANL cyber1 auth

Chronological split: 24 training hours (before the first attack, unlabelled), 132 test hours (84 with red-team events, 29 episodes). 41,208,634 test events. Threshold 0.65 fixed before testing; baselines calibrated on training hours only. Seed 0.

## Window level (1 hour)

| Method | AUC | PR-AUC | Precision | Recall | F1 | FPR | ms/window | events/s |
|---|---|---|---|---|---|---|---|---|
| RefineMatch (full) | 0.544 | 0.718 | 0.64 | 1.00 | 0.78 | 1.00 | 25388 | 12297 |
| - no history contrast | 0.444 | 0.600 | 0.64 | 1.00 | 0.78 | 1.00 | 6516 | 47908 |
| - no benign templates | 0.544 | 0.718 | 0.64 | 1.00 | 0.78 | 1.00 | 3474 | 89863 |
| - no temporal order | 0.544 | 0.718 | 0.64 | 1.00 | 0.78 | 1.00 | 25054 | 12460 |
| - no TCR novelty term | 0.509 | 0.693 | 0.64 | 1.00 | 0.78 | 1.00 | 18965 | 16462 |
| - no individualization | 0.544 | 0.718 | 0.64 | 1.00 | 0.78 | 1.00 | 25446 | 12269 |
| Threshold rules (Sigma-style) | 0.500 | 0.680 | 0.64 | 1.00 | 0.78 | 1.00 | 57 | 5442373 |
| Per-host z-score | 0.881 | 0.919 | 0.92 | 0.77 | 0.84 | 0.12 | 592 | 527658 |
| WL-histogram anomaly (UNICORN-style) | 0.396 | 0.560 | 0.64 | 1.00 | 0.78 | 1.00 | 448 | 696980 |
| TCR-histogram anomaly | 0.522 | 0.648 | 0.64 | 1.00 | 0.78 | 1.00 | 3927 | 79500 |
| Novel-edge rarity (heuristic) | 0.509 | 0.693 | 0.64 | 1.00 | 0.78 | 1.00 | 124 | 2510236 |

## Host level ((hour, computer) pairs; RefineMatch variants only)

| Method | Precision | Recall | F1 | TP | FP | FN |
|---|---|---|---|---|---|---|
| RefineMatch (full) | 0.03 | 0.19 | 0.05 | 115 | 3925 | 483 |
| - no history contrast | 0.01 | 0.04 | 0.01 | 23 | 2879 | 575 |
| - no benign templates | 0.03 | 0.19 | 0.05 | 115 | 3925 | 483 |
| - no temporal order | 0.03 | 0.19 | 0.05 | 116 | 4033 | 482 |
| - no TCR novelty term | 0.03 | 0.21 | 0.05 | 127 | 4363 | 471 |
| - no individualization | 0.03 | 0.19 | 0.05 | 115 | 3925 | 483 |

## Episode level (consecutive red-team hours)

| Method | Detected | Recall | Median latency (s) | Max latency (s) |
|---|---|---|---|---|
| RefineMatch (full) | 29/29 | 1.00 | 1921 | 3348 |
| - no history contrast | 29/29 | 1.00 | 1921 | 3348 |
| - no benign templates | 29/29 | 1.00 | 1921 | 3348 |
| - no temporal order | 29/29 | 1.00 | 1921 | 3348 |
| - no TCR novelty term | 29/29 | 1.00 | 1921 | 3348 |
| - no individualization | 29/29 | 1.00 | 1921 | 3348 |
| Threshold rules (Sigma-style) | 29/29 | 1.00 | 1921 | 3348 |
| Per-host z-score | 22/29 | 0.76 | 1816 | 3140 |
| WL-histogram anomaly (UNICORN-style) | 29/29 | 1.00 | 1921 | 3348 |
| TCR-histogram anomaly | 29/29 | 1.00 | 1921 | 3348 |
| Novel-edge rarity (heuristic) | 29/29 | 1.00 | 1921 | 3348 |

## Host ranking ((hour, computer) pairs over every active computer; threshold-free)

| Method | Host AUC | Host AP | Precision | Recall | Alerts/hour | TP | FP | FN |
|---|---|---|---|---|---|---|---|---|
| RefineMatch (full) | 0.598 | 0.0043 | 0.028 | 0.19 | 30.6 | 115 | 3925 | 483 |
| - no history contrast | 0.518 | 0.0009 | 0.008 | 0.04 | 22.0 | 23 | 2879 | 575 |
| - no benign templates | 0.598 | 0.0043 | 0.028 | 0.19 | 30.6 | 115 | 3925 | 483 |
| - no temporal order | 0.600 | 0.0044 | 0.028 | 0.19 | 31.4 | 116 | 4033 | 482 |
| - no TCR novelty term | 0.606 | 0.0048 | 0.028 | 0.21 | 34.0 | 127 | 4363 | 471 |
| - no individualization | 0.598 | 0.0043 | 0.028 | 0.19 | 30.6 | 115 | 3925 | 483 |
| Per-host z-score | 0.521 | 0.0007 | 0.000 | 0.00 | 0.5 | 0 | 71 | 598 |
| Novel-edge rarity (heuristic) | 0.836 | 0.0137 | 0.025 | 0.56 | 101.1 | 336 | 13008 | 262 |

## Held-out evaluation (hours >= 100; not looked at while designing)

117 hours (77 with red-team events, 24 episodes).

| Method | Window AUC | Window FPR | Window recall | Host AUC | Host AP | Host precision | Host recall | Episodes |
|---|---|---|---|---|---|---|---|---|
| RefineMatch (full) | 0.530 | 1.00 | 1.00 | 0.592 | 0.0040 | 0.028 | 0.18 | 24/24 |
| - no history contrast | 0.416 | 1.00 | 1.00 | 0.514 | 0.0007 | 0.007 | 0.03 | 24/24 |
| - no benign templates | 0.530 | 1.00 | 1.00 | 0.592 | 0.0040 | 0.028 | 0.18 | 24/24 |
| - no temporal order | 0.530 | 1.00 | 1.00 | 0.594 | 0.0041 | 0.028 | 0.18 | 24/24 |
| - no TCR novelty term | 0.499 | 1.00 | 1.00 | 0.600 | 0.0046 | 0.028 | 0.20 | 24/24 |
| - no individualization | 0.530 | 1.00 | 1.00 | 0.592 | 0.0040 | 0.028 | 0.18 | 24/24 |
| Threshold rules (Sigma-style) | 0.500 | 1.00 | 1.00 | – | – | – | – | 24/24 |
| Per-host z-score | 0.895 | 0.15 | 0.84 | 0.527 | 0.0008 | 0.000 | 0.00 | 22/24 |
| WL-histogram anomaly (UNICORN-style) | 0.312 | 1.00 | 1.00 | – | – | – | – | 24/24 |
| TCR-histogram anomaly | 0.467 | 1.00 | 1.00 | – | – | – | – | 24/24 |
| Novel-edge rarity (heuristic) | 0.499 | 1.00 | 1.00 | 0.832 | 0.0136 | 0.025 | 0.55 | 24/24 |

## Data and resources

- Rows read 625,416,638; kept 47,694,672; outside the selected hours 496,089,813; dropped: malformed 0, unknown_host 0, self_auth 68,806,039, failure 262,786, unsupported_type 12,563,327, out_of_order 0.
- Inferred roles (training hours): server 13, unknown 10118.
- Load 1611s, fit 452s, wall 50443s. Peak RSS 1966 MB (process-wide, all methods).
- Detections by the full system: 3076 (13 touch a red-team host).
