# RefineMatch on SYNTHETIC SAMPLE in LANL format (not real data)

> **This run uses synthetic traffic written in LANL format. It checks the pipeline only; these are not real-world results.**

Chronological split: 6 training hours (before the first attack, unlabelled), 12 test hours (4 with red-team events, 3 episodes). 1,199 test events. Threshold 0.65 fixed before testing; baselines calibrated on training hours only. Seed 0.

## Window level (1 hour)

| Method | AUC | PR-AUC | Precision | Recall | F1 | FPR | ms/window | events/s |
|---|---|---|---|---|---|---|---|---|
| RefineMatch (full) | 0.859 | 0.771 | 0.60 | 0.75 | 0.67 | 0.25 | 4 | 28483 |
| - no history contrast | 0.891 | 0.804 | 0.80 | 1.00 | 0.89 | 0.12 | 4 | 26294 |
| - no benign templates | 0.859 | 0.771 | 0.60 | 0.75 | 0.67 | 0.25 | 2 | 54378 |
| - no temporal order | 0.859 | 0.771 | 0.60 | 0.75 | 0.67 | 0.25 | 3 | 28777 |
| - no TCR novelty term | 0.844 | 0.854 | 0.60 | 0.75 | 0.67 | 0.25 | 3 | 33396 |
| - no individualization | 0.859 | 0.771 | 0.60 | 0.75 | 0.67 | 0.25 | 3 | 28761 |
| Threshold rules (Sigma-style) | 0.938 | 1.000 | 0.80 | 1.00 | 0.89 | 0.12 | 0 | 6879300 |
| Per-host z-score | 0.812 | 0.710 | 0.50 | 0.25 | 0.33 | 0.12 | 0 | 323879 |
| WL-histogram anomaly (UNICORN-style) | 0.281 | 0.287 | 0.33 | 1.00 | 0.50 | 1.00 | 0 | 248296 |
| TCR-histogram anomaly | 0.375 | 0.318 | 0.33 | 1.00 | 0.50 | 1.00 | 1 | 87379 |
| Novel-edge rarity (heuristic) | 0.844 | 0.854 | 0.60 | 0.75 | 0.67 | 0.25 | 0 | 13212127 |

## Host level ((hour, computer) pairs; RefineMatch variants only)

| Method | Precision | Recall | F1 | TP | FP | FN |
|---|---|---|---|---|---|---|
| RefineMatch (full) | 0.30 | 0.56 | 0.39 | 9 | 21 | 7 |
| - no history contrast | 0.43 | 1.00 | 0.60 | 16 | 21 | 0 |
| - no benign templates | 0.30 | 0.56 | 0.39 | 9 | 21 | 7 |
| - no temporal order | 0.30 | 0.56 | 0.39 | 9 | 21 | 7 |
| - no TCR novelty term | 0.30 | 0.56 | 0.39 | 9 | 21 | 7 |
| - no individualization | 0.30 | 0.56 | 0.39 | 9 | 21 | 7 |

## Episode level (consecutive red-team hours)

| Method | Detected | Recall | Median latency (s) | Max latency (s) |
|---|---|---|---|---|
| RefineMatch (full) | 2/3 | 0.67 | 3138 | 3155 |
| - no history contrast | 3/3 | 1.00 | 3121 | 3155 |
| - no benign templates | 2/3 | 0.67 | 3138 | 3155 |
| - no temporal order | 2/3 | 0.67 | 3138 | 3155 |
| - no TCR novelty term | 2/3 | 0.67 | 3138 | 3155 |
| - no individualization | 2/3 | 0.67 | 3138 | 3155 |
| Threshold rules (Sigma-style) | 3/3 | 1.00 | 3121 | 3155 |
| Per-host z-score | 1/3 | 0.33 | 6721 | 6721 |
| WL-histogram anomaly (UNICORN-style) | 3/3 | 1.00 | 3121 | 3155 |
| TCR-histogram anomaly | 3/3 | 1.00 | 3121 | 3155 |
| Novel-edge rarity (heuristic) | 2/3 | 0.67 | 3138 | 3155 |

## Host ranking ((hour, computer) pairs over every active computer; threshold-free)

| Method | Host AUC | Host AP | Precision | Recall | Alerts/hour | TP | FP | FN |
|---|---|---|---|---|---|---|---|---|
| RefineMatch (full) | 0.873 | 0.3819 | 0.300 | 0.56 | 2.5 | 9 | 21 | 7 |
| - no history contrast | 0.958 | 0.3922 | 0.432 | 1.00 | 3.1 | 16 | 21 | 0 |
| - no benign templates | 0.873 | 0.3819 | 0.300 | 0.56 | 2.5 | 9 | 21 | 7 |
| - no temporal order | 0.872 | 0.3792 | 0.300 | 0.56 | 2.5 | 9 | 21 | 7 |
| - no TCR novelty term | 0.868 | 0.2814 | 0.300 | 0.56 | 2.5 | 9 | 21 | 7 |
| - no individualization | 0.873 | 0.3819 | 0.300 | 0.56 | 2.5 | 9 | 21 | 7 |
| Per-host z-score | 0.822 | 0.3352 | 0.000 | 0.00 | 0.2 | 0 | 3 | 16 |
| Novel-edge rarity (heuristic) | 0.869 | 0.2851 | 0.321 | 0.56 | 2.3 | 9 | 19 | 7 |

## Held-out evaluation (hours >= 100; not looked at while designing)

3 hours (0 with red-team events, 0 episodes).

| Method | Window AUC | Window FPR | Window recall | Host AUC | Host AP | Host precision | Host recall | Episodes |
|---|---|---|---|---|---|---|---|---|
| RefineMatch (full) | n/a | 0.00 | 0.00 | n/a | n/a | n/a | n/a | 0/0 |
| - no history contrast | n/a | 0.00 | 0.00 | n/a | n/a | n/a | n/a | 0/0 |
| - no benign templates | n/a | 0.00 | 0.00 | n/a | n/a | n/a | n/a | 0/0 |
| - no temporal order | n/a | 0.00 | 0.00 | n/a | n/a | n/a | n/a | 0/0 |
| - no TCR novelty term | n/a | 0.00 | 0.00 | n/a | n/a | n/a | n/a | 0/0 |
| - no individualization | n/a | 0.00 | 0.00 | n/a | n/a | n/a | n/a | 0/0 |
| Threshold rules (Sigma-style) | n/a | 0.00 | 0.00 | – | – | – | – | 0/0 |
| Per-host z-score | n/a | 0.00 | 0.00 | n/a | n/a | n/a | n/a | 0/0 |
| WL-histogram anomaly (UNICORN-style) | n/a | 1.00 | 0.00 | – | – | – | – | 0/0 |
| TCR-histogram anomaly | n/a | 1.00 | 0.00 | – | – | – | – | 0/0 |
| Novel-edge rarity (heuristic) | n/a | 0.00 | 0.00 | n/a | n/a | n/a | n/a | 0/0 |

## Data and resources

- Rows read 4,939; kept 2,178; outside the selected hours 2,761; dropped: malformed 0, unknown_host 0, self_auth 0, failure 0, unsupported_type 0, out_of_order 0.
- Inferred roles (training hours): dc 1, unknown 50.
- Load 0s, fit 0s, wall 0s. Peak RSS 58 MB (process-wide, all methods).
- Detections by the full system: 24 (9 touch a red-team host).
