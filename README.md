# RefineMatch

**Temporal-graph attack-pattern matching with benign-template contrast, verifiable detection
certificates and bounded-threat-model robustness.**

> **Status.** The core algorithm is tested (101 tests) and evaluated on a synthetic enterprise benchmark
> and on the real LANL red-team dataset (full 30-day red-team period, unsubsampled). **On LANL the result
> is negative:** RefineMatch ranks red-team hosts above chance (held-out host AUC 0.59) but below a simple
> novel-edge rarity heuristic (0.83), and like most baselines it raises an alert in every hour. See
> [LANL (real data)](#lanl-real-data).

## 1. Problem and motivation

Enterprise intrusion detection over authentication and network logs has two recurring failure modes:

* **Look-alike false positives.** Many attack behaviours (remote logon chains, ticket bursts, scans,
  beacons, uploads) have sanctioned twins: jump-host administration, monitoring sweeps, ticket renewal,
  update polling, cloud sync. Rules and anomaly scores flag both.
* **Unverifiable alerts.** Learned detectors and graph sketches produce a score, not a reason. An analyst
  cannot check *which* events made the alert, or how much an attacker would have to change to avoid it.

## 2. Research objective

To test whether **temporal attack-pattern containment**, combined with **benign-behaviour-aware scoring**
and **independently verifiable evidence**, gives meaningful improvements over conventional detectors
(threshold rules, per-host statistics, Weisfeiler–Leman graph-histogram anomaly detection) on the
behaviours those patterns describe. It also asks what each component contributes, measured with ablations.

## 3. Architecture

```
 logs ──► ingestion ──► temporal graph ──► temporal colour refinement (TCR) ──► benign colour profile
 (LANL,     (normalise,    (typed, time-       (causal WL; incremental,             (novelty term)
  CSV,       unknown        ordered edges,       append-local)                            │
  synthetic) stays unknown) roles)                                                        ▼
                               │                                                  contrastive score
                               └──► IR temporal subgraph matching ──► attack sim × (1 − λ·benign sim) × novelty
                                    (attack + benign templates)              │
                                                                             ├──► detection certificate (re-checkable)
                                                                             ├──► robustness bound (stated threat model)
                                                                             └──► campaign stitching across windows
```

| Directory | Contents |
|---|---|
| `src/core` | data models, configuration, event and role vocabulary |
| `src/ingestion` | LANL / CSV loaders (bounded-memory streaming), synthetic enterprise generator |
| `src/graph` | temporal graph, role inference, typed time-sorted index, streaming detector |
| `src/refinement` | deterministic multiset hashing, TCR (batch + incremental), static WL, kernels |
| `src/matching` | pattern language, individualization–refinement matcher, template library |
| `src/scoring` | contrastive scorer, benign colour profile, campaign stitching |
| `src/explanation` | detection certificates and an independent verifier |
| `src/robustness` | robustness certificates, adversarial perturbations |
| `src/sharing` | anonymised, signed template export/import |
| `src/templates_llm` | optional Claude-drafted templates behind validation gates |
| `src/evaluation` | baselines, metrics, synthetic suite (E1–E9), LANL evaluation |
| `app/` | Streamlit dashboard |
| `docs/` | research report, publication roadmap |

## 4. Algorithm workflow (one time window)

1. **Graph.** Events become typed, timestamped edges. Roles come from an asset inventory if one is
   available; otherwise they are inferred from the services a host answers. Hosts with no evidence are
   `unknown`, never an invented specialised role.
2. **TCR.** Each event carries the other endpoint's colour *strictly before* its timestamp. Colours
   therefore encode causal (time-respecting) structure, and appending an event changes only its two
   endpoints, so streaming updates cost O(K) hashes per event.
3. **Matching.** For every attack template, candidate sets are refined by containment until they stop
   changing. Individualization branches on the most constrained node, causal order is verified with
   earliest-feasible timestamps, interchangeable leaves are compressed, and relaxed variants are tried
   (thresholds and edge subsets). Every bounded step reports whether it hit a limit.
4. **Contrastive score.** `score = attack_sim × (1 − λ · benign_sim) × (α + (1 − α) · novelty)`, where
   `benign_sim` is the best explanation of the same evidence by a benign template, and `novelty` is
   how rare the hosts' TCR colours are in benign history (α = 0.85, λ = 1, threshold 0.65).
5. **Outputs.** Alerts carry a certificate (embedding, one raw event per step, causal order, refinement
   trace, why each benign template fails). They also carry a robustness bound: the minimum number of
   event deletions or insertions to evade, under fixed timestamps and fixed roles. Alerts across windows
   are stitched into campaigns.

## 5. Contributions (each tied to code and an experiment)

| # | Contribution | Code | Evidence |
|---|---|---|---|
| 1 | Temporal colour refinement: causal WL with incremental, append-local updates | `src/refinement/temporal.py` | E5: incremental update ≈ ×136 faster than recomputing static WL |
| 2 | Individualization–refinement temporal subgraph matching, with explicit completeness reporting | `src/matching/matcher.py` | E9; 36 correctness regression tests |
| 3 | Contrastive scoring against benign look-alike templates | `src/scoring/contrastive.py` | E1/E2 ablation: FPR 0.00 vs 0.74 without it (synthetic) |
| 4 | Detection certificates re-checked by an independent verifier | `src/explanation/certificate.py` | E7: 60/60 verified, 60/60 tampered rejected |
| 5 | Robustness lower bounds under an explicit fixed-timestamp / fixed-role edit model | `src/robustness/certify.py` | E4: 0 violations in 141 attacks below the bound |
| 6 | Multi-window campaign stitching | `src/scoring/campaign.py` | E6 |
| 7 | Anonymised, signed behaviour templates for sharing | `src/sharing/fingerprint.py` | E8 |

These are design contributions demonstrated on synthetic data. Whether they improve on existing systems
on real data is exactly what the LANL evaluation is for.

## 6. Datasets

| Dataset | Status | Notes |
|---|---|---|
| Synthetic enterprise (`src/ingestion/synthetic.py`) | used for E1–E9 | 5 attack kinds and 6 hard-negative look-alikes; oracle host roles |
| **LANL cyber1 auth + red team** (primary real dataset) | **evaluated** (days 1–30, unsubsampled) | `auth.txt.gz` (~7 GB) and `redteam.txt.gz`; request access at csr.lanl.gov/data/cyber1 |
| LANL-format synthetic sample | pipeline check only | `--make-sample`; always labelled synthetic |
| Generic CSV (Zeek / CIC flows) | loader only | not evaluated |

**Why LANL.** Its red-team ground truth is authentication-based lateral movement, which matches the
`lateral_movement` template directly. Its auth records map onto the event vocabulary (`auth_remote`,
`kerberos_tgs`, `kerberos_tgt`) without guessing.

**Limitations.** Only some templates apply to LANL auth data. There is no asset inventory, so specialised
roles (jump host, monitoring, backup) cannot be inferred, which means the benign templates that need
them cannot fire. Red-team labels mark individual logons, not full campaigns.

### Synthetic tests vs real-world evaluation
* **Unit and regression tests** (`tests/`) check algorithmic properties on tiny hand-built graphs.
* **The synthetic benchmark** (E1–E9) shows each mechanism works and matters. It shares design
  assumptions with the templates, so its near-perfect scores are *not* evidence of real-world performance.
* **The real-world evaluation** (`src/evaluation/lanl.py`) runs on LANL with a chronological split and
  frozen templates. Only its numbers can support a performance claim.

## 7. Experimental methodology (LANL)

* **Chronological split.** Training uses the hours immediately before the first red-team event (no
  labels used). Testing uses every hour with red-team activity, plus seeded benign hours after the first attack.
* **Frozen settings.** Roles are inferred from training hours, then frozen. The threshold (0.65) and
  templates are fixed before testing. Baseline thresholds are calibrated to 5% FPR on training hours.
  Labels are read only by the scorer of the evaluation (a test checks that detection ignores them).
* **Same inputs.** Every method sees the same windows. With `--max-events`, all methods share the same
  label-blind uniform subsample.
* **Units, never mixed:**
  * *Window* (1 hour): AUC, PR-AUC, precision, recall, F1, FPR.
  * *Host* (hour, computer): precision, recall, F1.
  * *Episode* (consecutive red-team hours): recall, detection latency.
* **Resources:** runtime per window, throughput (events/s), load and fit time, peak RSS.

### Baselines and ablations
* Ablations (one component off): no benign contrast, no temporal order, no TCR novelty term, no individualization.
* Baselines:
  * threshold rules (Sigma-style);
  * per-host z-score;
  * WL-histogram anomaly (structural, UNICORN-style);
  * TCR-histogram anomaly (colour refinement only).
* On the synthetic benchmark only: a supervised host-level WL + logistic-regression baseline (uses labels).

## 8. Results

### Synthetic benchmark (`results/report.md`, 148 test windows, seed 0)

| Detector | AUC | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|
| RefineMatch (full) | 1.000 | 1.00 | 1.00 | 1.00 | 0.00 |
| − no benign contrast | 0.871 | 0.48 | 1.00 | 0.65 | 0.74 |
| − no temporal order | 0.904 | 0.80 | 1.00 | 0.89 | 0.17 |
| − no novelty term | 1.000 | 1.00 | 1.00 | 1.00 | 0.00 |
| − no individualization | 0.940 | 1.00 | 0.88 | 0.94 | 0.00 |
| Threshold rules | 0.636 | 0.48 | 1.00 | 0.65 | 0.73 |
| Per-host z-score | 0.716 | 0.60 | 0.20 | 0.30 | 0.09 |
| WL-histogram anomaly | 0.489 | 0.45 | 0.15 | 0.23 | 0.12 |
| Host WL + logistic regression (supervised) | 0.565 | 0.56 | 0.15 | 0.24 | 0.08 |

Weak spots the synthetic experiments already show:
* recall falls to 0.50 at maximum stealth, where rules keep 0.87 (at FPR 0.73);
* exfiltration's certified radius is 1 edit;
* 15-minute timing jitter reduces detection to 0.83;
* the novelty (TCR) term has no measurable effect on the synthetic benchmark.

### LANL (real data)
Full run: 24 unlabelled training hours before the first attack, then all 84 red-team hours plus 48 seeded
attack-free hours, every hour unsubsampled (41.2 M test events). The auth-log profile adds benign access
history (a logon seen before, or into a widely used server, is explained as benign) and a single-logon
template `remote_logon_novel`. These were designed on hours < 100 only; hours ≥ 100 (77 red-team hours,
24 episodes) are the **held-out** result. Full tables: `results/lanl/report.md`.

| Held-out (hours ≥ 100) | Window FPR | Host AUC | Host AP | Host precision | Host recall |
|---|---|---|---|---|---|
| RefineMatch (full) | 1.00 | 0.592 | 0.0040 | 0.028 | 0.18 |
| – no history contrast (≈ before the fix) | 1.00 | 0.514 | 0.0007 | 0.007 | 0.03 |
| Novel-edge rarity heuristic | 1.00 | **0.832** | **0.0136** | 0.025 | **0.55** |
| Per-host z-score | **0.15** | 0.527 | 0.0008 | 0.000 | 0.00 |

What this shows, honestly:
* **Hour-level alerting is not useful on LANL** for any method except the per-host z-score: some new,
  unexplained logon occurs in every hour, so every hour alerts (window FPR 1.00).
* **History contrast is the only component that matters on LANL.** It raises host AUC from 0.51 to 0.59
  and host recall from 0.03 to 0.18. Removing benign templates, temporal order or individualization
  changes nothing, because inferred roles are almost all `unknown` (13 servers, 10,118 unknown).
* **A simpler method using the same signal is better.** The novel-edge rarity heuristic reaches host AUC
  0.83. RefineMatch's top-k pattern alerts discard most of that ranking signal. We did not tune further,
  since that would mean tuning on the held-out days.
* Cost: about 25 s per hour of traffic (12 k events/s), 1.97 GB peak RSS, 14 h wall time for all methods.

`results/lanl_quick_before_fix/` keeps the earlier subsampled run before history contrast was added.
`results/lanl_sample/` is the pipeline check on the LANL-format synthetic sample; its numbers are not
real-world results.

## 9. Installation and execution

Requires Python ≥ 3.10.

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q                                    # 101 tests
python -m src.evaluation.experiments --out results     # synthetic suite E1–E9, ~45 s
```

Real-world evaluation (LANL):

```bash
# put auth.txt.gz and redteam.txt.gz in ~/data/lanl (never commit them)
python -m src.evaluation.lanl --data ~/data/lanl --out results/lanl --max-events 50000   # quick pass
python -m src.evaluation.lanl --data ~/data/lanl --out results/lanl                      # full run
```

Pipeline check without the dataset:

```bash
python -m src.evaluation.lanl --make-sample data/sample_lanl
python -m src.evaluation.lanl --data data/sample_lanl --out results/lanl_sample --train-hours 6 --benign-test-hours 8
```

### Dashboard

```bash
streamlit run app/dashboard.py
```

The dashboard has four tabs:
* **Analysis (synthetic)**: live detection on generated windows. It shows the certificate, robustness
  bound with its threat model, and search completeness.
* **Analyse your data**: upload any log file (CSV/TSV/semicolon/pipe with or without a header, Zeek,
  JSON, JSON Lines, raw LANL `auth.txt`, optionally `.gz`). The format, columns, time format and event
  types are detected and converted automatically (`src/ingestion/autoformat.py`); the conversion is shown,
  can be corrected and downloaded. The first windows are learned as normal behaviour (no labels), every
  later window is analysed, and each alert opens the same certificate and robustness views. An optional
  asset inventory (host, role) enables role-based benign contrast. A label column, if present, is used
  only to compare alerts with labels afterwards. Try it with **Use the example file**
  (`examples/sample_enterprise_logs.csv`, synthetic). The same flow runs from the terminal:
  `python -m src.evaluation.custom --file my_logs.csv`.
* **Real-world evaluation**: reads `results/lanl/results.json`, or the labelled sample. It has an
  overview, method comparison, detection explorer (pattern vs observed graph, missing steps marked) and
  dataset/split details.
* **Synthetic benchmark**: E1–E9 results.

## 10. Known limitations

1. **Negative real-world result.** On LANL, RefineMatch is beaten on host ranking by a simple rarity heuristic and alerts on every hour. Only one real dataset has been evaluated.
2. **Robustness bounds** hold only for fixed-timestamp, fixed-role event deletion and insertion. They do
   not cover timing shifts, reordering, `max_span` changes or tactic substitution.
3. **Bounded search.** The IR node budget (5000), individualization depth and branching, the embedding
   list (16), edge-subset relaxations (40), periodicity seeding (above 400 events or 1500 candidate
   periods) and the brute-force temporal break cost (14 events) are all limited. Each result reports
   which limit, if any, was reached (`incomplete_reasons`); limits are not silently ignored.
4. **Roles without an inventory.** Roles are inferred from traffic; specialised roles are not inferable on LANL.
5. **Hand-written templates.** There are 5 attack and 7 benign templates. LANL exercises mainly lateral movement.
6. **Baselines are our implementations.** Published systems (e.g. Euler, UNICORN's released code) are
   not yet compared on the same split. See [docs/PUBLICATION_ROADMAP.md](docs/PUBLICATION_ROADMAP.md).

Full research write-up: [docs/REPORT.md](docs/REPORT.md).
