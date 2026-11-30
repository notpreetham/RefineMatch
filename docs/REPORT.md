# RefineMatch: Temporal Attack-Pattern Matching with Benign Contrast and Verifiable Evidence

_Project report. Synthetic and real-world (LANL) results are both for this version of the code. Citations should be checked against the original papers
before external submission._

## Abstract

Detectors for enterprise authentication and network logs often cannot tell attacks from sanctioned
look-alikes (jump-host administration, monitoring sweeps, ticket renewal). They also give analysts a score
instead of checkable evidence. RefineMatch represents a time window of events as a typed temporal graph
and matches ATT&CK-mapped attack templates with an individualization–refinement (IR) subgraph matcher that
enforces causal order. Each match is then scored *contrastively*: evidence that a benign template explains
equally well is discounted, and a novelty term derived from temporal colour refinement (TCR) of benign
history modulates the score. Every alert ships with a certificate that an independent verifier re-checks
against raw events. Each alert also gets a lower bound on the number of event deletions or insertions an
attacker would need to evade, valid in a stated fixed-timestamp, fixed-role threat model. Every bounded
search step reports whether it reached its limit.

On a synthetic enterprise benchmark with hard negatives, removing benign contrast raises the
false-positive rate from 0.00 to 0.74, and removing temporal order raises it to 0.17. Certificates verify
in 60/60 cases and reject 60/60 tampered ones; the robustness bound had no violations in 141 adversarial
trials. Incremental TCR updates are about ×136 faster than recomputing static WL. Because the generator and
templates share design assumptions, these results show that the mechanisms work, not real-world performance.
On the real LANL red-team dataset (chronological split, unsubsampled, held-out days), the result is
negative. RefineMatch ranks red-team hosts above chance (host AUC 0.59, driven entirely by a label-free
benign access history) but below a simple novel-edge rarity heuristic (0.83), and it alerts in every hour.

## 1. Problem statement

Given a stream of timestamped events `(t, source, destination, type)` from an enterprise, the detector
must decide for each time window whether it contains a known attack behaviour, and identify which hosts
are involved. It must also:

1. not alert on sanctioned behaviour with the same shape;
2. give evidence an analyst can verify independently;
3. state how much an attacker would need to change to evade, and under what assumptions; and
4. use no attack labels for training and no information from the future.

## 2. Research gap and motivation

* **Provenance and query-graph matching** (e.g. POIROT) aligns threat-intelligence graphs with audit
  data. It does not explicitly model sanctioned look-alikes, and alignment scores are not accompanied by
  evasion bounds.
* **Graph-sketch anomaly detection** (e.g. UNICORN) and **learned temporal-graph detectors** (e.g. Euler,
  Kairos) need no attack templates. However, they report deviations from normal, which flags benign
  rarities and gives no step-level evidence.
* **Rule engines** (Sigma-style thresholds) are transparent but cannot express causal multi-hop order, and
  they fire on look-alikes.

The gap RefineMatch investigates is the combination of four things:
1. temporal pattern containment with causal order;
2. an explicit model of benign look-alikes used *contrastively*;
3. evidence that can be re-checked;
4. honest reporting of when a search was bounded and of the threat model behind any robustness claim.

## 3. Proposed methodology

### 3.1 Temporal graph and roles
Events become typed, time-sorted multi-edges. Host roles come from an asset inventory if one is available.
Otherwise, a host is inferred as a domain controller, DNS or file server only if it answers at least 5
requests of that service type. A host is inferred as a server if it has at least 10 distinct clients and
initiates fewer connections than it has clients. All other hosts get a configurable default:
`workstation` on the synthetic benchmark, and `unknown` on real data so that no specialised role is
asserted without evidence.

### 3.2 Temporal colour refinement (TCR)
TCR is a causal Weisfeiler–Leman refinement. At depth k, a host's colour hashes its depth-(k−1) colour
together with the multiset of (event type, direction, colour of the other endpoint *strictly before t*) over its
events. Multisets are combined with additive blake2b hashing modulo 2^64. Three multiplicity modes are
supported: exact, log and set. Because an event only reads colours from before it, appending an event
changes only its two endpoints' colours (append-locality). Batch and incremental computation therefore give
identical results, keyed by `(t, seq)`.

### 3.3 Individualization–refinement temporal matching
A pattern consists of node specifications (allowed roles, internal/external, minimum fan-out) and edge
specifications. Each edge specification has event types, causal order, minimum count, minimum bytes,
optional periodicity with tolerance, weight, and an "essential" flag. Matching proceeds in four steps:

1. **Refinement.** Candidate sets are pruned by edge containment in both directions, plus injectivity on
   singletons, until nothing changes.
2. **Individualization.** The search branches on the most constrained open node: smallest candidate set
   first, then highest pattern degree.
3. **Leaf compression.** If every open node is a leaf hanging off a fixed node, the alternatives are
   interchangeable. One representative embedding is emitted, together with the number of alternatives.
4. **Temporal verification.** One event is chosen per edge, respecting order groups and the pattern's
   maximum span. The earliest feasible event is chosen per group, trying every possible start.

**Periodicity** is the longest subsequence whose consecutive gaps all lie within ±tol of a common period
P. For a fixed P this is solved exactly by an O(n) dynamic programme with a monotone deque. Candidate
periods `d/(1+tol)` over all pairwise gaps `d` are provably complete. The result is insertion-monotone,
which the robustness bound relies on.

**Relaxation.** Relaxed variants (thresholds ×0.75 and ×0.5, and edge subsets down to half the edges)
are always tried, so that an exact benign match cannot hide a partial match of the real attack.

### 3.4 Contrastive scoring
```
score = attack_sim × max(0, 1 − λ · benign_sim) × (α + (1 − α) · novelty)       α = 0.85, λ = 1, threshold 0.65
```
The terms are:
* `attack_sim` is the embedding's weighted edge coverage times its temporal score.
* `benign_sim` is the best score of a benign counterpart template matched at the same hosts, multiplied by
  the weighted fraction of the attack evidence it explains.
* `novelty` is one minus the mean document frequency of the hosts' level-1 TCR colours over benign
  training windows.

### 3.5 Certificates and robustness
A **detection certificate** lists:
* the embedding;
* one raw event per pattern step, with counts;
* the causal order;
* the refinement trace;
* why each benign counterpart fails.

`verify_certificate` re-checks all of it against the raw event index without running the matcher's search.

The **robustness certificate** gives two lower bounds:
* **Deletion lower bound:** the maximum, over every embedding that would keep the alert alive under
  worst-case novelty, of the cheapest way to break it. An embedding can be broken by dropping an edge below
  its count, bytes or periodicity constraint, by breaking causal order, or by reducing a node's fan-out.
* **Insertion lower bound:** whether any benign template *could* explain enough of the evidence, given the
  hosts' fixed roles.

The threat model is stated in every certificate. It covers fixed-timestamp, fixed-role event deletion and
insertion. It does **not** cover timestamp shifts, reordering, changes to `max_span`, or tactic substitution.

### 3.6 Campaign stitching
Alerts from different windows that share hosts (linked through actors) are chained along a kill-chain DAG
of tactics. Each stage's evidence is capped at 0.9 and combined by noisy-OR.

## 4. Architecture

See the README, §3. The main data flow is
`ingestion → graph → TCR → IR matching (attack + benign templates) → contrastive score → certificate / robustness bound → campaign stitching`.

## 5. Complexity and bounded search

| Step | Cost | Limit and how it is reported |
|---|---|---|
| TCR, batch | O(K · m) hashes for m events, depth K = 3 | none needed |
| TCR, incremental | O(K) hashes per appended event | none needed |
| Refinement | O(Σ_edges Σ_{v∈C(src)} deg(v)) per sweep; sweeps ≤ total candidates | none needed |
| IR search | exponential in the worst case | 5000 search nodes, depth 3, 64 branches per node → `IR search pruned N branch(es)` |
| Embedding list | after deduplication | 16 kept → `embedding list capped after deduplication` |
| Leaf compression | scans up to 64 alternatives per leaf | partial scan with score < 1 → `leaf representative(s) chosen from a partial candidate scan` |
| Relaxation variants | 3 + Σ C(n, k) edge subsets | 40 subsets → `N edge-subset relaxation variant(s) not tried` (never reached by the built-in templates, which have ≤ 2 edges) |
| Periodicity | O(min(n², 1500) · n) exact | above 400 events or 1500 candidate periods, seeded → `periodicity search used bounded period seeding` |
| Benign matching | (templates × pattern nodes × hosts) matches, cached | any of the above inside a benign search → `benign-template search was bounded` |
| Temporal break cost | brute force over deletion sets | above 14 evidence events, uses the sound bound 1 → certificate note, `deletion_bound_exact = False` |

**Completeness is tracked separately at each level:**
* `MatchResult.exhaustive` and `incomplete_reasons` describe the attack-pattern search.
* `Detection.attack_exhaustive`, `.benign_exhaustive` and `.exhaustive` (both) describe contrastive scoring.
* `RobustnessCertificate.attack_search_exhaustive`, `.benign_search_exhaustive` and `.deletion_bound_exact`
  describe the robustness bound.

The consequences differ:
* An attack-side bound leaves the deletion lower bound valid, because unexplored embeddings could only
  raise a maximum.
* A benign-side bound means the lower bound is no longer guaranteed. The certificate says so.

`confidence` is a separate heuristic and is never used in place of `exhaustive`.

## 6. Datasets

* **Synthetic enterprise.** 40 workstations, 6 servers, a DC, a file server, a DNS server, external and
  SaaS hosts. It has 5 attack kinds (lateral movement, kerberoasting, network scan, exfiltration, C2
  beaconing) with a stealth parameter, and 6 hard negatives (admin jump, monitoring sweep, cloud sync,
  ticket renewal, update polling, non-causal logons). Roles are known (oracle).
* **LANL cyber1** (primary real dataset). `auth.txt.gz` holds about 1.05 billion authentication events over
  58 days. `redteam.txt.gz` lists the red-team's compromise logons. Rows are kept only if they are
  successful, computer-to-computer, and of type remote LogOn (Network / RemoteInteractive /
  NewCredentials), Kerberos TGS or Kerberos TGT. Dropped rows are counted by reason: malformed, missing
  endpoint, self-authentication, failure, unsupported type, out-of-order.

## 7. Experimental methodology

* **Synthetic (E1–E9).** 148 test windows, 60 of them with attacks. Baselines are calibrated to 5% FPR on
  held-out benign windows; RefineMatch uses the fixed threshold.
* **LANL.** The split is chronological. Training uses the hours just before the first red-team event, and
  only for roles and the benign profile. Testing uses all red-team hours plus seeded benign hours after
  the first attack. Settings are frozen before testing, and every method sees the same windows. Metrics are
  reported per unit: window, host and episode. Resources reported are latency, throughput, runtime and
  peak RSS.

## 8. Quantitative results

### 8.1 Synthetic benchmark (seed 0)

| Detector | AUC | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|
| RefineMatch (full) | 1.000 | 1.00 | 1.00 | 1.00 | 0.00 |
| Threshold rules | 0.636 | 0.48 | 1.00 | 0.65 | 0.73 |
| Per-host z-score | 0.716 | 0.60 | 0.20 | 0.30 | 0.09 |
| WL-histogram anomaly | 0.489 | 0.45 | 0.15 | 0.23 | 0.12 |
| TCR-histogram anomaly | 0.479 | 0.41 | 0.12 | 0.18 | 0.11 |
| Host WL + logistic regression (supervised) | 0.565 | 0.56 | 0.15 | 0.24 | 0.08 |

Other synthetic results:
* **Stealth:** recall is 1.00 / 1.00 / 0.80 / 0.70 / 0.50 at stealth 0 / 0.25 / 0.5 / 0.75 / 1.0.
* **Robustness:** median certified radius is ∞ for lateral movement, 8 for kerberoasting, 13 for network
  scan, 1 for exfiltration and 3 for C2 beaconing. There were 0 violations in 141 attacks that used fewer
  edits than the bound.
* **Streaming:** 17 µs per event for incremental TCR, against 2.3 ms per event for recomputing static WL.
* **Certificates:** 60/60 verified, and 60/60 tampered certificates rejected.

### 8.2 LANL

**Protocol.** 24 unlabelled training hours (17–40), then 132 test hours (84 red-team hours in 29
episodes, plus 48 seeded attack-free hours), every hour scored in full and then discarded (41.2 M test
events; 625 M rows read). The threshold (0.65) and templates are frozen. Baselines are calibrated to 5% FPR
on the training hours. Host-level metrics score every active (hour, computer) pair; red-team hosts are positives.

**What changed after the first run.** A first, subsampled run alerted on every hour and found almost no
red-team hosts (24 TP / 2,924 FP host-hours). Two causes: the lateral-movement shape occurs by chance
thousands of times an hour, and with roles almost all `unknown` no benign template could explain it; and
most red-team activity is a single logon, which the 2-hop template cannot match. The fix, designed only on
hours < 100, adds (i) *benign access history*: explanation(u→v) = 1 if the logon was seen before, else
log(1+clients(v))/log(1+C), learned without labels, updated online after each scored hour, and used as a
benign similarity so certificates stay consistent; (ii) a single-logon template `remote_logon_novel`
(T1021) that requires history; (iii) exact top-k search with alert-preserving pruning. All of this is an
opt-in auth-log profile, so the synthetic results are unchanged.

**Held-out result (hours ≥ 100: 117 hours, 77 red-team, 24 episodes).**

| Method | Window AUC | Window FPR | Host AUC | Host AP | Host precision | Host recall |
|---|---|---|---|---|---|---|
| RefineMatch (full) | 0.530 | 1.00 | 0.592 | 0.0040 | 0.028 | 0.18 |
| – no history contrast | 0.416 | 1.00 | 0.514 | 0.0007 | 0.007 | 0.03 |
| – no benign templates | 0.530 | 1.00 | 0.592 | 0.0040 | 0.028 | 0.18 |
| – no temporal order | 0.530 | 1.00 | 0.594 | 0.0041 | 0.028 | 0.18 |
| – no TCR novelty term | 0.499 | 1.00 | 0.600 | 0.0046 | 0.028 | 0.20 |
| – no individualization | 0.530 | 1.00 | 0.592 | 0.0040 | 0.028 | 0.18 |
| Threshold rules (Sigma-style) | 0.500 | 1.00 | – | – | – | – |
| Per-host z-score | 0.895 | 0.15 | 0.527 | 0.0008 | 0.000 | 0.00 |
| WL-histogram anomaly (UNICORN-style) | 0.312 | 1.00 | – | – | – | – |
| TCR-histogram anomaly | 0.467 | 1.00 | – | – | – | – |
| Novel-edge rarity (heuristic) | 0.499 | 1.00 | **0.832** | **0.0136** | 0.025 | **0.55** |

**Reading.**
1. *Hour-level detection fails* for every method except the per-host z-score (FPR 0.15, recall 0.84);
   an hour of enterprise logons almost always contains some new, unexplained logon. Episode recall 24/24
   is therefore not informative.
2. *History contrast is the only component with an effect on LANL* (host AUC 0.51 → 0.59, recall
   0.03 → 0.18). The synthetic-benchmark components (benign templates, temporal order, individualization)
   have no effect, because the roles they rely on cannot be inferred from LANL traffic. The TCR novelty
   term slightly hurts window AUC and slightly helps host ranking.
3. *A simple heuristic beats RefineMatch on the same signal* (host AUC 0.83 vs 0.59). RefineMatch emits
   only the top-k pattern matches per hour, so most low-ranked red-team hosts get no score at all. We did
   not adjust this after seeing the held-out numbers.
4. *Cost.* About 25 s per hour (12 k events/s) for the full system, 1.97 GB peak RSS for all methods
   together, 14 h wall time for the whole evaluation on a laptop.
5. *Limitation of online history.* An attacker who reuses a logon is flagged only the first time.

## 9. Ablation study (synthetic)

| Removed component | F1 | FPR | Reading |
|---|---|---|---|
| none | 1.00 | 0.00 | |
| benign contrast | 0.65 | 0.74 | the look-alike hard negatives drive almost all false positives |
| temporal order | 0.89 | 0.17 | needed to reject non-causal logon pairs |
| individualization | 0.94 | 0.00 | recall drops to 0.88 on symmetric multi-host windows |
| TCR novelty term | 1.00 | 0.00 | **no measurable effect on this benchmark**; its value is untested until real data |

On LANL (§8.2) this was confirmed: role-based benign templates, temporal order and individualization
have no measurable effect there, and only the benign access history matters.

## 10. Limitations

1. The LANL result is negative: RefineMatch alerts on every hour and ranks red-team hosts worse than a simple rarity heuristic. Only one real dataset is evaluated.
2. The synthetic generator and the templates share assumptions, so near-perfect synthetic scores are expected.
3. Robustness bounds have a narrow threat model (no timing or tactic changes).
4. Search is bounded. Limits are reported, not removed.
5. Roles without an asset inventory are coarse, and benign templates needing specialised roles cannot fire on LANL.
6. Templates are hand-written; the LLM-drafted templates are validated only on synthetic data.
7. Baselines are our own implementations. Published systems have not yet been compared on the same split.

## 11. Conclusion and future work

RefineMatch combines causal pattern containment, benign-template contrast and checkable evidence, and is
honest about bounded search and the scope of its robustness claims. On synthetic data, each mechanism
measurably contributes, except the TCR novelty term. Whether the approach improves on conventional
detectors on real enterprise data is the open question; the LANL evaluation is built to answer it.

Future work:
1. LANL results with ablations.
2. Comparison with published detectors on the same split.
3. A second dataset covering more tactics (e.g. DARPA OpTC).
4. Robustness bounds that cover bounded timestamp shifts.
5. A study of LLM-drafted templates on held-out data.
