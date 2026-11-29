# RefineMatch: publication readiness and roadmap

_Status as of 2026-11-29, after merging the colleague's correctness phase and closing Phase 1 (66 tests passing)._

## 1. Where the project stands

| Area | Status | Evidence |
|---|---|---|
| Core algorithms (TCR, IR matching, contrastive scoring, certificates, robustness, campaigns, sharing) | Built and tested | `tests/` (66 tests) |
| Exactness reporting | Honest: every bounded search says why | `incomplete_reasons` on MatchResult / Detection / certificates |
| Periodicity search | Exact and insertion-monotone below 400 events; flagged above | brute-force regression test |
| Robustness certificate | Sound in the fixed-timestamp / fixed-role model: 0 violations in 141 attacks | E4 |
| Synthetic evaluation (E1–E9) | Complete | `results/report.md` |
| Real-data evaluation | **Harness ready, not yet run** (LANL files not downloaded) | `src/evaluation/lanl.py` |
| Dashboard | Shows real detections, certificates and synthetic results | `app/dashboard.py` |

**What we can honestly claim today:** each mechanism works and matters *on synthetic data*. Removing benign contrast raises FPR from 0.00 to 0.74, and removing temporal order raises it to 0.17. Certificates are sound under their threat model. Incremental TCR is about 140× faster than recomputing WL.

**What we cannot claim yet:** anything about real-world detection performance.

## 2. What reviewers will challenge (in order of severity)

1. **Synthetic-only results are circular.** The same team wrote the generator and the templates, so F1 = 1.00 is expected and does not convince. This alone gets a paper rejected. *Fix: LANL (and ideally a second dataset).*
2. **Baselines are reimplementations, not published systems.** The UNICORN-style WL-histogram and the rule baselines are ours. A reviewer will ask for Euler (temporal link prediction, evaluated on LANL) and a GNN/provenance detector. *Fix: follow Euler's published LANL protocol so we can compare against its reported numbers, and add a GNN link-prediction baseline.*
3. **Templates are hand-written.** "Who writes the patterns, and do they transfer?" is the standard criticism of POIROT-style matching. *Fix: freeze templates before seeing test data (already enforced in `lanl.py`). Evaluate LLM-generated templates from ATT&CK descriptions on held-out data.*
4. **LANL covers only part of the template library.** Its red team is authentication-based lateral movement, so only `lateral_movement` (and possibly `kerberoasting`) apply. *Fix: report this explicitly, and use a second dataset with more tactics (DARPA OpTC) for the rest.*
5. **The robustness threat model is narrow.** It does not cover timestamp shifts or tactic substitution, though this is now stated in every certificate. *Fix: extend the deletion bound to timestamp shifts of up to δ seconds; the causal-order and span checks are the only parts affected.*
6. **Role inference without an asset inventory.** On LANL, roles come from traffic. Hosts with too little evidence should stay `unknown` instead of defaulting to `workstation`.

## 3. Roadmap

### P0: required for any submission
- [ ] **Download LANL** (`auth.txt.gz`, `redteam.txt.gz`). This step is the user's; the harness is ready.
- [ ] Run `python -m src.evaluation.lanl` (first subsampled, then full).
- [ ] Run LANL ablations: no benign contrast, no temporal order, no novelty, no individualization.
- [ ] Keep unknown roles `unknown` and report how many hosts have each role.
- [ ] Add an Euler-protocol evaluation and a GNN link-prediction baseline.
- [ ] Report negative results honestly. If RefineMatch loses on some metric, say where and why.

### P1: makes the paper competitive
- [ ] Second dataset with more tactics (DARPA OpTC), plus an adapter.
- [ ] Timing-robust certificate (bounded timestamp shift δ).
- [ ] LLM template-authoring study: generate templates from ATT&CK text, freeze them, and evaluate on held-out data.
- [ ] Full 58-day LANL throughput and memory measurements.

### P2: polish
- [ ] Architecture diagram and a worked certificate example for the paper.
- [ ] Reproducibility package: seeds, commands, and the exact commit hash for every table.
- [ ] Analyst-facing case study: walk through one real LANL detection end to end, with its certificate.

## 4. Positioning (novelty versus prior work)

The closest prior work is POIROT (graph alignment to threat-intelligence patterns) and UNICORN (provenance-graph sketching for anomaly detection). A paper should also discuss HOLMES, Kairos and Euler. Our differentiators should each be backed by an experiment:

| Claim | Supporting experiment |
|---|---|
| Benign-template contrast suppresses look-alike false positives | E1/E2 ablation, **must replicate on LANL** |
| Detections come with independently verifiable certificates | E7 (verification and tamper detection) |
| Certified lower bounds on evasion cost | E4 (0 soundness violations) |
| Streaming TCR stays exact incrementally | E5 (≈140× vs recomputing WL) |
| Privacy-preserving template sharing across organisations | E8 |

## 5. Realistic targets

- **With LANL results that beat or match the baselines:** a security workshop paper (for example the ACM CCS workshops on AI and security), or a short paper at a systems-security venue.
- **With LANL plus OpTC, published baselines and the timing-robust certificate:** a full paper at a security conference (for example ACSAC, RAID, ESORICS or DIMVA).
- Check each venue's current call for papers and deadlines. This list is a starting point, not a recommendation of a specific cycle.

## 6. Change log for this phase

| Commit | What |
|---|---|
| `2a5fb3e` | LANL harness and single-pass streaming loader |
| `fed09e0` | Merged the colleague's correctness phase (56 tests) |
| `03b578d` | Phase 1 closure: exact periodicity DP, leaf/relaxation/benign exactness reporting, 9 regression tests |
| `fd1d7a1` | Regenerated experiments; E9 reports why matches are bounded |
