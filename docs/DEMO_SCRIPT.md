# RefineMatch prototype demo script (about 15 minutes)

## Before the audience arrives (5 minutes)

Open two terminal windows in `~/Documents/RefineMatch-main` and run `source .venv/bin/activate` in both.

1. **Terminal A:** start the dashboard and leave it open in the browser.
   ```bash
   streamlit run app/dashboard.py
   ```
2. **Terminal B:** have the live LANL command typed but **not** run yet (see Part 3).
3. Check that `results/lanl/` holds the finished full LANL run, so the "LANL (real data)" tab has numbers.
4. Zoom the browser and terminal to about 125% so the room can read them.

---

## Part 1: the problem (1 minute, no screen needed)

Say:
- "Attackers who get into a network move from machine to machine using normal logins. This is lateral movement."
- "Anomaly detectors such as UNICORN flag anything unusual, so analysts drown in false alarms. Pattern matchers such as POIROT find known attack shapes, but can't tell an attack from an admin doing similar work, and can't explain or guarantee anything."
- "RefineMatch matches known attack patterns over time, checks every match against benign look-alikes, and attaches a certificate to every alert."

## Part 2: how it works, on a controlled example (5 minutes, tab "Analysis (synthetic)")

1. **Benign window.** Choose `benign` and show that there is no alert. "Ordinary traffic: nothing fires."
2. **Attack window.** Choose `lateral_movement` (or `credential_dumping`). Show and explain:
   - **The matched graph.** "These machines and logins matched the attack template, in the right time order." Dashed edges are pattern steps that are missing.
   - **The scores.** Attack similarity is high and benign similarity is low, so the contrastive score is above the 0.65 threshold.
   - **The certificate.** "Anyone can re-check this alert from the evidence alone, without trusting our system."
   - **The robustness card.** "To evade detection, the attacker would have to hide at least *k* of these events. That number is a proven lower bound, not an estimate."
3. **Look-alike window.** Choose `look-alike: lateral_movement`. It has the **same shape** as the attack but is a benign admin pattern, so it is *not* flagged. "This is our main contribution: benign contrast."
4. **Multi-stage campaign** (optional): switch to that view and show the alerts chained into one attack story.
5. **Tab "Synthetic benchmark".** Show the ablation table and say: "Turn off benign contrast and the false-positive rate goes from 0.00 to 0.74. Turn off temporal order and it goes to 0.17. Every component matters." Also cover 0 certificate violations in 141 attacks, and incremental colour refinement being about 140× faster than recomputing.
   **Be honest:** "This data is synthetic and we wrote the generator, so these numbers only show the mechanisms work. Real data comes next."

## Part 3: real data, LANL (5 minutes)

Say: "LANL released 58 days of real authentication logs from their corporate network: about 1 billion events, 7.6 GB compressed, with a labelled red-team exercise. We never tune on test data: we train only on the 24 hours before the first attack, and freeze the patterns and the threshold."

1. **Live run (Terminal B).** This reads the first 2 days of the real file, subsampled to 20,000 events per hour, and takes about 1½ minutes:
   ```bash
   python -m src.evaluation.lanl --data data --out results/lanl_demo --end-day 2 --max-events 20000 --benign-test-hours 3 --no-ablations
   ```
   While it runs, point out:
   - "Reading training hours": it learns the network's normal behaviour and roles, using no labels.
   - "fitted on 480,000 training events … roles": the inferred host roles.
   - Each `hour N [RED TEAM]` line is one real hour scored live, with its alert hosts and time per hour (about 2–3 s).
2. **Back to the dashboard, tab "Real-world evaluation".**
   - Pick **"LANL live demo"** to show the hours just analysed.
   - Switch to **"LANL (real data)"** for the full precomputed run. It covers all 84 red-team hours plus attack-free hours, compared against 4 baselines and 4 ablations.
   - **Comparison:** read off precision, recall, false-positive rate, host-level and episode-level detection, and throughput.
   - **Detection explorer:** open one real detection and show which hosts it found, whether they are real red-team hosts, the evidence events and the certificate fields.
   - **Dataset & split:** shows the protocol used.
3. **Before and after the fix.** Pick **"LANL before the fix (subsampled)"**: it found almost no red-team hosts. Then **"LANL (real data)"** and open the **Host ranking** and **Held-out evaluation** tables.
4. **State the real-data result honestly.** Suggested wording: "On held-out LANL days, adding a benign access history lifts host ranking from chance (AUC 0.51) to 0.59. But a simple rarity heuristic using the same signal reaches 0.83, and every method except the z-score alerts in every hour. So on real data our value today is explainable, verifiable alerts, not better detection. Closing that gap is our next step, tested on fresh held-out data."

## Part 4: limitations and next steps (1 minute)

- Only one real dataset so far; DARPA OpTC is next.
- The baselines are our reimplementations; we plan to compare against Euler's published LANL protocol.
- Templates are hand-written; we plan to generate them from MITRE ATT&CK with an LLM and freeze them before testing.
- The certificate assumes fixed timestamps; the timing-robust version is planned.

## Likely questions

| Question | Answer |
|---|---|
| Isn't F1 = 1.00 suspicious? | Yes, on synthetic data. That's why we show LANL, where we train on the pre-attack hours and freeze everything. |
| Where do the templates come from? | Hand-written from ATT&CK and frozen before seeing test data. LLM-generated templates are future work. |
| How fast is it? | About 25 s per hour of full, unsubsampled LANL traffic (12 k events/s) on a laptop, under 2 GB of memory. |
| Why not just use the heuristic? | On LANL detection, it's better today. RefineMatch adds the matched pattern, a re-checkable certificate and an evasion bound per alert; we still need to match its ranking. |
| What does the certificate guarantee? | That the evidence really matches the pattern, and a lower bound on how many events an attacker must hide, under fixed timestamps and roles. |
