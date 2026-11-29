"""RefineMatch on the LANL "Comprehensive, Multi-Source Cyber-Security Events" dataset.

Data: https://csr.lanl.gov/data/cyber1/  (request access, then download auth.txt.gz and redteam.txt.gz)

    python -m src.evaluation.lanl --data ~/data/lanl --out results/lanl
    python -m src.evaluation.lanl --data ~/data/lanl --out results/lanl --benign-test-hours 200 --all-redteam-hours

Protocol (designed to avoid test-set tuning):
  1. Train hours: the first ``--train-hours`` hours, all before the first red-team event. They are
     used only to infer host roles and to learn the benign colour profile -- never attack labels.
  2. Templates and thresholds are frozen (the built-in library, threshold 0.65) before any test hour
     is read.
  3. Test hours: every hour containing red-team events plus ``--benign-test-hours`` randomly sampled
     red-team-free hours after the training period (seeded).
  4. Metrics: window-level AUC / precision / recall / FPR, and host-level recall of red-team hosts
     (a red-team source or destination computer that appears in an alerting detection).
Baselines are fitted on the same training hours.
"""

from __future__ import annotations

import argparse
import json
import os
import time
from typing import Dict, List, Set

import numpy as np

from src.evaluation.baselines import DegreeZScore, RuleBaseline, WLHistogramAnomaly
from src.evaluation.metrics import summarize, threshold_for_fpr
from src.graph.builder import infer_roles
from src.ingestion.loaders import load_lanl_redteam, stream_lanl_auth_windows
from src.pipeline import RefineMatch

THR = 0.65


def _find(data: str, stem: str) -> str:
    for name in (stem, stem + ".gz"):
        p = os.path.join(os.path.expanduser(data), name)
        if os.path.exists(p):
            return p
    raise FileNotFoundError(f"{stem}[.gz] not found in {data}")


def run(data: str, out: str, train_hours: int = 24, benign_test_hours: int = 48, window: int = 3600,
        seed: int = 0, max_events: int = 0, end_day: int = 0) -> dict:
    os.makedirs(out, exist_ok=True)
    auth = _find(data, "auth.txt")
    rt = load_lanl_redteam(_find(data, "redteam.txt"))
    rt_hours = sorted({t // window for t, _, _ in rt})
    rt_hosts_by_hour: Dict[int, Set[str]] = {}
    for t, s, d in rt:
        rt_hosts_by_hour.setdefault(t // window, set()).update((s, d))
    first_attack_hour = rt_hours[0]
    train = set(range(max(0, first_attack_hour - train_hours), first_attack_hour))
    if len(train) < train_hours:
        print(f"note: only {len(train)} red-team-free hours precede the first attack; using all of them")
    last_hour = (end_day * 86400 // window) if end_day else max(rt_hours) + 24 * 7
    pool = [h for h in range(first_attack_hour, last_hour) if h not in set(rt_hours)]
    rng = np.random.default_rng(seed)
    benign_test = set(rng.choice(pool, size=min(benign_test_hours, len(pool)), replace=False).tolist()) if pool else set()
    test = set(rt_hours) | benign_test
    keep = lambda w: w in train or w in test
    print(f"train hours {len(train)}, test hours {len(test)} ({len(rt_hours)} with red-team activity)")

    t0 = time.time()
    train_windows: List[list] = []
    test_windows: Dict[int, list] = {}
    for w, evs in stream_lanl_auth_windows(auth, window, keep, rt, end=(last_hour + 1) * window):
        if max_events and len(evs) > max_events:
            # uniform, label-blind subsample (red-team events may be dropped too: no leakage)
            idx = sorted(rng.choice(len(evs), size=max_events, replace=False))
            evs = [evs[i] for i in idx]
        (train_windows.append(evs) if w in train else test_windows.__setitem__(w, evs))
        print(f"  read hour {w}: {len(evs):,} events  ({time.time() - t0:.0f}s)", flush=True)
    print(f"loaded in {time.time() - t0:.0f}s")

    # roles inferred once from training traffic, then frozen
    roles = infer_roles([e for w in train_windows for e in w])
    rm = RefineMatch(known_roles=roles, threshold=THR).fit_baseline(train_windows)
    baselines = [RuleBaseline(), DegreeZScore(), WLHistogramAnomaly()]
    for b in baselines:
        b.fit(train_windows, roles)

    rows = []
    hosts_hit, hosts_total = set(), set()
    for w in sorted(test_windows):
        evs = test_windows[w]
        t = time.time()
        rep = rm.analyze_window(evs, w * window, (w + 1) * window)
        dt = time.time() - t
        is_attack = w in rt_hosts_by_hour
        alert_hosts = {v for d in rep.alerts for v in (d.related_nodes or set(d.nodes))}
        if is_attack:
            hosts_total |= {(w, h) for h in rt_hosts_by_hour[w]}
            hosts_hit |= {(w, h) for h in rt_hosts_by_hour[w] if h in alert_hosts}
        row = {"hour": w, "events": len(evs), "attack": int(is_attack), "refinematch": rep.score, "seconds": dt,
               "alerts": [(d.pattern.name, d.nodes, round(d.score.contrastive_score, 3)) for d in rep.alerts][:5]}
        for b in baselines:
            row[b.name] = b.score(evs)
        rows.append(row)
        print(f"  hour {w}{' [RED TEAM]' if is_attack else ''}: score {rep.score:.2f}, {len(rep.alerts)} alerts, "
              f"{dt:.1f}s", flush=True)

    y = [r["attack"] for r in rows]
    res = {"protocol": {"train_hours": len(train), "test_hours": len(rows), "red_team_hours": sum(y),
                        "threshold": THR, "max_events_per_window": max_events or None},
           "detectors": {}, "host_recall": len(hosts_hit) / max(1, len(hosts_total)),
           "mean_seconds_per_window": float(np.mean([r["seconds"] for r in rows])) if rows else None,
           "mean_events_per_window": float(np.mean([r["events"] for r in rows])) if rows else None,
           "windows": rows}
    res["detectors"]["RefineMatch"] = summarize(y, [r["refinematch"] for r in rows], THR)
    for b in baselines:
        cal = [b.score(wv) for wv in train_windows]
        res["detectors"][b.name] = summarize(y, [r[b.name] for r in rows],
                                            1.0 if isinstance(b, RuleBaseline) else threshold_for_fpr(cal, 0.05))
    with open(os.path.join(out, "results.json"), "w") as fh:
        json.dump(res, fh, indent=2, default=str)
    L = ["# RefineMatch on LANL", "",
         f"Train hours: {len(train)} (pre-attack, unlabelled). Test hours: {len(rows)} "
         f"({sum(y)} containing red-team events). Threshold {THR}, frozen before testing.", "",
         "| Detector | AUC | AP | Precision | Recall | F1 | FPR |", "|---|---|---|---|---|---|---|"]
    for n, m in res["detectors"].items():
        L.append(f"| {n} | {m['auc']:.3f} | {m['ap']:.3f} | {m['precision']:.2f} | {m['recall']:.2f} | "
                 f"{m['f1']:.2f} | {m['fpr']:.2f} |")
    L += ["", f"Red-team host recall (host appears in an alerting detection in the same hour): "
              f"**{res['host_recall']:.2f}** ({len(hosts_hit)}/{len(hosts_total)})",
          f"Mean events / window: {res['mean_events_per_window']:,.0f}; mean seconds / window: "
          f"{res['mean_seconds_per_window']:.1f}", ""]
    with open(os.path.join(out, "report.md"), "w") as fh:
        fh.write("\n".join(L))
    print("\n".join(L))
    return res


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", required=True, help="directory containing auth.txt[.gz] and redteam.txt[.gz]")
    ap.add_argument("--out", default="results/lanl")
    ap.add_argument("--train-hours", type=int, default=24)
    ap.add_argument("--benign-test-hours", type=int, default=48)
    ap.add_argument("--window", type=int, default=3600)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--max-events", type=int, default=0,
                    help="uniformly subsample each window to this many events (label-blind); 0 = all")
    ap.add_argument("--end-day", type=int, default=0, help="ignore data after this day (0 = one week after the last attack)")
    a = ap.parse_args()
    run(a.data, a.out, a.train_hours, a.benign_test_hours, a.window, a.seed, a.max_events, a.end_day)
