"""RefineMatch on the LANL "Comprehensive, Multi-Source Cyber-Security Events" dataset.

Data: https://csr.lanl.gov/data/cyber1/ (request access, accept the terms, then download
``auth.txt.gz`` and ``redteam.txt.gz`` into one directory). Do not commit the data.

    # real data (one command)
    python -m src.evaluation.lanl --data ~/data/lanl --out results/lanl
    # quick pass: label-blind uniform subsample of each hour
    python -m src.evaluation.lanl --data ~/data/lanl --out results/lanl --max-events 50000
    # pipeline check without the real data: synthetic traffic written in LANL format
    python -m src.evaluation.lanl --make-sample data/sample_lanl
    python -m src.evaluation.lanl --data data/sample_lanl --out results/lanl_sample --train-hours 6 --benign-test-hours 8

Protocol (fixed before any test hour is read):
  * Chronological split. Train = the ``--train-hours`` hours immediately before the first red-team
    event; test = every hour with red-team events plus ``--benign-test-hours`` seeded-random
    red-team-free hours *after* the first attack. No test hour precedes a training hour.
  * Training traffic is used only for role inference and the benign colour profile. Attack labels are
    stored in ``EventRecord.label`` and are read only by this module's scoring code.
  * Roles are inferred from training traffic with ``default_role="unknown"`` and frozen: a host with no
    service evidence is ``unknown`` (internal), never an invented specialised role.
  * Templates and the RefineMatch threshold (0.65) come from the code as is. Baseline thresholds are
    calibrated to 5% FPR on the *training* hours only. Nothing is tuned on test hours.
  * Every method sees exactly the same windows (and, with ``--max-events``, the same subsample).

Evaluation units (never mixed):
  * window  -- one hour; positive iff it contains >= 1 red-team event. AUC, PR-AUC (AP), P/R/F1, FPR.
  * host    -- (hour, computer) pairs; positive iff the computer is a red-team source/destination in
               that hour; predicted iff it appears in an alerting detection. Only for methods that
               localise hosts (RefineMatch variants).
  * episode -- maximal run of consecutive red-team hours; detected iff any of its windows alerts.
               Latency = end of the first alerting window minus the first red-team event of the
               episode (windows are analysed when they close).
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import resource
import subprocess
import sys
import time
from collections import Counter
from typing import Dict, List, Optional, Set, Tuple

import numpy as np

from src.core.config import (DEFAULT_MAX_BRANCHES, DEFAULT_MAX_EMBEDDINGS, DEFAULT_MAX_INDIVIDUALIZATIONS,
                             DEFAULT_SEARCH_BUDGET)
from src.evaluation.baselines import DegreeZScore, RuleBaseline, WLHistogramAnomaly
from src.evaluation.metrics import summarize, threshold_for_fpr
from src.graph.builder import infer_roles
from src.ingestion.loaders import load_lanl_redteam, stream_lanl_auth_windows
from src.pipeline import RefineMatch

THR = 0.65
FULL = "RefineMatch (full)"


def _find(data: str, stem: str) -> str:
    for name in (stem, stem + ".gz"):
        p = os.path.join(os.path.expanduser(data), name)
        if os.path.exists(p):
            return p
    raise FileNotFoundError(f"{stem}[.gz] not found in {data}")


def _peak_rss_mb() -> float:
    r = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return r / 1e6 if sys.platform == "darwin" else r / 1e3   # bytes on macOS, KiB on Linux


def _git_commit() -> Optional[str]:
    try:
        return subprocess.check_output(["git", "rev-parse", "HEAD"], stderr=subprocess.DEVNULL,
                                       cwd=os.path.dirname(os.path.abspath(__file__))).decode().strip()
    except Exception:
        return None


def methods(roles: Dict[str, str]) -> Dict[str, RefineMatch]:
    """Full system and one-component-off ablations, all with identical search budgets."""
    kw = dict(known_roles=roles, threshold=THR, default_role="unknown")
    return {
        FULL: RefineMatch(**kw),
        "- no benign contrast": RefineMatch(use_benign=False, **kw),
        "- no temporal order": RefineMatch(use_temporal=False, **kw),
        "- no TCR novelty term": RefineMatch(use_novelty=False, **kw),
        "- no individualization": RefineMatch(max_individualizations=0, **kw),
    }


def episodes(rt_hours: List[int]) -> List[List[int]]:
    out: List[List[int]] = []
    for h in sorted(rt_hours):
        if out and h == out[-1][-1] + 1:
            out[-1].append(h)
        else:
            out.append([h])
    return out


def host_metrics(rows: List[dict], key: str) -> Dict[str, float]:
    tp = fp = fn = 0
    for r in rows:
        truth, pred = set(r["redteam_hosts"]), set(r["alert_hosts"].get(key, []))
        tp, fp, fn = tp + len(truth & pred), fp + len(pred - truth), fn + len(truth - pred)
    p = tp / (tp + fp) if tp + fp else float("nan")
    rec = tp / (tp + fn) if tp + fn else float("nan")
    f1 = 2 * p * rec / (p + rec) if (tp and p + rec) else 0.0
    return {"precision": p, "recall": rec, "f1": f1, "tp": tp, "fp": fp, "fn": fn}


def episode_metrics(rows: List[dict], eps: List[List[int]], key: str, thr: float, window: int,
                    first_event: Dict[int, int]) -> Dict[str, object]:
    by_hour = {r["hour"]: r for r in rows}
    detected, lat = 0, []
    for ep in eps:
        hit = next((h for h in ep if h in by_hour and by_hour[h]["scores"][key] >= thr), None)
        if hit is not None:
            detected += 1
            lat.append((hit + 1) * window - first_event[ep[0]])
    return {"episodes": len(eps), "detected": detected, "recall": detected / len(eps) if eps else float("nan"),
            "median_latency_s": float(np.median(lat)) if lat else None,
            "max_latency_s": float(max(lat)) if lat else None}


def run(data: str, out: str, train_hours: int = 24, benign_test_hours: int = 48, window: int = 3600,
        seed: int = 0, max_events: int = 0, end_day: int = 0, ablations: bool = True) -> dict:
    t_start = time.time()
    os.makedirs(out, exist_ok=True)
    auth_path, rt_path = _find(data, "auth.txt"), _find(data, "redteam.txt")
    rt = load_lanl_redteam(rt_path)
    if not rt:
        raise ValueError(f"{rt_path} contains no red-team events")
    rt_hours = sorted({t // window for t, _, _ in rt})
    rt_hosts_by_hour: Dict[int, Set[str]] = {}
    first_event: Dict[int, int] = {}
    for t, s, d in sorted(rt):
        rt_hosts_by_hour.setdefault(t // window, set()).update((s, d))
        first_event.setdefault(t // window, t)
    first_attack_hour = rt_hours[0]
    train = set(range(max(0, first_attack_hour - train_hours), first_attack_hour))
    if len(train) < train_hours:
        print(f"note: only {len(train)} red-team-free hours precede the first attack; using all of them")
    last_hour = (end_day * 86400 // window) if end_day else max(rt_hours) + 24 * 7
    rt_set = set(rt_hours)
    pool = [h for h in range(first_attack_hour, last_hour) if h not in rt_set]
    rng = np.random.default_rng(seed)
    benign_test = set(rng.choice(pool, size=min(benign_test_hours, len(pool)), replace=False).tolist()) if pool else set()
    test = rt_set | benign_test
    keep = lambda w: w in train or w in test
    print(f"train hours {len(train)}, test hours {len(test)} ({len(rt_hours)} with red-team activity)")

    # ---------------------------------------------------------------- ingestion (one bounded pass)
    t0 = time.time()
    load_stats: Dict[str, int] = {}
    train_windows: List[list] = []
    test_windows: Dict[int, list] = {}
    raw_counts: Dict[int, int] = {}
    for w, evs in stream_lanl_auth_windows(auth_path, window, keep, rt, end=(last_hour + 1) * window,
                                           stats=load_stats):
        raw_counts[w] = len(evs)
        if max_events and len(evs) > max_events:
            # uniform, label-blind subsample (red-team events may be dropped too: no leakage)
            idx = sorted(rng.choice(len(evs), size=max_events, replace=False))
            evs = [evs[i] for i in idx]
        (train_windows.append(evs) if w in train else test_windows.__setitem__(w, evs))
        print(f"  read hour {w}: {len(evs):,} events  ({time.time() - t0:.0f}s)", flush=True)
    load_seconds = time.time() - t0
    rss_after_load = _peak_rss_mb()
    missing_test = sorted(test - set(test_windows))
    if missing_test:
        print(f"note: {len(missing_test)} test hours have no usable events and are scored as empty windows")
        for w in missing_test:
            test_windows[w] = []

    # ---------------------------------------------------------------- fit (training hours only)
    t0 = time.time()
    train_events = [e for w in train_windows for e in w]
    roles = infer_roles(train_events, default_role="unknown")
    models = methods(roles) if ablations else {FULL: methods(roles)[FULL]}
    for m in models.values():
        m.fit_baseline(train_windows)
    baselines = [RuleBaseline(), DegreeZScore(), WLHistogramAnomaly(), WLHistogramAnomaly(temporal=True)]
    for b in baselines:
        b.fit(train_windows, roles)
    thresholds = {name: THR for name in models}
    for b in baselines:
        thresholds[b.name] = 1.0 if isinstance(b, RuleBaseline) else \
            threshold_for_fpr([b.score(wv) for wv in train_windows], 0.05)
    fit_seconds = time.time() - t0

    # ---------------------------------------------------------------- test
    rows, seconds = [], Counter()
    detections: List[dict] = []
    for w in sorted(test_windows):
        evs = test_windows[w]
        truth = rt_hosts_by_hour.get(w, set())
        row = {"hour": w, "events": len(evs), "raw_events": raw_counts.get(w, 0), "attack": int(w in rt_set),
               "redteam_events": sum(1 for e in evs if (e.label or "").startswith("attack")), "redteam_hosts": sorted(truth),
               "scores": {}, "alert_hosts": {}, "seconds": {}}
        for name, m in models.items():
            t = time.perf_counter()
            rep = m.analyze_window(evs, w * window, (w + 1) * window)
            dt = time.perf_counter() - t
            seconds[name] += dt
            row["scores"][name], row["seconds"][name] = rep.score, dt
            row["alert_hosts"][name] = sorted({v for d in rep.alerts for v in (d.related_nodes or set(d.nodes))})
            if name == FULL:
                for d in rep.alerts:
                    detections.append({
                        "hour": w, "window_is_attack": int(w in rt_set), "pattern": d.pattern.name,
                        "tactic": d.pattern.tactic, "nodes": d.nodes, "mapping": d.embedding.mapping,
                        "roles": {v: m.roles_for(evs).get(v, "unknown") for v in d.nodes},
                        "contrastive_score": d.score.contrastive_score,
                        "attack_similarity": d.score.attack_similarity,
                        "benign_similarity": d.score.benign_similarity, "best_benign": d.score.best_benign,
                        "novelty": d.score.frequency_score, "temporal_score": d.score.temporal_score,
                        "exhaustive": d.exhaustive, "attack_exhaustive": d.attack_exhaustive,
                        "benign_exhaustive": d.benign_exhaustive, "incomplete_reasons": d.incomplete_reasons,
                        "evidence": [{"src": ev.source, "dst": ev.destination, "type": ev.event_type,
                                      "t": ev.timestamp, "order": ev.order,
                                      "pattern_edge": f"{ev.pattern_src}->{ev.pattern_dst}"}
                                     for ev in d.embedding.evidence],
                        "hits_redteam_host": bool(set(d.nodes) & truth),
                    })
        for b in baselines:
            t = time.perf_counter()
            row["scores"][b.name] = b.score(evs)
            dt = time.perf_counter() - t
            seconds[b.name] += dt
            row["seconds"][b.name] = dt
        rows.append(row)
        print(f"  hour {w}{' [RED TEAM]' if w in rt_set else ''}: full score {row['scores'][FULL]:.2f}, "
              f"{len(row['alert_hosts'][FULL])} alert hosts, {row['seconds'][FULL]:.1f}s", flush=True)

    # ---------------------------------------------------------------- metrics
    y = [r["attack"] for r in rows]
    n_events = sum(r["events"] for r in rows)
    eps = episodes(rt_hours)
    res: dict = {
        "dataset": {"name": "LANL cyber1 auth" if "sample" not in os.path.basename(os.path.abspath(data)) else
                    "SYNTHETIC SAMPLE in LANL format (not real data)",
                    "auth_file": os.path.abspath(auth_path), "auth_bytes": os.path.getsize(auth_path),
                    "redteam_file": os.path.abspath(rt_path), "redteam_events": len(rt),
                    "is_real": "sample" not in os.path.basename(os.path.abspath(data))},
        "split": {"method": "chronological", "train_hours": sorted(train), "test_hours": sorted(test_windows),
                  "red_team_hours": rt_hours, "benign_test_hours": sorted(benign_test),
                  "first_attack_hour": first_attack_hour, "window_seconds": window},
        "config": {"seed": seed, "threshold": THR, "max_events_per_window": max_events or None,
                   "baseline_threshold_rule": "5% FPR on training hours (rules: natural threshold 1.0)",
                   "baseline_thresholds": thresholds, "default_role": "unknown",
                   "search_budget": DEFAULT_SEARCH_BUDGET, "max_individualizations": DEFAULT_MAX_INDIVIDUALIZATIONS,
                   "max_branches": DEFAULT_MAX_BRANCHES, "max_embeddings": DEFAULT_MAX_EMBEDDINGS,
                   "git_commit": _git_commit(), "python": platform.python_version(), "platform": platform.platform()},
        "ingestion": {**load_stats, "seconds": load_seconds},
        "roles": dict(Counter(roles.values())),
        "units": {"window": "1 hour; positive iff >= 1 red-team event",
                  "host": "(hour, computer); positive iff red-team src/dst in that hour",
                  "episode": "maximal run of consecutive red-team hours"},
        "counts": {"test_windows": len(rows), "attack_windows": sum(y), "test_events": n_events,
                   "episodes": len(eps), "detections_full": len(detections)},
        "detectors": {}, "host_level": {}, "episode_level": {}, "runtime": {},
        "memory": {"peak_rss_mb_after_load": rss_after_load},
        "windows": rows, "detections": detections[:200],
    }
    for name in list(models) + [b.name for b in baselines]:
        res["detectors"][name] = summarize(y, [r["scores"][name] for r in rows], thresholds[name])
        res["episode_level"][name] = episode_metrics(rows, eps, name, thresholds[name], window, first_event)
        res["runtime"][name] = {"seconds_total": seconds[name],
                                "ms_per_window": 1000 * seconds[name] / max(1, len(rows)),
                                "events_per_second": n_events / seconds[name] if seconds[name] else None}
    for name in models:
        res["host_level"][name] = host_metrics(rows, name)
    res["memory"]["peak_rss_mb"] = _peak_rss_mb()
    res["runtime"]["load_seconds"], res["runtime"]["fit_seconds"] = load_seconds, fit_seconds
    res["runtime"]["wall_seconds"] = time.time() - t_start

    with open(os.path.join(out, "results.json"), "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=2, default=lambda o: None if o != o else str(o))
    report = render_report(res)
    with open(os.path.join(out, "report.md"), "w", encoding="utf-8") as fh:
        fh.write(report)
    print(report)
    return res


def _f(x, nd=2):
    return "n/a" if x is None or (isinstance(x, float) and x != x) else f"{x:.{nd}f}"


def render_report(res: dict) -> str:
    d, sp, c = res["dataset"], res["split"], res["counts"]
    L = [f"# RefineMatch on {d['name']}", ""]
    if not d["is_real"]:
        L += ["> **This run uses synthetic traffic written in LANL format. It checks the pipeline only; "
              "these are not real-world results.**", ""]
    L += [f"Chronological split: {len(sp['train_hours'])} training hours (before the first attack, unlabelled), "
          f"{c['test_windows']} test hours ({c['attack_windows']} with red-team events, {c['episodes']} episodes). "
          f"{c['test_events']:,} test events. Threshold {res['config']['threshold']} fixed before testing; "
          f"baselines calibrated on training hours only. Seed {res['config']['seed']}"
          + (f", label-blind subsample of {res['config']['max_events_per_window']:,} events per hour" if
             res['config']['max_events_per_window'] else "") + ".", "",
          "## Window level (1 hour)", "",
          "| Method | AUC | PR-AUC | Precision | Recall | F1 | FPR | ms/window | events/s |",
          "|---|---|---|---|---|---|---|---|---|"]
    for n, m in res["detectors"].items():
        rt = res["runtime"][n]
        L.append(f"| {n} | {_f(m['auc'], 3)} | {_f(m['ap'], 3)} | {_f(m['precision'])} | {_f(m['recall'])} | "
                 f"{_f(m['f1'])} | {_f(m['fpr'])} | {_f(rt['ms_per_window'], 0)} | {_f(rt['events_per_second'], 0)} |")
    L += ["", "## Host level ((hour, computer) pairs; RefineMatch variants only)", "",
          "| Method | Precision | Recall | F1 | TP | FP | FN |", "|---|---|---|---|---|---|---|"]
    for n, m in res["host_level"].items():
        L.append(f"| {n} | {_f(m['precision'])} | {_f(m['recall'])} | {_f(m['f1'])} | {m['tp']} | {m['fp']} | {m['fn']} |")
    L += ["", "## Episode level (consecutive red-team hours)", "",
          "| Method | Detected | Recall | Median latency (s) | Max latency (s) |", "|---|---|---|---|---|"]
    for n, m in res["episode_level"].items():
        L.append(f"| {n} | {m['detected']}/{m['episodes']} | {_f(m['recall'])} | {_f(m['median_latency_s'], 0)} | "
                 f"{_f(m['max_latency_s'], 0)} |")
    ing = res["ingestion"]
    L += ["", "## Data and resources", "",
          f"- Rows read {ing.get('rows', 0):,}; kept {ing.get('kept', 0):,}; outside the selected hours "
          f"{ing.get('skipped_window', 0):,}; dropped: "
          + ", ".join(f"{k} {ing.get(k, 0):,}" for k in ("malformed", "unknown_host", "self_auth", "failure",
                                                          "unsupported_type", "out_of_order")) + ".",
          f"- Inferred roles (training hours): " + ", ".join(f"{k} {v}" for k, v in sorted(res["roles"].items())) + ".",
          f"- Load {res['runtime']['load_seconds']:.0f}s, fit {res['runtime']['fit_seconds']:.0f}s, "
          f"wall {res['runtime']['wall_seconds']:.0f}s. Peak RSS {res['memory']['peak_rss_mb']:.0f} MB "
          f"(process-wide, all methods).",
          f"- Detections by the full system: {c['detections_full']} "
          f"({sum(1 for x in res['detections'] if x['hits_redteam_host'])} touch a red-team host).", ""]
    return "\n".join(L)


# ------------------------------------------------------------------------------------ sample data

def make_sample(out_dir: str, seed: int = 0, n_hours: int = 30, attack_hours: Tuple[int, ...] = (12, 13, 19, 24)
                ) -> Tuple[str, str]:
    """Write synthetic enterprise traffic as LANL ``auth.txt`` / ``redteam.txt`` (for pipeline checks).

    Only authentication event types exist in LANL auth data, so other synthetic events are dropped.
    Red-team rows are the injected lateral-movement logons. The directory name contains "sample" so
    results are always labelled as synthetic."""
    from src.ingestion.synthetic import EPOCH, SyntheticEnterprise
    os.makedirs(out_dir, exist_ok=True)
    rng = np.random.default_rng(seed)
    ent = SyntheticEnterprise(seed=seed)
    fmt = {"auth_remote": "NTLM,Network,LogOn", "kerberos_tgs": "Kerberos,Network,TGS",
           "kerberos_tgt": "Kerberos,Network,TGT"}
    rows, red = [], []
    for h in range(n_hours):
        s0 = EPOCH + h * 3600.0
        hard = {"admin_jump", "noncausal_logons"} if h % 5 == 3 else None
        evs = list(ent.benign_events(s0, 3600.0, rng, hard=hard))
        if h in attack_hours:
            att, _ = ent.attack_events("lateral_movement", s0, 3600.0, rng, stealth=0.0)
            evs += att
        for e in evs:
            if e.event_type not in fmt:
                continue
            t = int(e.ts - EPOCH)
            rows.append((t, f"{t},U@DOM,U@DOM,{e.source},{e.destination},{fmt[e.event_type]},Success"))
            if (e.label or "").startswith("attack") and e.event_type == "auth_remote":
                red.append((t, f"{t},U@DOM,{e.source},{e.destination}"))
    rows.sort()
    red.sort()
    auth, rt = os.path.join(out_dir, "auth.txt"), os.path.join(out_dir, "redteam.txt")
    with open(auth, "w", encoding="utf-8") as fh:
        fh.write("\n".join(r for _, r in rows) + "\n")
    with open(rt, "w", encoding="utf-8") as fh:
        fh.write("\n".join(r for _, r in red) + "\n")
    return auth, rt


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", help="directory containing auth.txt[.gz] and redteam.txt[.gz]")
    ap.add_argument("--out", default="results/lanl")
    ap.add_argument("--train-hours", type=int, default=24)
    ap.add_argument("--benign-test-hours", type=int, default=48)
    ap.add_argument("--window", type=int, default=3600)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--max-events", type=int, default=0,
                    help="uniformly subsample each window to this many events (label-blind); 0 = all")
    ap.add_argument("--end-day", type=int, default=0, help="ignore data after this day (0 = one week after the last attack)")
    ap.add_argument("--no-ablations", action="store_true", help="run only the full system and baselines")
    ap.add_argument("--make-sample", metavar="DIR", help="write a synthetic LANL-format sample to DIR and exit")
    a = ap.parse_args()
    if a.make_sample:
        print("wrote", *make_sample(a.make_sample, a.seed))
    elif not a.data:
        ap.error("--data is required (or use --make-sample)")
    else:
        run(a.data, a.out, a.train_hours, a.benign_test_hours, a.window, a.seed, a.max_events, a.end_day,
            not a.no_ablations)
