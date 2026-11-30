"""Run RefineMatch on your own log file (CSV or LANL auth format).

This is the engine behind the dashboard's "Analyse your data" tab, and it also works from the terminal:

    python -m src.evaluation.custom --file my_logs.csv          # format and columns detected automatically
    python -m src.evaluation.custom --make-sample examples/sample_enterprise_logs.csv

Protocol (the same as the LANL evaluation, without needing labels):
  * events are cut into fixed windows (default 1 hour);
  * the first ``train`` windows are treated as normal behaviour (no labels are read): roles, the benign
    colour profile and the access history are learned from them;
  * every later window is analysed in time order, then added to the access history.
An optional label column is only used to *report* how alerts line up with labelled attacks.
"""

from __future__ import annotations

import argparse
import csv
import os
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional

import numpy as np

from src.core.models import EventRecord
from src.graph.builder import infer_roles
from src.ingestion.autoformat import convert
from src.matching.templates import template_library
from src.pipeline import RefineMatch, WindowReport

AUTH_TYPES = {"auth_remote", "kerberos_tgs", "kerberos_tgt"}


ROLE_SYNONYMS = {"domain controller": "dc", "domain_controller": "dc", "dc": "dc", "file server": "fileserver",
                 "file_server": "fileserver", "jump host": "jumphost", "jump_host": "jumphost", "bastion": "jumphost",
                 "admin workstation": "admin_ws", "admin": "admin_ws", "monitor": "monitoring",
                 "help desk": "helpdesk", "help_desk": "helpdesk", "desktop": "workstation", "laptop": "workstation",
                 "ws": "workstation", "internet": "external", "cloud": "saas"}


def parse_inventory(data: bytes) -> Dict[str, str]:
    """Asset inventory (optional): a CSV with a host column and a role column. Unknown roles are skipped."""
    import io
    import pandas as pd
    from src.core.config import ROLES
    df = pd.read_csv(io.BytesIO(data), dtype=str, sep=None, engine="python")
    low = {c.lower().strip(): c for c in df.columns}
    hc = next((low[k] for k in ("host", "hostname", "computer", "name", "node", "ip", "asset", "device") if k in low),
              df.columns[0])
    rc = next((low[k] for k in ("role", "type", "asset_type", "category", "function") if k in low), df.columns[-1])
    out = {}
    for h, r in zip(df[hc], df[rc]):
        if not isinstance(h, str) or not isinstance(r, str):
            continue
        r = r.strip().lower()
        r = ROLE_SYNONYMS.get(r, r)
        if r in ROLES:
            out[h.strip()] = r
    return out


def is_attack_label(label: Optional[str]) -> bool:
    if label is None:
        return False
    s = str(label).strip().lower()
    return s not in ("", "benign", "normal", "0", "false", "no", "none", "-", "background")


@dataclass
class Analysis:
    model: RefineMatch
    reports: List[WindowReport]                  # analysed (test) windows, in time order
    window: int
    n_events: int
    n_train_windows: int
    n_train_events: int
    profile: str
    roles: Dict[str, str]
    event_types: Dict[str, int]
    has_labels: bool
    labelled_windows: List[bool] = field(default_factory=list)   # per report: contains a labelled attack event
    labelled_hosts: List[set] = field(default_factory=list)      # per report: hosts in labelled attack events

    @property
    def alerting(self) -> List[int]:
        return [i for i, r in enumerate(self.reports) if r.alerts]

    def summary(self) -> dict:
        s = {"events": self.n_events, "train_windows": self.n_train_windows, "test_windows": len(self.reports),
             "alert_windows": len(self.alerting), "profile": self.profile,
             "alert_hosts": len({v for r in self.reports for d in r.alerts for v in d.related_nodes})}
        if self.has_labels:
            pos = [i for i, x in enumerate(self.labelled_windows) if x]
            neg = [i for i, x in enumerate(self.labelled_windows) if not x]
            alert = set(self.alerting)
            s.update(attack_windows=len(pos), attack_windows_alerted=len(alert & set(pos)),
                     clean_windows=len(neg), clean_windows_alerted=len(alert & set(neg)))
        return s


def split_windows(events: List[EventRecord], window: int) -> List[tuple]:
    """Non-empty windows aligned to multiples of ``window`` seconds: [(start, end, events)]."""
    buckets = defaultdict(list)
    for e in events:
        buckets[int(e.ts // window)].append(e)
    return [(k * window, (k + 1) * window, buckets[k]) for k in sorted(buckets)]


def choose_profile(events: List[EventRecord], profile: str = "auto") -> str:
    if profile != "auto":
        return profile
    types = {e.event_type for e in events}
    return "auth" if types and types <= AUTH_TYPES else "general"


def run_analysis(events: List[EventRecord], window: int = 3600, train_windows: Optional[int] = None,
                 profile: str = "auto", threshold: float = 0.65, default_role: str = "unknown",
                 inventory: Optional[Dict[str, str]] = None, progress=None) -> Analysis:
    """Learn normal behaviour from the first windows, then analyse the rest in time order."""
    if not events:
        raise ValueError("no usable events in the file")
    events = sorted(events, key=lambda e: e.ts)
    wins = split_windows(events, int(window))
    if len(wins) < 2:
        raise ValueError(f"the data spans only {len(wins)} window(s); need at least 2 (one to learn from, one to "
                         f"analyse). Use a shorter window.")
    n_train = train_windows if train_windows is not None else max(1, min(24, len(wins) // 3))
    n_train = max(1, min(int(n_train), len(wins) - 1))
    prof = choose_profile(events, profile)
    train = [w[2] for w in wins[:n_train]]
    train_events = [e for w in train for e in w]
    roles = infer_roles(train_events, known=inventory, default_role=default_role)
    if inventory:
        roles.update(inventory)
    rm = RefineMatch(known_roles=roles, threshold=threshold, default_role=default_role,
                     library=template_library(auth_log=(prof == "auth")))
    rm.fit_baseline(train)
    has_labels = any(e.label is not None for e in events)
    out = Analysis(rm, [], int(window), len(events), n_train, len(train_events), prof, roles,
                   dict(Counter(e.event_type for e in events)), has_labels)
    test = wins[n_train:]
    for i, (s, t, evs) in enumerate(test):
        out.reports.append(rm.analyze_window(evs, s, t))
        rm.observe(evs)
        bad = [e for e in evs if is_attack_label(e.label)]
        out.labelled_windows.append(bool(bad))
        out.labelled_hosts.append({h for e in bad for h in (e.source, e.destination)})
        if progress is not None:
            progress(i + 1, len(test))
    return out


def make_sample_csv(path: str, seed: int = 0, n_hours: int = 18,
                    attacks: Optional[Dict[int, str]] = None) -> str:
    """Write labelled synthetic enterprise logs as a plain CSV (time, src, dst, type, bytes, label).

    Clearly synthetic: hosts are named WS###/SRV##/..., and the file is meant for trying the upload
    flow, not for measuring performance."""
    from src.ingestion.synthetic import EPOCH, SyntheticEnterprise
    attacks = attacks if attacks is not None else {8: "lateral_movement", 11: "kerberoasting", 14: "exfiltration"}
    rng = np.random.default_rng(seed)
    ent = SyntheticEnterprise(seed=seed)
    rows = []
    for h in range(n_hours):
        s0 = EPOCH + h * 3600.0
        hard = {"admin_jump", "monitoring_sweep"} if h in (5, 12) else None
        evs = list(ent.benign_events(s0, 3600.0, rng, hard=hard))
        if h in attacks:
            att, _ = ent.attack_events(attacks[h], s0, 3600.0, rng)
            evs += [e for e in att if e.ts < s0 + 3600.0]
        for e in evs:
            lab = e.label if is_attack_label(e.label) else "benign"
            rows.append((e.ts, e.source, e.destination, e.event_type, e.bytes if e.bytes is not None else "", lab))
    rows.sort(key=lambda r: r[0])
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["time", "src", "dst", "type", "bytes", "label"])
        for t, s, d, ty, b, lab in rows:
            w.writerow([f"{t:.0f}", s, d, ty, b, lab])
    return path


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--file", help="any log file: CSV/TSV/Zeek/JSON/LANL auth, optionally .gz")
    ap.add_argument("--map", nargs="*", default=[], help="override columns: field=column, e.g. source=src_ip")
    ap.add_argument("--window", type=int, default=3600, help="window length in seconds")
    ap.add_argument("--train", type=int, default=None, help="number of first windows treated as normal")
    ap.add_argument("--profile", choices=["auto", "auth", "general"], default="auto")
    ap.add_argument("--max-rows", type=int, default=None)
    ap.add_argument("--save-converted", metavar="PATH", help="also write the converted file as CSV")
    ap.add_argument("--make-sample", metavar="PATH", help="write a labelled synthetic CSV and exit")
    a = ap.parse_args(argv)
    if a.make_sample:
        print("wrote", make_sample_csv(a.make_sample))
        return
    if not a.file:
        ap.error("--file is required")
    with open(a.file, "rb") as fh:
        conv = convert(fh.read(), dict(kv.split("=", 1) for kv in a.map), a.max_rows)
    print(f"format: {conv.detected_format}; mapping: { {k: v for k, v in conv.mapping.items() if v} }")
    for n in conv.notes:
        print(" -", n)
    if conv.dropped:
        print(" - dropped:", conv.dropped)
    if a.save_converted:
        with open(a.save_converted, "wb") as fh:
            fh.write(conv.standard_csv())
    events = conv.events
    res = run_analysis(events, a.window, a.train, a.profile)
    print(res.summary())
    for r in res.reports:
        for d in r.alerts:
            print(f"window {int(r.start)}: {d.pattern.name} score {d.score.contrastive_score:.2f} "
                  f"hosts {', '.join(d.related_nodes)}")


if __name__ == "__main__":
    main()
