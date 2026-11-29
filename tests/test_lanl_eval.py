"""Real-world (LANL) ingestion and evaluation pipeline, on small deterministic fixtures."""

from __future__ import annotations

import json
import math

from src.core.models import make_event as ev
from src.evaluation import lanl
from src.ingestion.loaders import load_lanl_redteam, stream_lanl_auth_windows
from src.graph.builder import infer_roles
from src.pipeline import RefineMatch


def test_loader_counts_every_drop_reason(tmp_path):
    p = tmp_path / "auth.txt"
    p.write_text("10,U@D,U@D,C1,C2,NTLM,Network,LogOn,Success\n"
                 "garbage line\n"
                 "11,U@D,U@D,?,C2,NTLM,Network,LogOn,Success\n"
                 "12,U@D,U@D,C3,C3,NTLM,Network,LogOn,Success\n"
                 "13,U@D,U@D,C1,C4,NTLM,Network,LogOn,Fail\n"
                 "14,U@D,U@D,C1,C5,Negotiate,Interactive,LogOff,Success\n"
                 "15,U@D,U@D,C1,C6,Kerberos,Network,TGS,Success\r\n"
                 "3700,U@D,U@D,C1,C7,NTLM,Network,LogOn,Success\n"
                 "20,U@D,U@D,C1,C8,NTLM,Network,LogOn,Success\n"       # older than the current window
                 "3701,U@D,U@D,C1\n")
    st: dict = {}
    out = list(stream_lanl_auth_windows(str(p), 3600, stats=st))
    assert [(w, [(e.source, e.destination, e.event_type) for e in evs]) for w, evs in out] == [
        (0, [("C1", "C2", "auth_remote"), ("C1", "C6", "kerberos_tgs")]), (1, [("C1", "C7", "auth_remote")])]
    assert (st["malformed"], st["unknown_host"], st["self_auth"], st["failure"], st["unsupported_type"],
            st["out_of_order"], st["kept"], st["rows"]) == (2, 1, 1, 1, 1, 1, 3, 10)


def test_redteam_loader_skips_bad_rows(tmp_path):
    p = tmp_path / "redteam.txt"
    p.write_text("150885,U620@DOM1,C17693,C1003\nbad\n,U@D,C1,C2\n151036,U748@DOM1,C17693,C305\n")
    assert load_lanl_redteam(str(p)) == {(150885, "C17693", "C1003"), (151036, "C17693", "C305")}


def test_unknown_roles_not_invented():
    events = [ev(float(i), f"C{i}", "C900", "kerberos_tgs") for i in range(6)] + [ev(10.0, "C1", "C2", "auth_remote")]
    roles = infer_roles(events, default_role="unknown")
    assert roles["C900"] == "dc"                         # evidence: answers >= 5 Kerberos requests
    assert roles["C2"] == "unknown" and roles["C1"] == "unknown"
    assert infer_roles(events)["C2"] == "workstation"    # synthetic default unchanged


def test_detection_ignores_ground_truth_labels():
    base = [ev(100.0, "C1", "C2", "auth_remote"), ev(200.0, "C2", "C3", "auth_remote"),
            ev(300.0, "C3", "C4", "auth_remote")]
    labelled = [ev(e.ts, e.source, e.destination, e.event_type, label="attack:lateral_movement") for e in base]
    rm = RefineMatch(default_role="unknown")
    a, b = rm.analyze_window(base, 0, 3600), rm.analyze_window(labelled, 0, 3600)
    assert a.score == b.score > 0
    assert [(d.pattern.name, d.nodes) for d in a.alerts] == [(d.pattern.name, d.nodes) for d in b.alerts]


def test_episodes_and_host_metrics():
    assert lanl.episodes([5, 3, 4, 9]) == [[3, 4, 5], [9]]
    rows = [{"redteam_hosts": ["A", "B"], "alert_hosts": {"m": ["A", "Z"]}},
            {"redteam_hosts": [], "alert_hosts": {"m": ["Q"]}}]
    m = lanl.host_metrics(rows, "m")
    assert (m["tp"], m["fp"], m["fn"]) == (1, 2, 1) and abs(m["precision"] - 1 / 3) < 1e-9


def test_end_to_end_on_sample(tmp_path):
    data, out = tmp_path / "sample_lanl", tmp_path / "out"
    lanl.make_sample(str(data), seed=0, n_hours=16, attack_hours=(10, 11, 14))
    res = lanl.run(str(data), str(out), train_hours=6, benign_test_hours=3, ablations=False)
    saved = json.loads((out / "results.json").read_text())
    assert saved["dataset"]["is_real"] is False and "SYNTHETIC" in (out / "report.md").read_text()
    assert saved["split"]["method"] == "chronological"
    assert max(saved["split"]["train_hours"]) < min(saved["split"]["test_hours"])
    assert saved["counts"]["attack_windows"] == 3 and saved["counts"]["episodes"] == 2
    assert saved["counts"]["test_events"] == sum(r["events"] for r in saved["windows"]) > 0
    m = res["detectors"][lanl.FULL]
    assert 0.0 <= m["recall"] <= 1.0 and not math.isnan(m["auc"])
    for key in ("config", "ingestion", "roles", "runtime", "memory", "host_level", "episode_level"):
        assert key in saved
    assert saved["config"]["seed"] == 0 and saved["memory"]["peak_rss_mb"] > 0
    # deterministic: same inputs -> same scores
    res2 = lanl.run(str(data), str(tmp_path / "out2"), train_hours=6, benign_test_hours=3, ablations=False)
    assert [r["scores"] for r in res2["windows"]] == [r["scores"] for r in res["windows"]]
