"""History contrast (benign access history) for authentication logs: regression tests."""

import math
import random

import numpy as np

from src.core.models import make_event
from src.evaluation.baselines import NovelEdgeRarity
from src.evaluation.metrics import ranking_metrics, roc_auc
from src.graph.builder import GraphIndex, build_temporal_graph
from src.matching.matcher import PatternMatcher
from src.matching.templates import template_library
from src.pipeline import RefineMatch
from src.scoring.history import AccessHistory

T0 = 1_700_000_000.0


def _history_windows(n=4, clients=40):
    """Routine traffic: many clients log on to a shared server S0; workstation pairs W_i -> W_{i+1}."""
    out = []
    for k in range(n):
        evs = [make_event(T0 + k * 3600 + i, f"C{i}", "S0", "auth_remote") for i in range(clients)]
        evs += [make_event(T0 + k * 3600 + 100 + i, f"W{i}", f"W{i + 1}", "auth_remote") for i in range(10)]
        out.append(evs)
    return out


def _test_window(t=T0 + 10 * 3600):
    return [
        make_event(t + 1, "W1", "W2", "auth_remote"),          # routine (seen)
        make_event(t + 2, "C99", "S0", "auth_remote"),         # new pair, but into a shared server
        make_event(t + 3, "X1", "V1", "auth_remote", label="attack:lateral_movement"),  # new, rare host
        make_event(t + 4, "V1", "V2", "auth_remote", label="attack:lateral_movement"),  # onward hop
    ]


def test_explanation_values():
    H = AccessHistory()
    assert H.explanation("a", "b") == 0.0                       # no history: nothing is explained
    for w in _history_windows():
        H.update(w)
    assert H.explanation("W1", "W2") == 1.0                     # seen before
    assert H.explanation("X1", "V1") == 0.0                     # never-used destination
    assert H.max_clients == 40
    assert math.isclose(H.explanation("C99", "S0"), 1.0)        # new client of the most used server
    assert math.isclose(H.explanation("X1", "W2"), math.log1p(1) / math.log1p(40))
    assert H.explanation("W1", "W2", "kerberos_tgs") == 0.0     # other event types are not history-typed


def test_auth_profile_is_opt_in_and_default_library_unchanged():
    default, auth = template_library(), template_library(auth_log=True)
    assert "remote_logon_novel" not in default and default["lateral_movement"].history == "none"
    assert auth["remote_logon_novel"].history == "required" and auth["lateral_movement"].history == "contrast"
    assert all(not p.validate() for p in auth.values())


def test_required_pattern_needs_history():
    rm = RefineMatch(library=template_library(auth_log=True), default_role="unknown")
    names = {d.pattern.name for d in rm.analyze_window(_test_window()).detections}
    assert "remote_logon_novel" not in names                     # no history learned yet


def test_history_contrast_ranks_rare_new_logons_first():
    rm = RefineMatch(library=template_library(auth_log=True), default_role="unknown").fit_baseline(_history_windows())
    rep = rm.analyze_window(_test_window())
    novel = [d for d in rep.detections if d.pattern.name == "remote_logon_novel"]
    assert novel and novel[0].nodes in (["V1", "X1"], ["V1", "V2"])
    assert novel[0].score.contrastive_score >= 0.65 and novel[0].score.benign_similarity == 0.0
    for d in rep.detections:                                     # routine / shared-server logons never alert
        if {"W1", "W2"} <= set(d.nodes) or "S0" in d.nodes:
            assert d.score.contrastive_score < 0.65
    alerted = {v for d in rep.alerts for v in d.related_nodes}
    assert {"X1", "V1"} <= alerted and not alerted & {"W1", "W2", "S0", "C99"}


def test_pruning_never_removes_an_alert(monkeypatch):
    import src.pipeline as pl
    monkeypatch.setattr(pl, "HISTORY_TOP_K", 10 ** 6)          # compare complete alert sets, not a top-k cut
    monkeypatch.setattr(pl, "HISTORY_MAX_EMBEDDINGS", 10 ** 6)
    rng = random.Random(3)
    lib = template_library(auth_log=True)
    hist = _history_windows()
    for trial in range(20):
        t = T0 + (20 + trial) * 3600
        evs = _test_window(t)
        hosts = [f"W{i}" for i in range(12)] + ["S0", "X1", "V1", "V2", "C5"]
        evs += [make_event(t + 10 + i, *rng.sample(hosts, 2), "auth_remote") for i in range(25)]
        res = []
        for prune in (True, False):
            rm = RefineMatch(library=lib, default_role="unknown").fit_baseline(hist)
            rm.history_prune = prune
            rep = rm.analyze_window(evs, t, t + 3600)
            res.append({(d.pattern.name, frozenset((e.source, e.destination) for e in d.embedding.evidence))
                        for d in rep.alerts})
        assert res[1] <= res[0], (trial, res[1] - res[0])           # every unpruned alert is still found


def test_online_update_never_explains_the_current_window():
    rm = RefineMatch(library=template_library(auth_log=True), default_role="unknown").fit_baseline(_history_windows())
    w = _test_window()
    first = rm.analyze_window(w).score
    rm.observe(w)                                                # after scoring: becomes history
    assert first >= 0.65 and rm.analyze_window(w).score < 0.65   # the same logons are now routine


def test_benign_search_uses_history_so_certificates_agree():
    rm = RefineMatch(library=template_library(auth_log=True), default_role="unknown").fit_baseline(_history_windows())
    w = _test_window()
    ix = GraphIndex(build_temporal_graph(w, rm.roles_for(w)))
    m = PatternMatcher(ix)
    p = rm.library["remote_logon_novel"]
    for emb in m.match(p).embeddings:
        b, _, name, _ = rm.scorer.benign_search(m, p, emb, {})
        ev = emb.evidence[0]
        assert b >= rm.history.explanation(ev.source, ev.destination) - 1e-12
        if rm.history.seen(ev.source, ev.destination):
            assert b == 1.0 and name == "benign access history"


def test_novel_edge_rarity_baseline():
    b = NovelEdgeRarity().fit(_history_windows(), {})
    hs = b.host_scores(_test_window())
    assert hs["X1"] == 1.0 and hs["V1"] == 1.0 and "W1" not in hs and hs.get("S0", 0.0) < 1e-9


def test_ranking_metrics_match_brute_force():
    rng = np.random.default_rng(1)
    for _ in range(10):
        pos = rng.integers(0, 5, 20) / 4
        neg = rng.integers(0, 5, 60) / 4
        nz = int(rng.integers(0, 50))
        r = ranking_metrics(pos, neg, nz)
        y = [1] * len(pos) + [0] * (len(neg) + nz)
        s = list(pos) + list(neg) + [0.0] * nz
        assert math.isclose(r["auc"], roc_auc(y, s))
        order = sorted(zip(s, y), key=lambda t: -t[0])
        tp = fp = 0
        ap = 0.0
        for sc in sorted(set(s), reverse=True):
            g = [v for x, v in order if x == sc]
            tp, fp = tp + sum(g), fp + len(g) - sum(g)
            ap += sum(g) / len(pos) * tp / (tp + fp)
        assert math.isclose(r["ap"], ap)
