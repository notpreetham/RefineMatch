"""Phase 1 closure: exactness of bounded searches must be reported honestly.

1. periodic_chain is exact (brute-force check) and insertion-monotone when it says exhaustive.
2. Leaf compression that picks a representative from a partial scan is reported as bounded.
3. Dropped edge-subset relaxation variants are reported as bounded.
4. A bounded benign-template search makes Detection.exhaustive False (and says why).
"""

from __future__ import annotations

import itertools
import random

from src.core.models import make_event as ev
from src.graph.builder import GraphIndex, build_temporal_graph
from src.matching.matcher import PatternMatcher, periodic_chain
from src.matching.pattern import EdgeSpec, NodeSpec, Pattern
from src.matching.templates import template_library
from src.scoring.contrastive import ContrastiveScorer


def _idx(events, roles):
    return GraphIndex(build_temporal_graph(sorted(events, key=lambda e: e.ts), roles))


def _brute_longest_periodic(ts, tol):
    """Longest subsequence whose gaps all fit in [P(1-tol), P(1+tol)] for some P."""
    ts = sorted(ts)
    ratio = (1 + tol) / (1 - tol)
    for k in range(len(ts), 1, -1):
        for sub in itertools.combinations(ts, k):
            gaps = [b - a for a, b in zip(sub, sub[1:])]
            if min(gaps) > 0 and max(gaps) <= min(gaps) * ratio * (1 + 1e-9):
                return k
    return min(1, len(ts))


def _is_periodic(chain_ts, tol):
    gaps = [b - a for a, b in zip(chain_ts, chain_ts[1:])]
    return not gaps or (min(gaps) > 0 and max(gaps) <= min(gaps) * (1 + tol) / (1 - tol) * (1 + 1e-9))


class TestPeriodicChainExact:
    def test_matches_brute_force(self):
        rng = random.Random(7)
        for _ in range(300):
            n = rng.randint(2, 9)
            ts = sorted(rng.sample(range(0, 120), n))
            tol = rng.choice([0.05, 0.1, 0.2])
            chain, exh = periodic_chain(ts, tol)
            assert exh
            assert _is_periodic([sorted(ts)[i] for i in chain], tol)
            assert len(chain) == _brute_longest_periodic(ts, tol), (ts, tol, chain)

    def test_insertion_monotone_when_exhaustive(self):
        rng = random.Random(11)
        for _ in range(100):
            base = [i * 60.0 + rng.uniform(-3, 3) for i in range(12)]
            before, exh0 = periodic_chain(base, 0.1)
            padded = base + [rng.uniform(0, 720) for _ in range(rng.randint(1, 15))]
            after, exh1 = periodic_chain(padded, 0.1)
            assert exh0 and exh1
            assert len(after) >= len(before)

    def test_beacon_survives_decoy_padding(self):
        """Off-schedule decoys inserted next to real beacons must not shorten the detected chain."""
        beacon = [0, 100, 205, 300, 405, 500, 605, 700]
        decoys = [102, 302, 502]
        chain, exh = periodic_chain(beacon + decoys, 0.1)
        assert exh and len(chain) >= len(beacon)

    def test_large_input_reports_bounded(self):
        ts = [i * 10.0 for i in range(500)]
        chain, exh = periodic_chain(ts, 0.1)
        assert not exh
        assert len(chain) == 500        # the strict schedule is still found by seeding


def _leaf_fixture():
    roles = {"a": "workstation", "x": "server", "t1": "workstation", "t2": "workstation", "t3": "workstation"}
    events = [ev(100.0, "a", "x", "auth_remote"),
              ev(50.0, "a", "t1", "smb_file"), ev(60.0, "a", "t2", "smb_file"), ev(200.0, "a", "t3", "smb_file")]
    pattern = Pattern("leaf_test", "attack",
                      {"a": NodeSpec(roles={"workstation"}), "x": NodeSpec(roles={"server"}),
                       "t": NodeSpec(roles={"workstation"})},
                      [EdgeSpec("a", "x", {"auth_remote"}, order=1), EdgeSpec("a", "t", {"smb_file"}, order=2)])
    return _idx(events, roles), pattern


class TestLeafCompressionReporting:
    def test_partial_scan_is_bounded(self):
        ix, pattern = _leaf_fixture()
        res = PatternMatcher(ix, max_branches=1).match(pattern, relax=False)
        assert not res.exhaustive
        assert any("leaf representative" in r for r in res.incomplete_reasons)

    def test_full_scan_is_exact(self):
        ix, pattern = _leaf_fixture()
        res = PatternMatcher(ix, max_branches=8).match(pattern, relax=False)
        assert res.exhaustive and not res.incomplete_reasons
        assert res.node_mapping["t"] == "t3" and res.similarity == 1.0


class TestRelaxationReporting:
    def test_dropped_variants_are_reported(self, monkeypatch):
        ix, pattern = _leaf_fixture()
        assert PatternMatcher(ix).match(pattern).exhaustive
        monkeypatch.setattr(PatternMatcher, "MAX_RELAXATIONS", 1)
        _, dropped = PatternMatcher.relaxation_variants(pattern, with_truncation=True)
        assert dropped == 1
        res = PatternMatcher(ix).match(pattern)
        assert not res.exhaustive
        assert any("relaxation" in r for r in res.incomplete_reasons)


class TestBenignExhaustivenessPropagation:
    def _detect(self, monkeypatch=None):
        roles = {"w1": "workstation", "w2": "workstation", "s1": "server"}
        events = [ev(10.0, "w1", "w2", "auth_remote"), ev(20.0, "w2", "s1", "auth_remote")]
        ix = _idx(events, roles)
        lib = template_library()
        matcher = PatternMatcher(ix)
        if monkeypatch is not None:
            real = PatternMatcher.match

            def bounded_benign(self, pattern, *a, **k):
                r = real(self, pattern, *a, **k)
                if pattern.kind == "benign":
                    r.exhaustive = False
                    r.incomplete_reasons = ["forced"]
                return r
            monkeypatch.setattr(PatternMatcher, "match", bounded_benign)
        return ContrastiveScorer(lib).score_pattern(matcher, lib["lateral_movement"])

    def test_exact_case(self):
        det = self._detect()
        assert det is not None and det.exhaustive and det.benign_exhaustive

    def test_bounded_benign_search_marks_detection_bounded(self, monkeypatch):
        det = self._detect(monkeypatch)
        assert det is not None
        assert det.attack_exhaustive and not det.benign_exhaustive and not det.exhaustive
        assert any("benign-template search" in r for r in det.incomplete_reasons)
