"""Regression tests for the three matcher correctness issues.

Issue 1 – verify_temporal completeness: starts[:64] was silently dropping timestamps.
Issue 2 – periodic_chain completeness: truncation and narrow period seeding caused misses.
Issue 3 – Embedding exhaustiveness: uniq[:max_emb] was not updating exhaustive/confidence.
"""

from __future__ import annotations

import pytest

from src.core.models import make_event as ev
from src.graph.builder import GraphIndex, build_temporal_graph
from src.matching.matcher import PatternMatcher, periodic_chain
from src.matching.pattern import EdgeSpec, NodeSpec, Pattern

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _idx(events, roles=None):
    if roles is None:
        roles = {}
        for e in events:
            roles.setdefault(e.source, "workstation")
            roles.setdefault(e.destination, "workstation")
    return GraphIndex(build_temporal_graph(sorted(events, key=lambda e: e.ts), roles))


# ===========================================================================
# Issue 1 – verify_temporal: no [:64] truncation on starts
# ===========================================================================

class TestVerifyTemporalCompleteness:
    """A match whose first-order events begin at index > 64 must still be detected."""

    def _make_pattern(self):
        """Two-step lateral movement: a→b at order=1, b→c at order=2."""
        return Pattern(
            "temporal_completeness_test",
            "attack",
            {
                "a": NodeSpec(roles={"workstation"}),
                "b": NodeSpec(roles={"workstation"}),
                "c": NodeSpec(roles={"server"}),
            },
            [
                EdgeSpec("a", "b", {"auth_remote"}, order=1, min_count=1, essential=True),
                EdgeSpec("b", "c", {"auth_remote"}, order=2, min_count=1, essential=True),
            ],
        )

    def test_match_found_when_causal_pair_is_after_64_other_starts(self):
        """The valid causal pair (a→b at t=1000, b→c at t=2000) must be found even though there
        are 70 earlier a→b events that cannot pair with any b→c (b→c only appears at t=2000)."""
        # 70 a→b events at t = 1..70 (no b→c can follow them because b→c is at t=2000)
        noise_events = [ev(float(t), "a", "b", "auth_remote") for t in range(1, 71)]
        # The valid causal pair: a→b at t=1000 is BEFORE b→c at t=2000
        signal_events = [ev(1000.0, "a", "b", "auth_remote"), ev(2000.0, "b", "c", "auth_remote")]
        events = noise_events + signal_events
        roles = {"a": "workstation", "b": "workstation", "c": "server"}
        matcher = PatternMatcher(_idx(events, roles))
        result = matcher.match(self._make_pattern(), relax=False)
        # With the [:64] bug the starts list would be truncated to t=1..64, missing t=1000.
        # The only valid start is t=1000.0 (since b→c is at 2000, all t<1000 starts miss it).
        assert result.similarity == 1.0, (
            f"Expected temporal match to be found (similarity=1.0), got {result.similarity}. "
            "The [:64] restriction on starts may still be active."
        )
        assert result.temporal_score == 1.0

    def test_exact_start_at_index_65_is_detected(self):
        """Directly verify that the 65th distinct start timestamp is not silently skipped."""
        # 65 unique a→b events; only the 65th (t=650.0) has a matching b→c after it
        noise = [ev(float(t * 10), "a", "b", "auth_remote") for t in range(1, 65)]  # t=10..640
        valid_pair = [ev(650.0, "a", "b", "auth_remote"), ev(700.0, "b", "c", "auth_remote")]
        events = noise + valid_pair
        roles = {"a": "workstation", "b": "workstation", "c": "server"}
        matcher = PatternMatcher(_idx(events, roles))
        result = matcher.match(self._make_pattern(), relax=False)
        assert result.similarity == 1.0, (
            f"65th start candidate dropped; similarity={result.similarity}"
        )


# ===========================================================================
# Issue 2 – periodic_chain completeness
# ===========================================================================

class TestPeriodicChainCompleteness:
    """periodic_chain must find periodic sequences even after noisy or many earlier events."""

    def test_periodic_sequence_after_12_noisy_events(self):
        """A beacon with period=60s starting at t=1000 must be found after 12 random noise events."""
        rng_noise = [1.0, 7.3, 15.9, 28.4, 45.0, 55.5, 70.2, 83.1, 95.6, 107.0, 120.5, 133.9]
        beacons = [1000.0 + 60.0 * i for i in range(10)]
        times = rng_noise + beacons
        chain, _exh = periodic_chain(times, 0.05)
        assert len(chain) >= 10, (
            f"Expected >=10 periodic events, got {len(chain)}. "
            "Period seeding window may be too narrow."
        )

    def test_periodic_sequence_after_index_400(self):
        """A beacon starting past index 400 must still be detected.

        The chain sweep runs over all timestamps regardless of the seed truncation, so the
        actual beacon is always found once its period is in the candidate set.  We seed the
        period from an identical beacon pair at the very end of the seed window so the period
        is seeded from the tail sample.
        """
        # 450 noisy timestamps at irregular intervals (seconds 1..450)
        noise = list(range(1, 451))
        # 10 beacons starting at t=10000, period=120s
        beacons = [10000.0 + 120.0 * i for i in range(10)]
        times = [float(t) for t in noise] + beacons
        chain, exh = periodic_chain(times, 0.05)
        # The chain sweep covers all timestamps, so beacons must be found.
        assert len(chain) >= 10, (
            f"Expected >=10 periodic events past index 400, got {len(chain)}"
        )
        # With more than max_events=400 seeds, exhaustive must be False
        assert not exh, "Expected exhaustive=False when timestamps exceed max_events"

    def test_non_exhaustive_flag_reported(self):
        """When more timestamps than max_events are provided, exhaustive must be False."""
        times = list(range(401))  # 401 entries > default max_events=400
        _, exh = periodic_chain([float(t) for t in times], 0.1)
        assert not exh, "Expected exhaustive=False for input exceeding max_events"

    def test_exhaustive_flag_true_for_small_input(self):
        """Small input (< max_events) must return exhaustive=True."""
        times = [float(t) for t in range(100)]
        _, exh = periodic_chain(times, 0.1)
        assert exh

    def test_irrelevant_events_before_periodic_sequence_do_not_destroy_it(self):
        """Insertion-monotonicity: adding events before a periodic chain must not shrink it."""
        beacons = [60.0 * i for i in range(15)]
        chain_clean, _ = periodic_chain(beacons, 0.1)
        # prepend 5 irrelevant events that cannot extend the chain
        noise = [2.5, 10.1, 25.3, 37.7, 50.9]
        chain_noisy, _ = periodic_chain(noise + beacons, 0.1)
        assert len(chain_noisy) >= len(chain_clean), (
            "Adding irrelevant events before the periodic sequence shrank the detected chain – "
            "monotonicity violated."
        )


# ===========================================================================
# Issue 3 – Embedding exhaustiveness
# ===========================================================================

class TestEmbeddingExhaustiveness:
    """uniq[:max_emb] must set exhaustive=False when it discards embeddings."""

    def _scan_pattern(self):
        """network_scan-like template: source node connects to many targets."""
        return Pattern(
            "scan_exhaustive_test",
            "attack",
            {"s": NodeSpec(), "t": NodeSpec()},
            [EdgeSpec("s", "t", {"conn"}, order=1, min_count=1)],
        )

    def _two_hop_pattern(self):
        """Two-hop template: a→b and b→c. Each distinct (a,b,c) triple is a unique embedding."""
        return Pattern(
            "two_hop_exhaustive_test",
            "attack",
            {"a": NodeSpec(), "b": NodeSpec(), "c": NodeSpec()},
            [
                EdgeSpec("a", "b", {"conn"}, order=1, min_count=1),
                EdgeSpec("b", "c", {"conn"}, order=2, min_count=1),
            ],
        )

    def _make_many_embeddings(self, num_chains: int, max_embeddings: int = 16, relax: bool = True):
        """Build a graph with ``num_chains`` independent lateral-movement chains and a matcher."""
        from src.matching.templates import template_library
        p = template_library()["lateral_movement"]
        events = []
        roles = {}
        for i in range(num_chains):
            a, b, c = f"w{i}_a", f"w{i}_b", f"w{i}_c"
            roles[a] = "workstation"
            roles[b] = "workstation"
            roles[c] = "server"
            events.append(ev(float(i * 100 + 1), a, b, "auth_remote"))
            events.append(ev(float(i * 100 + 2), b, c, "auth_remote"))
        ix = _idx(events, roles)
        matcher = PatternMatcher(ix, max_embeddings=max_embeddings)
        result = matcher.match(p, relax=relax)
        return result, matcher, p

    def test_exhaustive_false_when_embeddings_exceed_max(self):
        """With more valid embeddings than max_embeddings, exhaustive must be False.

        Uses 20 independent lateral-movement chains (each is a unique injective embedding).
        Leaf compression is not triggered because all three pattern nodes have degree >= 1
        and no node is fixed before the others; individualization enumerates distinct triples.
        """
        result, _matcher, _p = self._make_many_embeddings(num_chains=20, max_embeddings=16)
        assert result.similarity == 1.0
        # 20 chains → 20 unique embeddings → truncated to 16 → exhaustive=False
        assert not result.exhaustive, (
            "exhaustive should be False when unique embeddings exceed max_embeddings"
        )
        assert result.confidence < 1.0, (
            "confidence must be < 1.0 when embedding enumeration is capped"
        )
        assert len(result.embeddings) == 16

    def test_exhaustive_true_when_all_embeddings_fit(self):
        """With fewer chains than max_embeddings and relax=False, exhaustive must remain True."""
        # Use relax=False so the search only runs once (no relaxation variants), keeping it small
        # enough that the search budget is not hit and the embedding cap is not exceeded.
        from src.matching.templates import template_library
        p = template_library()["lateral_movement"]
        num_chains = 5  # well below max_embeddings=16
        events = []
        roles = {}
        for i in range(num_chains):
            a, b, c = f"w{i}_a", f"w{i}_b", f"w{i}_c"
            roles[a] = "workstation"
            roles[b] = "workstation"
            roles[c] = "server"
            events.append(ev(float(i * 100 + 1), a, b, "auth_remote"))
            events.append(ev(float(i * 100 + 2), b, c, "auth_remote"))
        ix = _idx(events, roles)
        # Large budget, no relaxation, more than enough embedding slots
        matcher = PatternMatcher(ix, max_embeddings=16, budget=50000)
        result = matcher.match(p, relax=False)
        assert result.exhaustive, (
            f"Expected exhaustive=True for {num_chains} chains with max_emb=16, got "
            f"exhaustive={result.exhaustive}, confidence={result.confidence}"
        )
        assert result.confidence == 1.0

    def test_perfect_similarity_not_reported_when_search_incomplete(self):
        """When exhaustive=False, confidence must not be 1.0 (no false certainty)."""
        result, _matcher, _p = self._make_many_embeddings(num_chains=20, max_embeddings=16)
        if not result.exhaustive:
            assert result.confidence < 1.0, (
                "confidence=1.0 is forbidden when the embedding enumeration was capped"
            )

    def test_robustness_certificate_non_exhaustive_when_embeddings_capped(self):
        """certify() inherits exhaustive=False when Detection.exhaustive is False.

        certify() runs match_variant() independently (soft cap = max_emb*4), so the
        certificate's internal deletion-bound search may still be exhaustive.  The
        RobustnessCertificate.exhaustive flag is set to False whenever Detection.exhaustive
        is False, ensuring no over-confident claims reach the caller.
        """
        from src.core.models import ScoreResult
        from src.robustness.certify import certify
        from src.scoring.contrastive import ContrastiveScorer, Detection

        result, matcher, p = self._make_many_embeddings(num_chains=20, max_embeddings=16)

        # The MatchResult itself must be non-exhaustive
        assert not result.exhaustive, (
            "MatchResult.exhaustive must be False when unique embeddings exceed max_embeddings"
        )
        assert result.confidence < 1.0

        # Build a Detection propagating exhaustive=False, as the pipeline does (contrastive.py:194)
        sr = ScoreResult(1.0, 1.0, 0.5, result.similarity, 0.0, result.similarity * 0.85, "high")
        det = Detection(p, result.embeddings[0], sr,
                        match_confidence=result.confidence,
                        exhaustive=result.exhaustive)  # propagate exhaustive=False
        scorer = ContrastiveScorer({p.name: p}, use_benign=False)
        cert = certify(det, matcher, scorer, threshold=0.5)
        # certify() must mark the certificate non-exhaustive when Detection.exhaustive is False
        assert not cert.exhaustive, (
            "RobustnessCertificate.exhaustive must be False when Detection.exhaustive is False"
        )


# ===========================================================================
# Phase 2 Audit Fixes — Regression Tests (A-K)
# ===========================================================================

class TestPeriodicMiddleAndPropagation:
    """Tests A-E: middle periodic sequences, >=5 interleaved noise, and exhaustiveness propagation."""

    def test_periodic_sequence_in_middle_of_noisy_traffic(self):
        """A: Periodic sequence in the middle of noisy timestamps (n <= max_events) must be found."""
        noise_before = [float(i * 7 + 1) for i in range(15)]        # t = 1..99
        beacons = [1000.0 + 60.0 * i for i in range(10)]            # t = 1000..1540
        noise_after = [2000.0 + float(i * 11 + 3) for i in range(15)]  # t = 2003..2157
        times = noise_before + beacons + noise_after
        chain, exh = periodic_chain(times, 0.05)
        assert len(chain) >= 10
        assert exh is True

    def test_periodic_sequence_with_five_plus_interleaved_noise_events(self):
        """B: >=5 unrelated/noise timestamps between consecutive periodic events must still match."""
        beacons = [100.0 * i for i in range(1, 9)]  # 100, 200, ..., 800 (8 events)
        noise = []
        for b in beacons[:-1]:
            # Insert 6 off-schedule noise events inside each 100s gap
            for offset in (7.0, 19.0, 31.0, 47.0, 63.0, 79.0):
                noise.append(b + offset)
        times = noise + beacons
        chain, exh = periodic_chain(times, 0.05)
        assert len(chain) >= 8
        assert exh is True

    def test_periodic_chain_bounded_returns_exhaustive_false(self):
        """C: Bounded periodic_chain() search (exceeding max_events or max_cands) returns exhaustive=False."""
        times = [float(t) for t in range(450)]
        _, exh_events = periodic_chain(times, 0.1, max_events=400)
        assert exh_events is False

        # Also test max_cands overflow with n <= max_events
        spread = [float(i * i + 0.123 * i) for i in range(60)]
        _, exh_cands = periodic_chain(spread, 0.05, max_events=400, max_cands=50)
        assert exh_cands is False

    def test_match_result_and_certificate_non_exhaustive_when_periodic_bounded(self):
        """D & E: Non-exhaustive periodic_chain() propagates to MatchResult, Detection, and RobustnessCertificate."""
        from src.robustness.certify import certify
        from src.scoring.contrastive import ContrastiveScorer

        p = Pattern(
            "periodic_prop_test",
            "attack",
            {"a": NodeSpec(roles={"workstation"}), "b": NodeSpec(roles={"external"})},
            [EdgeSpec("a", "b", {"http"}, order=1, min_count=5, periodic=True, max_cv=0.1, essential=False)],
        )
        # > 400 events on the periodic edge triggers bounded periodic_chain -> exhaustive=False
        noise = [ev(float(t * 1.13 + 0.01), "ws1", "ext1", "http") for t in range(1, 410)]
        beacons = [ev(5000.0 + 60.0 * i, "ws1", "ext1", "http") for i in range(8)]
        ix = _idx(noise + beacons, {"ws1": "workstation", "ext1": "external"})
        matcher = PatternMatcher(ix)

        res = matcher.match(p, relax=False)
        assert res.similarity == 1.0
        assert res.exhaustive is False

        scorer = ContrastiveScorer({p.name: p}, use_benign=False)
        det = scorer.score_pattern(matcher, p)
        assert det is not None
        assert det.exhaustive is False

        cert = certify(det, matcher, scorer, threshold=0.5)
        assert cert.exhaustive is False


class TestParallelEdgeIdentity:
    """Tests F-I: parallel edges must not collide on (src, dst) or lose distinct order/min_count/min_bytes."""

    def test_parallel_edges_different_types_and_unequal_weights(self):
        """F: Parallel edges with same (src, dst), different types, and unequal weights."""
        from src.scoring.contrastive import ContrastiveScorer

        attack = Pattern(
            "par_diff_types",
            "attack",
            {"a": NodeSpec(internal=True), "b": NodeSpec(internal=True)},
            [
                EdgeSpec("a", "b", {"smb_file"}, order=1, weight=1.0),
                EdgeSpec("a", "b", {"http_upload"}, order=2, weight=3.0),
            ],
            benign_counterparts=["ben_smb"],
        )
        benign = Pattern(
            "ben_smb",
            "benign",
            {"a": NodeSpec(internal=True), "b": NodeSpec(internal=True)},
            [EdgeSpec("a", "b", {"smb_file"}, order=1, weight=1.0)],
        )
        ix = _idx([ev(10.0, "ws1", "srv1", "smb_file"), ev(20.0, "ws1", "srv1", "http_upload")],
                  {"ws1": "workstation", "srv1": "server"})
        matcher = PatternMatcher(ix)
        res = matcher.match(attack, relax=False)
        assert res.similarity == 1.0
        scorer = ContrastiveScorer({"par_diff_types": attack, "ben_smb": benign})
        det = scorer.score_pattern(matcher, attack)
        assert det is not None
        # Only the weight=1.0 smb_file edge is explained out of total weight 1.0 + 3.0 = 4.0 -> 0.25
        assert abs(det.score.benign_similarity - 0.25) < 1e-6

    def test_parallel_edges_same_type_different_order_and_unequal_weights(self):
        """F & G: Parallel edges with same (src, dst, type) but different order and weights."""
        from src.robustness.certify import _break_options, max_benign_explanation
        from src.scoring.contrastive import ContrastiveScorer

        attack = Pattern(
            "par_diff_order",
            "attack",
            {"a": NodeSpec(internal=True), "b": NodeSpec(internal=True)},
            [
                EdgeSpec("a", "b", {"http"}, order=1, weight=1.0),
                EdgeSpec("a", "b", {"http"}, order=2, weight=3.0),
            ],
            benign_counterparts=["ben_http"],
        )
        benign = Pattern(
            "ben_http",
            "benign",
            {"a": NodeSpec(internal=True), "b": NodeSpec(internal=True)},
            [EdgeSpec("a", "b", {"http"}, order=1, weight=1.0)],
        )
        ix = _idx([ev(10.0, "ws1", "srv1", "http"), ev(20.0, "ws1", "srv1", "http")],
                  {"ws1": "workstation", "srv1": "server"})
        matcher = PatternMatcher(ix)
        res = matcher.match(attack, relax=False)
        assert res.similarity == 1.0
        scorer = ContrastiveScorer({"par_diff_order": attack, "ben_http": benign})
        emb = res.embeddings[0]
        frac = scorer.explain_fraction(matcher, attack, emb, benign, matcher.match(benign, relax=False).embeddings[0])
        assert abs(frac - 1.0) < 1e-6  # both http events match ben_http's http spec
        max_exp, _, _ = max_benign_explanation(scorer, matcher, attack, emb)
        assert abs(max_exp - 1.0) < 1e-6

        # _break_options must emit distinct keys for order=1 and order=2
        opts = _break_options(matcher, attack, emb, None)
        edge_keys = [k for _, k, _ in opts if k[0] == "edge"]
        assert len(edge_keys) == 2
        assert len(set(edge_keys)) == 2

    def test_parallel_edges_same_type_order_different_min_count(self):
        """H: Parallel edges with same (src, dst, type, order) but different min_count must have distinct break keys."""
        from src.robustness.certify import _break_options

        p = Pattern(
            "par_min_count",
            "attack",
            {"a": NodeSpec(internal=True), "b": NodeSpec(internal=True)},
            [
                EdgeSpec("a", "b", {"conn"}, order=1, min_count=1),
                EdgeSpec("a", "b", {"conn"}, order=1, min_count=3),
            ],
        )
        ix = _idx([ev(1.0, "ws1", "srv1", "conn"), ev(2.0, "ws1", "srv1", "conn"), ev(3.0, "ws1", "srv1", "conn")],
                  {"ws1": "workstation", "srv1": "server"})
        matcher = PatternMatcher(ix)
        res = matcher.match(p, relax=False)
        opts = _break_options(matcher, p, res.embeddings[0], None)
        edge_keys = [k for _, k, _ in opts if k[0] == "edge"]
        assert len(edge_keys) == 2
        assert len(set(edge_keys)) == 2

    def test_parallel_edges_same_type_order_different_min_bytes(self):
        """I: Parallel edges with same (src, dst, type, order) but different min_bytes must have distinct break keys."""
        from src.robustness.certify import _break_options

        p = Pattern(
            "par_min_bytes",
            "attack",
            {"a": NodeSpec(internal=True), "b": NodeSpec(internal=True)},
            [
                EdgeSpec("a", "b", {"smb_file"}, order=1, min_bytes=0),
                EdgeSpec("a", "b", {"smb_file"}, order=1, min_bytes=5000),
            ],
        )
        ix = _idx([ev(1.0, "ws1", "srv1", "smb_file", nbytes=10000)],
                  {"ws1": "workstation", "srv1": "server"})
        matcher = PatternMatcher(ix)
        res = matcher.match(p, relax=False)
        opts = _break_options(matcher, p, res.embeddings[0], None)
        edge_keys = [k for _, k, _ in opts if k[0] == "edge"]
        assert len(edge_keys) == 2
        assert len(set(edge_keys)) == 2


class TestRobustnessThreatModelPrecision:
    """Tests J & K: infinite deletion radius must state its fixed-timestamp/fixed-role scope."""

    def test_infinite_deletion_radius_states_threat_model_scope_and_not_timing_immunity(self):
        """J & K: Infinite deletion radius explicitly states fixed-timestamp/fixed-role scope and
        disclaims timing perturbations; shifting timestamps still breaks the causal match."""
        from src.matching.templates import template_library
        from src.robustness.certify import INF, certify
        from src.scoring.contrastive import ContrastiveScorer

        p = template_library()["lateral_movement"]
        evs = [ev(10.0, "ws1", "ws2", "auth_remote"), ev(20.0, "ws2", "srv1", "auth_remote")]
        roles = {"ws1": "workstation", "ws2": "workstation", "srv1": "server"}
        matcher = PatternMatcher(_idx(evs, roles))
        scorer = ContrastiveScorer({"lateral_movement": p}, use_benign=False)
        det = scorer.score_pattern(matcher, p)
        assert det is not None

        cert = certify(det, matcher, scorer, threshold=0.5)
        assert cert.deletion_lower_bound == INF
        assert "fixed-timestamp" in cert.perturbation_model
        assert "does not certify timestamp shifts" in cert.perturbation_model
        summary = cert.summary()
        assert "fixed-timestamp" in summary
        assert any("timing shifts" in n for n in cert.notes)

        # Verify empirically that timing perturbation (reordering timestamps) DOES evade the match
        shifted = [ev(30.0, "ws1", "ws2", "auth_remote"), ev(20.0, "ws2", "srv1", "auth_remote")]
        res_shifted = PatternMatcher(_idx(shifted, roles)).match(p, relax=False)
        assert res_shifted.similarity < 1.0
