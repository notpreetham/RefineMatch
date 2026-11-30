r"""Contrastive scoring: *is this structure explained by an attack template and NOT by a benign one?*

For every embedding m of an attack template A in the window:

    attack_sim(m)  = coverage(m) * temporal(m) * relaxation(m)
    benign_sim(m)  = max( max_{B in counterparts(A)} max_{m_B} score(m_B) * explain(m_B, m),
                          history(m) )          # history only for patterns with history != "none"
    novelty(m)     = 1 - (how common the matched hosts' TCR colours are in benign history)
    contrast(m)    = attack_sim(m) * (1 - lambda * benign_sim(m)) * (alpha + (1 - alpha) * novelty(m))

``explain(m_B, m)`` is the weighted fraction of m's evidence events (u -> v, tau) that the benign
embedding m_B *would also accept*: some edge spec of B starts at u under m_B, admits type tau, and
its destination constraint accepts v. The window score for A is the max contrast over embeddings,
so a sanctioned look-alike elsewhere in the window can never mask a real attack.

``history(m)`` is the weighted mean, over m's evidence, of how much the benign access history explains
each logon (``src.scoring.history.AccessHistory.explanation``): routine logons explain the structure,
new logons into rarely used hosts do not.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from src.core.config import (DEFAULT_BENIGN_LAMBDA, DEFAULT_MULTIPLICITY, DEFAULT_NOVELTY_ALPHA, DEFAULT_TCR_DEPTH,
                             RISK_LEVELS)
from src.core.models import EvidenceEdge, ScoreResult, TemporalGraph, make_event as _ev
from src.graph.builder import GraphIndex
from src.matching.matcher import Embedding, PatternMatcher
from src.matching.pattern import EdgeSpec, Pattern
from src.refinement.kernel import color_histogram, containment
from src.refinement.temporal import temporal_color_refinement
from src.scoring.history import AccessHistory

HISTORY_EXPLANATION = "benign access history"


def risk_level(score: float) -> str:
    for thr, name in RISK_LEVELS:
        if score >= thr:
            return name
    return "low"


class BenignProfile:
    """Document frequency of low-level TCR colours across (mostly) benign history windows.

    Unsupervised: it only needs past traffic, never attack labels."""

    def __init__(self, levels=(1,), depth: int = DEFAULT_TCR_DEPTH, multiplicity: str = "set"):
        # Level-1 colours under set semantics ("which kinds of peers, via which event types, did this
        # host talk to") recur across benign windows (~1-6% novel) while attack hosts are mostly novel;
        # deeper/finer colours are unique per window and carry no frequency signal.
        self.levels = levels
        self.depth = depth
        self.mode = multiplicity
        self.df: Counter = Counter()
        self.n_windows = 0

    def window_colors(self, tg: TemporalGraph, roles: Dict[str, str]) -> List[Dict[str, int]]:
        _, lv = temporal_color_refinement(tg.events, roles, depth=max(self.levels), multiplicity=self.mode,
                                          return_levels=True)
        return lv

    def fit(self, graphs: List[Tuple[TemporalGraph, Dict[str, str]]]):
        for tg, roles in graphs:
            self.add(self.window_colors(tg, roles))
        return self

    def add(self, levels: List[Dict[str, int]]):
        seen = {(k, c) for k in self.levels for c in levels[k].values()}
        self.df.update(seen)
        self.n_windows += 1

    def novelty(self, levels: List[Dict[str, int]], nodes) -> float:
        if self.n_windows == 0:
            return 0.5
        vals = []
        for v in nodes:
            per = [1.0 - self.df.get((k, levels[k][v]), 0) / self.n_windows for k in self.levels if v in levels[k]]
            if per:
                vals.append(sum(per) / len(per))
        return max(vals) if vals else 0.5


def structural_score(pattern: Pattern, emb: Embedding) -> float:
    """Role-agnostic TCR kernel between the evidence subgraph and the pattern's prototype instance.

    Equals 1 iff the chosen evidence is temporally isomorphic to the pattern skeleton."""
    proto = []
    for i, e in enumerate(pattern.edges):
        if i in emb.kept_edges or not emb.kept_edges:
            proto.append(_ev(float(e.order), "P_" + e.src, "P_" + e.dst, sorted(e.types)[0]))
    obs = []
    rank = {t: r for r, t in enumerate(sorted({ev.timestamp for ev in emb.evidence}))}
    for ev in emb.evidence:
        types = next((sorted(e.types) for e in pattern.edges if e.src == ev.pattern_src and e.dst == ev.pattern_dst
                      and ev.event_type in e.types), [ev.event_type])
        obs.append(_ev(float(rank[ev.timestamp]), ev.source, ev.destination, types[0]))
    if not obs or not proto:
        return 0.0
    _, lp = temporal_color_refinement(sorted(proto, key=lambda x: x.ts), {}, depth=2, multiplicity="set", return_levels=True)
    _, lo = temporal_color_refinement(sorted(obs, key=lambda x: x.ts), {}, depth=2, multiplicity="set", return_levels=True)
    hp, ho = color_histogram(lp), color_histogram(lo)
    return min(containment(hp, ho), containment(ho, hp))


@dataclass
class Detection:
    pattern: Pattern
    embedding: Embedding
    score: ScoreResult
    benign_embedding: Optional[Embedding] = None
    match_confidence: float = 1.0
    exhaustive: bool = True
    candidates_considered: int = 0
    trace: List[dict] = field(default_factory=list)
    related_nodes: set = field(default_factory=set)   # nodes of all embeddings scoring >= half the best
    attack_exhaustive: bool = True    # attack-pattern search explored everything (no bound hit)
    benign_exhaustive: bool = True    # every benign-template search for this embedding was exact
    incomplete_reasons: List[str] = field(default_factory=list)

    def __post_init__(self):
        # ``exhaustive`` is the contrastive-scoring completeness (attack AND benign searches exact).
        # Callers that only set the legacy flag get the conservative reading: the attack side is bounded.
        if not self.exhaustive and self.attack_exhaustive and self.benign_exhaustive:
            self.attack_exhaustive = False
        if not (self.attack_exhaustive and self.benign_exhaustive):
            self.exhaustive = False

    @property
    def nodes(self):
        return sorted(set(self.embedding.mapping.values()))

    @property
    def time_range(self):
        ts = [e.timestamp for e in self.embedding.evidence]
        return (min(ts), max(ts)) if ts else (None, None)


def resolve_attack_edge_weight(edges: List[EdgeSpec], ev: EvidenceEdge, used: Set[int]) -> float:
    """Resolve the weight of the pattern edge corresponding to ``ev`` without collapsing parallel edges."""
    for match_order in (True, False):
        for allow_reused in (False, True):
            for i, e in enumerate(edges):
                if not allow_reused and i in used:
                    continue
                if e.src != ev.pattern_src or e.dst != ev.pattern_dst or ev.event_type not in e.types:
                    continue
                if match_order and e.order != ev.order:
                    continue
                used.add(i)
                return e.weight
    return 1.0


class ContrastiveScorer:
    def __init__(self, library: Dict[str, Pattern], profile: Optional[BenignProfile] = None,
                 lam: float = DEFAULT_BENIGN_LAMBDA, alpha: float = DEFAULT_NOVELTY_ALPHA, use_benign: bool = True,
                 history: Optional[AccessHistory] = None):
        self.lib = library
        self.profile = profile
        self.lam = lam
        self.alpha = alpha
        self.use_benign = use_benign          # role-based benign templates
        self.history = history                # benign access history (None = not used)

    def uses_history(self, attack: Pattern) -> bool:
        return self.history is not None and self.history.active and attack.history != "none"

    def contrast_enabled(self, attack: Pattern) -> bool:
        """True if any benign explanation (templates or history) is applied to ``attack``."""
        return self.use_benign or self.uses_history(attack)

    def history_similarity(self, attack: Pattern, emb: Embedding) -> float:
        """Weighted mean history explanation of the embedding's evidence (0 if history is not used)."""
        if not self.uses_history(attack):
            return 0.0
        tot = cov = 0.0
        used: Set[int] = set()
        for ev in emb.evidence:
            w = resolve_attack_edge_weight(attack.edges, ev, used)
            tot += w
            cov += w * self.history.explanation(ev.source, ev.destination, ev.event_type)
        return cov / tot if tot else 0.0

    def explain_fraction(self, matcher: PatternMatcher, attack: Pattern, emb: Embedding,
                         benign: Pattern, bemb: Embedding) -> float:
        tot, cov = 0.0, 0.0
        used_edges: Set[int] = set()
        for ev in emb.evidence:
            w = resolve_attack_edge_weight(attack.edges, ev, used_edges)
            tot += w
            for be in benign.edges:
                if be.src not in bemb.mapping or bemb.mapping[be.src] != ev.source or ev.event_type not in be.types:
                    continue
                if be.dst in bemb.mapping and bemb.mapping[be.dst] == ev.destination:
                    cov += w
                    break
                role = matcher.ix.roles.get(ev.destination, "workstation")
                spec = benign.nodes[be.dst]
                if spec.accepts(role, lambda et: matcher.ix.out_distinct(ev.destination, et)) and \
                        matcher.qualifying_events(ev.source, ev.destination, be) is not None:
                    cov += w
                    break
        return cov / tot if tot else 0.0

    def benign_search(self, matcher: PatternMatcher, attack: Pattern, emb: Embedding, cache: dict):
        """Best benign explanation of ``emb``: (similarity, embedding, template name, exhaustive).

        ``exhaustive`` is False if any benign-template search consulted was bounded (pruned, capped
        or periodicity-seeded): the reported benign similarity is then a lower bound on what an
        unbounded search would find, so the contrastive score may be overstated."""
        best, best_emb, best_name, exhaustive = 0.0, None, None, True
        nodes = set(emb.mapping.values())
        for bname in (attack.benign_counterparts if self.use_benign else ()):
            b = self.lib.get(bname)
            if b is None:
                continue
            for p in b.nodes:
                for u in nodes:
                    key = (bname, p, u)
                    if key not in cache:
                        r = matcher.match(b, restrict={p: {u}}, with_trace=False)
                        cache[key] = (r.embeddings, r.exhaustive)
                    embs, exh = cache[key]
                    exhaustive &= exh
                    for be in embs:
                        s = be.score * self.explain_fraction(matcher, attack, emb, b, be)
                        if s > best:
                            best, best_emb, best_name = s, be, bname
        h = self.history_similarity(attack, emb)     # exact: no search involved
        if h > best:
            best, best_emb, best_name = h, None, HISTORY_EXPLANATION
        return best, best_emb, best_name, exhaustive

    def benign_similarity(self, matcher: PatternMatcher, attack: Pattern, emb: Embedding, cache: dict):
        return self.benign_search(matcher, attack, emb, cache)[:3]

    def score_pattern(self, matcher: PatternMatcher, attack: Pattern, levels=None, cache=None,
                      benign_matcher: Optional[PatternMatcher] = None,
                      restrict: Optional[Dict[str, Set[str]]] = None) -> Optional[Detection]:
        """Best detection of ``attack`` (optionally with pattern nodes restricted to given hosts).

        ``matcher`` searches the attack pattern; ``benign_matcher`` (default: ``matcher``) searches the
        benign templates, so an attack searched on a history-pruned graph is still contrasted against
        benign structure anywhere in the full window."""
        cache = {} if cache is None else cache
        bm = benign_matcher or matcher
        res = matcher.match(attack, restrict=restrict)
        if not res.embeddings:
            return None
        best: Optional[Detection] = None
        scored = []
        for emb in res.embeddings:
            a_sim = emb.score
            if a_sim <= 0:
                continue
            if self.contrast_enabled(attack):
                b_sim, b_emb, b_name, b_exh = self.benign_search(bm, attack, emb, cache)
            else:
                b_sim, b_emb, b_name, b_exh = 0.0, None, None, True
            internal = [v for v in emb.mapping.values() if matcher.ix.roles.get(v) not in ("external", "saas")]
            nov = self.profile.novelty(levels, internal) if (self.profile and levels is not None) else 0.5
            mod = self.alpha + (1 - self.alpha) * nov
            contrast = a_sim * max(0.0, 1 - self.lam * b_sim) * mod
            sr = ScoreResult(structural_score=structural_score(attack, emb), temporal_score=emb.temporal_score,
                             frequency_score=nov, attack_similarity=a_sim, benign_similarity=b_sim,
                             contrastive_score=contrast, risk_level=risk_level(contrast), best_benign=b_name)
            reasons = list(res.incomplete_reasons)
            if not b_exh:
                reasons.append("benign-template search was bounded (benign similarity is a lower bound)")
            det = Detection(attack, emb, sr, b_emb, res.confidence, res.exhaustive and b_exh,
                            sum(len(e.mapping) for e in res.embeddings), res.trace,
                            attack_exhaustive=res.exhaustive, benign_exhaustive=b_exh,
                            incomplete_reasons=reasons)
            scored.append((contrast, emb))
            if best is None or contrast > best.score.contrastive_score:
                best = det
        if best is not None:
            thr = 0.5 * best.score.contrastive_score
            # actors: hosts that initiated evidence, plus hosts taken over by remote logon
            best.related_nodes = {x for c, e in scored if c >= thr and c > 0 for x in actors(e)}
        return best


def actors(emb: Embedding) -> Set[str]:
    """Hosts that initiated evidence, plus hosts taken over by remote logon."""
    return {x for ev in emb.evidence
            for x in ([ev.source] + ([ev.destination] if ev.event_type == "auth_remote" else []))}
