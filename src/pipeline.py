"""End-to-end RefineMatch engine: window -> temporal graph -> TCR -> IR matching -> contrastive
score -> certificate (explanation + robustness radius) -> campaign stitching."""

from __future__ import annotations

import heapq
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from src.core.config import (DEFAULT_BENIGN_LAMBDA, DEFAULT_MATCH_THRESHOLD, DEFAULT_MAX_INDIVIDUALIZATIONS,
                             DEFAULT_NOVELTY_ALPHA, DEFAULT_TEMPORAL_WINDOW_SECONDS, HISTORY_MAX_EMBEDDINGS,
                             HISTORY_TOP_K)
from src.core.models import EventRecord, TemporalGraph
from src.graph.builder import GraphIndex, build_temporal_graph, infer_roles, windows
from src.matching.matcher import PatternMatcher
from src.matching.pattern import Pattern
from src.matching.templates import template_library
from src.scoring.campaign import Campaign, stitch_campaigns
from src.scoring.contrastive import BenignProfile, ContrastiveScorer, Detection, actors
from src.scoring.history import AccessHistory


@dataclass
class WindowReport:
    start: float
    end: float
    detections: List[Detection]                 # best detection per attack template (top-k for history-
                                                # contrasted templates), highest first
    threshold: float
    graph: TemporalGraph = None
    index: GraphIndex = None

    @property
    def score(self) -> float:
        return max((d.score.contrastive_score for d in self.detections), default=0.0)

    @property
    def alerts(self) -> List[Detection]:
        return [d for d in self.detections if d.score.contrastive_score >= self.threshold]

    def node_scores(self) -> Dict[str, float]:
        out: Dict[str, float] = {}
        for d in self.detections:
            for v in d.nodes:
                out[v] = max(out.get(v, 0.0), d.score.contrastive_score)
        return out


class RefineMatch:
    def __init__(self, known_roles: Optional[Dict[str, str]] = None, library: Optional[Dict[str, Pattern]] = None,
                 threshold: float = DEFAULT_MATCH_THRESHOLD, lam: float = DEFAULT_BENIGN_LAMBDA,
                 alpha: float = DEFAULT_NOVELTY_ALPHA, use_benign: bool = True, use_temporal: bool = True,
                 max_individualizations: int = DEFAULT_MAX_INDIVIDUALIZATIONS, use_novelty: bool = True,
                 default_role: str = "workstation", use_history: bool = True):
        self.known_roles = known_roles or {}
        self.default_role = default_role
        self.library = library or template_library()
        self.threshold = threshold
        self.use_temporal = use_temporal
        self.max_ind = max_individualizations
        self.use_novelty = use_novelty
        self.profile = BenignProfile()
        self.history = AccessHistory() if use_history else None
        self.history_prune = True     # alert-preserving pruning of history-explained logons (tests turn it off)
        self.scorer = ContrastiveScorer(self.library, self.profile if use_novelty else None, lam=lam,
                                        alpha=alpha if use_novelty else 1.0, use_benign=use_benign,
                                        history=self.history)

    @property
    def attack_patterns(self) -> List[Pattern]:
        return [p for p in self.library.values() if p.kind == "attack"]

    def roles_for(self, events: List[EventRecord]) -> Dict[str, str]:
        return infer_roles(events, known=self.known_roles, default_role=self.default_role)

    def fit_baseline(self, benign_windows: List[List[EventRecord]]) -> "RefineMatch":
        """Learn colour frequencies from historical traffic (no attack labels needed)."""
        for evs in benign_windows:
            tg = build_temporal_graph(evs, self.roles_for(evs))
            roles = {n: d["role"] for n, d in tg.graph.nodes(data=True)}
            self.profile.add(self.profile.window_colors(tg, roles))
            if self.history is not None:
                self.history.update(evs)
        return self

    def observe(self, events: List[EventRecord]) -> "RefineMatch":
        """Add an analysed window to the benign access history (unsupervised online update: no labels
        are read; call it after ``analyze_window``, so a window never explains itself)."""
        if self.history is not None:
            self.history.update(events)
        return self

    def _history_events(self, events: List[EventRecord], p: Pattern, h_cache: dict) -> List[EventRecord]:
        """Events that can still take part in an alerting embedding of ``p``.

        An embedding using a logon whose history explanation is h, on a pattern edge of weight w,
        has benign similarity >= w * h / W (W = total weight), hence contrast <= 1 - lam * w * h / W.
        Logons with lam * w_min * h / W > 1 - threshold therefore cannot be part of any alert and are
        dropped (alert-preserving pruning: it never removes a detection at or above the threshold)."""
        used = set().union(*(e.types for e in p.edges))
        used |= {et for spec in p.nodes.values() for et in spec.min_out_distinct}
        H, lam, W = self.history, self.scorer.lam, p.total_weight
        wmin = {t: min(e.weight for e in p.edges if t in e.types) for t in set().union(*(e.types for e in p.edges))}
        out = []
        for e in events:
            if e.event_type not in used:
                continue
            if e.event_type in H.types and e.event_type in wmin and lam > 0:
                k = (e.source, e.destination, e.event_type)
                h = h_cache.get(k)
                if h is None:
                    h = h_cache[k] = H.explanation(e.source, e.destination, e.event_type)
                if self.history_prune and lam * wmin[e.event_type] * h / W > 1 - self.threshold:
                    continue
            out.append(e)
        return out

    def _history_detections(self, events, p: Pattern, roles, start, end, levels, cache, h_cache,
                            full_matcher: PatternMatcher) -> List[Detection]:
        """Top-``HISTORY_TOP_K`` detections of a history-contrasted pattern, each attributed to its own hosts.

        Seeded search: every logon that survives pruning seeds the pattern's heaviest history-typed edge
        (its hosts are pinned), most unexplained first, and the best embedding through each seed is
        scored. A seed with explanation h bounds every embedding through it by 1 - lam * w * h / W, and
        seeds are visited in increasing h, so the search stops as soon as the current k-th best score
        reaches that bound: no later seed can enter the top k. (The matcher compresses symmetric
        candidates into representatives, so enumerating embeddings directly would skip logons.)"""
        sub = self._history_events(events, p, h_cache)
        if not sub:
            return []
        H, lam, W = self.history, self.scorer.lam, p.total_weight
        seed = max((e for e in p.edges if e.types & H.types), key=lambda e: (e.weight, -e.order))
        hm = PatternMatcher(GraphIndex(build_temporal_graph(sub, roles, start, end)),
                            max_individualizations=self.max_ind, use_temporal=self.use_temporal,
                            max_embeddings=HISTORY_MAX_EMBEDDINGS)

        def h(k):
            x = h_cache.get(k)
            if x is None:
                x = h_cache[k] = H.explanation(*k)
            return x
        pairs = sorted({(e.source, e.destination, e.event_type) for e in sub if e.event_type in seed.types},
                       key=lambda k: (h(k), k))
        found: Dict[frozenset, Detection] = {}
        top: List[float] = []                      # min-heap of the k best scores so far
        for k in pairs:
            if len(top) >= HISTORY_TOP_K and top[0] >= 1 - lam * seed.weight * h(k) / W:
                break
            d = self.scorer.score_pattern(hm, p, levels, cache, benign_matcher=full_matcher,
                                          restrict={seed.src: {k[0]}, seed.dst: {k[1]}})
            if d is None or d.score.contrastive_score <= 0:
                continue
            key = frozenset((ev.source, ev.destination, ev.event_type) for ev in d.embedding.evidence)
            if key in found:
                continue                           # same evidence reached from another seed
            d.related_nodes = actors(d.embedding)
            found[key] = d
            heapq.heappush(top, d.score.contrastive_score)
            if len(top) > HISTORY_TOP_K:
                heapq.heappop(top)
        return sorted(found.values(), key=lambda d: -d.score.contrastive_score)[:HISTORY_TOP_K]

    def analyze_window(self, events: List[EventRecord], start: Optional[float] = None,
                       end: Optional[float] = None, patterns: Optional[List[Pattern]] = None) -> WindowReport:
        roles = self.roles_for(events)
        tg = build_temporal_graph(events, roles, start, end)
        ix = GraphIndex(tg)
        matcher = PatternMatcher(ix, max_individualizations=self.max_ind, use_temporal=self.use_temporal)
        levels = self.profile.window_colors(tg, ix.roles) if (self.use_novelty and self.profile.n_windows) else None
        cache: dict = {}
        h_cache: dict = {}
        dets = []
        history_on = self.history is not None and self.history.active
        for p in patterns or self.attack_patterns:
            if p.history == "required" and not history_on:
                continue                     # meaningless without a learned history
            if p.history != "none" and history_on:
                dets.extend(self._history_detections(events, p, roles, start, end, levels, cache, h_cache, matcher))
                continue
            d = self.scorer.score_pattern(matcher, p, levels, cache)
            if d is not None:
                dets.append(d)
        dets.sort(key=lambda d: -d.score.contrastive_score)
        s = start if start is not None else (events[0].ts if events else 0.0)
        e = end if end is not None else (events[-1].ts if events else 0.0)
        return WindowReport(s, e, dets, self.threshold, tg, ix)

    def analyze_stream(self, events: List[EventRecord], size: float = DEFAULT_TEMPORAL_WINDOW_SECONDS,
                       step: Optional[float] = None) -> List[WindowReport]:
        return [self.analyze_window(evs, s, e) for s, e, evs in windows(events, size, step)]

    def campaigns(self, reports: List[WindowReport], min_score: float = 0.3) -> List[Campaign]:
        roles: Dict[str, str] = dict(self.known_roles)
        for r in reports:
            roles.update(r.index.roles)
        return stitch_campaigns([(r.start, r.detections) for r in reports], roles, min_score=min_score)
