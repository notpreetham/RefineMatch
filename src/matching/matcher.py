r"""Individualization-refinement (IR) temporal pattern matching.

The observed window is large (hundreds of hosts) and a pattern is small, so whole-graph colour
equality is the wrong question; we need *temporal subgraph containment*. RefineMatch uses the
subgraph analogue of colour refinement:

1. **Initial colouring.** Each pattern node p gets a candidate set C(p) of observed hosts whose
   role and local statistics satisfy p's constraints.
2. **Containment refinement.** Repeat to a fixpoint: v stays in C(p) only if, for every pattern
   edge p->q, v has qualifying events (type, count, bytes, periodicity) to some w in C(q), and
   symmetrically for q. Singletons are made mutually exclusive (injectivity). This is (dual)
   simulation refinement -- the containment counterpart of 1-WL.
3. **Individualization.** If ambiguity remains, pick the most constrained pattern node,
   individualise it to each remaining candidate (branch), and refine again. Branching is
   exhaustive up to ``max_individualizations`` levels and ``max_branches`` per level, greedy
   beyond; ``exhaustive`` / ``confidence`` report whether the answer is exact.
4. **Temporal verification.** A complete assignment is checked against the pattern's partial
   order of edges and maximum span (earliest-feasible-time sweep, optimal for chain orders).
5. **Relaxation.** If no complete embedding exists we score the best *partial* one by relaxing
   numeric thresholds and dropping edges, so similarity degrades gracefully (needed for stealthy
   variants and for robustness margins).

Every decision is recorded in ``trace`` so the explanation module can produce a certificate.
"""

from __future__ import annotations

import itertools
from collections import deque
import math
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field, replace
from typing import Dict, FrozenSet, List, Optional, Set, Tuple

from src.core.config import (DEFAULT_MAX_BRANCHES, DEFAULT_MAX_EMBEDDINGS, DEFAULT_MAX_INDIVIDUALIZATIONS,
                             DEFAULT_SEARCH_BUDGET)
from src.core.models import EvidenceEdge, MatchResult
from src.graph.builder import GraphIndex
from src.matching.pattern import EdgeSpec, NodeSpec, Pattern


@dataclass
class Embedding:
    mapping: Dict[str, str]
    evidence: List[EvidenceEdge]
    edge_coverage: float
    temporal_score: float
    relaxation: float = 1.0               # 1.0 = exact constraints, <1 = thresholds relaxed
    kept_edges: Tuple[int, ...] = ()
    alternatives: Dict[str, int] = field(default_factory=dict)  # leaf pattern node -> #interchangeable hosts

    @property
    def score(self) -> float:
        return self.edge_coverage * self.temporal_score * self.relaxation

    def edge_keys(self):
        return {(ev.source, ev.destination, ev.event_type) for ev in self.evidence}


def _cv(times: List[float]) -> float:
    if len(times) < 3:
        return float("inf")
    gaps = [b - a for a, b in zip(times, times[1:])]
    m = sum(gaps) / len(gaps)
    if m <= 0:
        return float("inf")
    var = sum((g - m) ** 2 for g in gaps) / len(gaps)
    return math.sqrt(var) / m


def _longest_chain_in_band(ts: List[float], lo: float, hi: float) -> List[int]:
    """Exact longest subsequence of sorted ``ts`` whose consecutive gaps all lie in [lo, hi].

    Dynamic programme L[k] = 1 + max{L[j] : ts[k]-hi <= ts[j] <= ts[k]-lo}; the admissible j form a
    contiguous window that only moves forward, so a monotone deque gives O(n). Unlike a greedy
    walk, the result can never shrink when events are inserted (any old chain is still feasible)."""
    n = len(ts)
    L, prev = [1] * n, [-1] * n
    dq: deque = deque()            # indices j with decreasing L[j]
    left = right = 0               # window = [left, right)
    best = 0
    for k in range(n):
        while right < k and ts[right] <= ts[k] - lo:
            while dq and L[dq[-1]] <= L[right]:
                dq.pop()
            dq.append(right)
            right += 1
        while left < right and ts[left] < ts[k] - hi:
            left += 1
        while dq and dq[0] < left:
            dq.popleft()
        if dq:
            L[k], prev[k] = L[dq[0]] + 1, dq[0]
        if L[k] > L[best]:
            best = k
    chain, k = [], best
    while k != -1:
        chain.append(k)
        k = prev[k]
    return chain[::-1]


def periodic_chain(times: List[float], tol: float, max_events: int = 400,
                   _period_seed_window: int = 12, max_cands: int = 1500) -> Tuple[List[int], bool]:
    """Indices (into the sorted list) of the longest *periodic subsequence*, and an exhaustive flag.

    A chain is periodic with tolerance ``tol`` if some period P has every consecutive gap in
    [P(1-tol), P(1+tol)]. For a fixed P the longest such chain is computed exactly
    (:func:`_longest_chain_in_band`). The feasible periods of a chain with gaps g_i form the interval
    [max g_i/(1+tol), min g_i/(1-tol)], whose left end is g/(1+tol) for one of its own gaps g -- and
    every chain gap is a pairwise difference ts[j]-ts[i]. Hence trying P = d/(1+tol) for *every*
    pairwise difference d is exact.

    ``exhaustive=True`` iff ``len(times) <= max_events`` and all distinct pairwise differences fit in
    ``max_cands``; the answer is then the true optimum and is monotone under event insertion (which
    the robustness certificate relies on). Otherwise candidate periods are seeded deterministically
    from anchors at the start, middle and end, the result is a lower bound on the optimum, and
    ``exhaustive=False``."""
    ts = sorted(times)
    n = len(ts)
    if n < 2:
        return list(range(n)), True
    cands: Set[float] = set()
    exhaustive = False
    if n <= max_events:
        exhaustive = True
        for i in range(n):
            for j in range(i + 1, n):
                d = ts[j] - ts[i]
                if d > 0:
                    cands.add(d)
                    if len(cands) > max_cands:
                        exhaustive = False
                        break
            if not exhaustive:
                break
    if not exhaustive:
        cands.clear()
        w = max(4, _period_seed_window)
        anchors: Set[int] = set(range(min(w, n))) | set(range(max(0, n - w), n))
        step = max(1, n // 24)
        for base in range(0, n, step):
            anchors.update(range(base, min(n, base + 4)))
        for i in sorted(anchors):
            for j in range(i + 1, min(n, i + max(12, w))):
                d = ts[j] - ts[i]
                if d > 0:
                    cands.add(d)
            if len(cands) >= max_cands:
                break
    best: List[int] = [0]
    eps = 1e-9
    for d in sorted(cands):
        P = d / (1 + tol)
        chain = _longest_chain_in_band(ts, P * (1 - tol) * (1 - eps), d * (1 + eps))
        if len(chain) > len(best):
            best = chain
    return best, exhaustive


class _Stats:
    def __init__(self, budget):
        self.nodes = 0
        self.budget = budget
        self.truncated = 0
        self.branches = 0
        self.individualizations = 0
        self.max_depth = 0
        self.periodic_non_exhaustive = False
        self.leaf_truncated = 0          # leaf-compression representatives chosen from a partial scan


class PatternMatcher:
    def __init__(self, index: GraphIndex, max_individualizations: int = DEFAULT_MAX_INDIVIDUALIZATIONS,
                 max_branches: int = DEFAULT_MAX_BRANCHES, max_embeddings: int = DEFAULT_MAX_EMBEDDINGS,
                 budget: int = DEFAULT_SEARCH_BUDGET, use_temporal: bool = True):
        self.ix = index
        self.max_ind = max_individualizations
        self.max_branches = max_branches
        self.max_emb = max_embeddings
        self.budget = budget
        self.use_temporal = use_temporal
        self._edge_cache: Dict[tuple, Optional[List[Tuple[float, int, str]]]] = {}
        self._edge_exhaustive_cache: Dict[tuple, bool] = {}

    # ---------------------------------------------------------------- constraint checks
    def qualifying_events(self, v: str, w: str, e: EdgeSpec,
                          stats: Optional[_Stats] = None) -> Optional[List[Tuple[float, int, str]]]:
        """Events v->w satisfying edge spec e, or None if the pair does not qualify."""
        key = (v, w, tuple(sorted(e.types)), e.min_count, e.min_bytes, e.periodic, e.max_cv)
        if key in self._edge_cache:
            if not self._edge_exhaustive_cache.get(key, True) and stats is not None:
                stats.periodic_non_exhaustive = True
            return self._edge_cache[key]
        evs = self.ix.events_between(v, w, e.types)
        if e.min_bytes > 0:
            evs = [x for x in evs if x[1] >= e.min_bytes]
        res = None
        exh = True
        if len(evs) >= e.min_count:
            if not e.periodic:
                res = evs
            else:
                chain, exh = periodic_chain([t for t, _, _ in evs], e.max_cv)
                if len(chain) >= e.min_count:
                    srt = sorted(evs)
                    res = [srt[i] for i in chain]
        self._edge_cache[key] = res
        self._edge_exhaustive_cache[key] = exh
        if not exh and stats is not None:
            stats.periodic_non_exhaustive = True
        return res

    def initial_candidates(self, pattern: Pattern, restrict: Optional[Dict[str, Set[str]]] = None) -> Dict[str, Set[str]]:
        C = {}
        for p, spec in pattern.nodes.items():
            pool = restrict.get(p) if restrict and p in restrict else self.ix.nodes
            C[p] = {v for v in pool if v in self.ix.roles and
                    spec.accepts(self.ix.roles[v], lambda et, v=v: self.ix.out_distinct(v, et))}
        return C

    def refine(self, pattern: Pattern, C: Dict[str, Set[str]], trace: Optional[list] = None,
               edges: Optional[List[EdgeSpec]] = None, stats: Optional[_Stats] = None) -> Optional[Dict[str, Set[str]]]:
        edges = pattern.edges if edges is None else edges
        C = {p: set(s) for p, s in C.items()}
        changed, it = True, 0
        while changed:
            changed, it = False, it + 1
            for e in edges:
                cq = C[e.dst]
                newp = set()
                for v in C[e.src]:
                    for w in self.ix.out_neighbors(v, e.types) & cq:
                        if w != v and self.qualifying_events(v, w, e, stats=stats) is not None:
                            newp.add(v)
                            break
                if len(newp) < len(C[e.src]):
                    if trace is not None:
                        trace.append({"iter": it, "node": e.src, "edge": f"{e.src}->{e.dst}", "types": sorted(e.types),
                                      "before": len(C[e.src]), "after": len(newp)})
                    C[e.src], changed = newp, True
                cp = C[e.src]
                newq = set()
                for w in C[e.dst]:
                    for v in self.ix.in_neighbors(w, e.types) & cp:
                        if w != v and self.qualifying_events(v, w, e, stats=stats) is not None:
                            newq.add(w)
                            break
                if len(newq) < len(C[e.dst]):
                    if trace is not None:
                        trace.append({"iter": it, "node": e.dst, "edge": f"{e.src}->{e.dst}", "types": sorted(e.types),
                                      "before": len(C[e.dst]), "after": len(newq)})
                    C[e.dst], changed = newq, True
            # injectivity on singletons
            singles = {p: next(iter(s)) for p, s in C.items() if len(s) == 1}
            for p, s in C.items():
                for q, v in singles.items():
                    if q != p and v in s and len(s) > 1:
                        s.discard(v)
                        changed = True
            if any(len(s) == 0 for s in C.values()):
                return None
            if len(set(singles.values())) < len(singles):
                return None
        return C

    # ---------------------------------------------------------------- temporal verification
    def verify_temporal(self, pattern: Pattern, mapping: Dict[str, str], edges_idx: List[int],
                        stats: Optional[_Stats] = None):
        """Choose one event per pattern edge respecting order and span. Returns (score, evidence)."""
        edges = [(i, pattern.edges[i]) for i in edges_idx]
        lists = {i: self.qualifying_events(mapping[e.src], mapping[e.dst], e, stats=stats) for i, e in edges}
        if any(v is None for v in lists.values()):
            return 0.0, []
        total_w = sum(e.weight for _, e in edges) or 1.0
        if not self.use_temporal:
            ev = [EvidenceEdge(e.src, e.dst, mapping[e.src], mapping[e.dst], lists[i][0][2], lists[i][0][0], e.order)
                  for i, e in edges]
            return 1.0, ev
        groups: Dict[int, List[Tuple[int, EdgeSpec]]] = {}
        for i, e in edges:
            groups.setdefault(e.order, []).append((i, e))
        orders = sorted(groups)
        first = groups[orders[0]]
        starts = sorted({t for i, _ in first for t, _, _ in lists[i]})
        best = (-1.0, float("inf"), [])
        for s in starts:
            prev, inclusive = s, True   # first order group may start exactly at s
            sat_w, ev, t_first = 0.0, [], None
            for o in orders:
                gmax = prev
                for i, e in groups[o]:
                    times = [x[0] for x in lists[i]]
                    j = bisect_left(times, prev) if inclusive else bisect_right(times, prev)
                    if j >= len(times):
                        continue
                    t, _b, et = lists[i][j]
                    if t_first is not None and t - t_first > pattern.max_span:
                        continue
                    t_first = t if t_first is None else t_first
                    gmax = max(gmax, t)
                    sat_w += e.weight
                    ev.append(EvidenceEdge(e.src, e.dst, mapping[e.src], mapping[e.dst], et, t, e.order))
                prev, inclusive = gmax, False
            span = (max(x.timestamp for x in ev) - min(x.timestamp for x in ev)) if ev else float("inf")
            if sat_w > best[0] + 1e-12 or (abs(sat_w - best[0]) < 1e-12 and span < best[1]):
                best = (sat_w, span, ev)
            if sat_w >= total_w - 1e-12:
                break
        return best[0] / total_w, best[2]

    # ---------------------------------------------------------------- IR search
    def _search(self, pattern, C, edges, edges_idx, depth, stats, found: List[Embedding], seen: Set[FrozenSet],
                trace, coverage, relax):
        stats.nodes += 1
        if stats.nodes > stats.budget:
            stats.truncated += 1
            return
        C = self.refine(pattern, C, trace if depth == 0 else None, edges, stats=stats)
        if C is None:
            return
        open_nodes = [p for p, s in C.items() if len(s) > 1]
        if not open_nodes:
            mapping = {p: next(iter(s)) for p, s in C.items()}
            key = frozenset(mapping.items())
            if key in seen:
                return
            seen.add(key)
            ts, ev = self.verify_temporal(pattern, mapping, edges_idx, stats=stats)
            found.append(Embedding(mapping, ev, coverage, ts, relax, tuple(edges_idx)))
            return
        deg = {p: sum(1 for e in edges if p in (e.src, e.dst)) for p in C}
        # Leaf compression: if every open node is a pattern leaf hanging off an already-fixed node, its
        # candidates are interchangeable (e.g. the targets of a scan). Emit ONE representative embedding
        # and record how many alternatives exist instead of enumerating them -- this keeps fan-out
        # patterns from flooding the embedding budget and feeds the deletion certificate.
        nbr = {p: {e.dst if e.src == p else e.src for e in edges if p in (e.src, e.dst)} for p in C}
        if all(deg[p] == 1 and all(len(C[q]) == 1 for q in nbr[p]) for p in open_nodes):
            mapping = {p: next(iter(s)) for p, s in C.items() if len(s) == 1}
            for p in sorted(open_nodes):  # provisional injective choice for every leaf
                free = sorted(C[p] - set(mapping.values()))
                if not free:
                    return
                mapping[p] = free[0]
            alts = {}
            for p in sorted(open_nodes):
                taken = {v for q, v in mapping.items() if q != p}
                cands = sorted(C[p] - taken)
                best_v, best_s = mapping[p], -1.0
                for v in cands[: self.max_branches]:
                    mapping[p] = v
                    sc, _ = self.verify_temporal(pattern, mapping, edges_idx, stats=stats)
                    if sc > best_s:
                        best_v, best_s = v, sc
                    if sc >= 1.0:
                        break
                if len(cands) > self.max_branches and best_s < 1.0:
                    # the representative was picked from a partial scan: another alternative might
                    # have scored higher, so the result is a lower bound, not exact
                    stats.leaf_truncated += 1
                mapping[p] = best_v
                alts[p] = len(cands)
            key = frozenset(mapping.items())
            if key in seen:
                return
            seen.add(key)
            ts, ev = self.verify_temporal(pattern, mapping, edges_idx, stats=stats)
            found.append(Embedding(mapping, ev, coverage, ts, relax, tuple(edges_idx), alts))
            return
        # individualise the most constrained node (smallest candidate set, then highest pattern degree)
        p = min(open_nodes, key=lambda x: (len(C[x]), -deg[x], x))
        cands = sorted(C[p])
        stats.branches += len(cands)
        stats.individualizations += 1
        stats.max_depth = max(stats.max_depth, depth + 1)
        if depth >= self.max_ind:
            limit = 1
        else:
            limit = self.max_branches
        if len(cands) > limit:
            stats.truncated += len(cands) - limit
        if trace is not None and depth < 2:
            trace.append({"individualize": p, "depth": depth + 1, "candidates": len(cands), "explored": min(limit, len(cands))})
        for v in cands[:limit]:
            if len(found) >= self.max_emb * 4:
                stats.truncated += 1
                return
            C2 = {q: (set(s) - {v}) if q != p else {v} for q, s in C.items()}
            self._search(pattern, C2, edges, edges_idx, depth + 1, stats, found, seen, trace, coverage, relax)

    MAX_RELAXATIONS = 40

    @staticmethod
    def relaxation_variants(pattern: Pattern, with_truncation: bool = False):
        """(edge indices, threshold factor) of every relaxation tried by :meth:`match`, exact first.

        Edge subsets (largest first, down to half the edges) are capped at ``MAX_RELAXATIONS``; with
        ``with_truncation=True`` also returns how many subsets were dropped (0 for every built-in
        template, which have at most two edges)."""
        all_idx = list(range(len(pattern.edges)))
        out = [(all_idx, 1.0), (all_idx, 0.75), (all_idx, 0.5)]
        n = len(pattern.edges)
        subsets = []
        for k in range(n - 1, max(0, (n + 1) // 2) - 1, -1):
            if k == 0:
                break
            subsets += list(itertools.combinations(all_idx, k))
        cap = PatternMatcher.MAX_RELAXATIONS
        out += [(list(sset), 1.0) for sset in subsets[:cap]]
        return (out, max(0, len(subsets) - cap)) if with_truncation else out

    @staticmethod
    def subpattern(pattern: Pattern, edges_idx, relax: float) -> Pattern:
        sub_edges = [pattern.edges[i] for i in edges_idx]
        if relax < 1.0:
            sub_edges = [replace(e, min_count=max(1, int(math.ceil(e.min_count * relax))),
                                 min_bytes=int(e.min_bytes * relax),
                                 max_cv=e.max_cv / relax if e.periodic else e.max_cv) for e in sub_edges]
        nodes_used = {x for e in sub_edges for x in (e.src, e.dst)}
        sub_nodes = {}
        for n in nodes_used:
            spec = pattern.nodes[n]
            if relax < 1.0:
                spec = replace(spec, min_out_distinct={k: max(1, int(math.ceil(v * relax)))
                                                       for k, v in spec.min_out_distinct.items()})
            sub_nodes[n] = spec
        return replace(pattern, nodes=sub_nodes, edges=sub_edges)

    def match_variant(self, pattern: Pattern, edges_idx, relax: float):
        """Embeddings of one relaxation variant (used by the robustness certificate)."""
        stats = _Stats(self.budget)
        found = self._run(pattern, list(edges_idx), relax, None, None, stats)
        return (self.subpattern(pattern, edges_idx, relax), found,
                not self._incomplete(stats, False, 0))

    @staticmethod
    def _incomplete(stats: "_Stats", emb_truncated: bool, relax_dropped: int) -> List[str]:
        r = []
        if stats.truncated:
            r.append(f"IR search pruned {stats.truncated} branch(es) (budget/branching/depth limits)")
        if stats.leaf_truncated:
            r.append(f"{stats.leaf_truncated} leaf representative(s) chosen from a partial candidate scan")
        if stats.periodic_non_exhaustive:
            r.append("periodicity search used bounded period seeding")
        if emb_truncated:
            r.append("embedding list capped after deduplication")
        if relax_dropped:
            r.append(f"{relax_dropped} edge-subset relaxation variant(s) not tried")
        return r

    def _run(self, pattern, edges_idx, relax, restrict, trace, stats):
        sub = self.subpattern(pattern, edges_idx, relax)
        sub_edges = sub.edges
        C = self.initial_candidates(sub, restrict)
        if trace is not None:
            trace.append({"initial": {p: len(s) for p, s in C.items()}, "relaxation": relax,
                          "edges": [f"{e.src}->{e.dst}" for e in sub_edges]})
        found: List[Embedding] = []
        coverage = sum(e.weight for e in sub_edges) / pattern.total_weight
        # remap evidence/edge indices to the full pattern
        local_idx = list(range(len(sub_edges)))
        self._search(sub, C, sub_edges, local_idx, 0, stats, found, set(), trace, coverage, relax)
        for emb in found:
            emb.kept_edges = tuple(edges_idx)
        return found

    def match(self, pattern: Pattern, restrict: Optional[Dict[str, Set[str]]] = None,
              relax: bool = True, with_trace: bool = True) -> MatchResult:
        trace: Optional[list] = [] if with_trace else None
        stats = _Stats(self.budget)
        all_idx = list(range(len(pattern.edges)))
        found = self._run(pattern, all_idx, 1.0, restrict, trace, stats)
        relax_dropped = 0
        if relax:
            variants, relax_dropped = self.relaxation_variants(pattern, with_truncation=True)
            # Threshold relaxation on the full edge set, then edge-subset relaxation. Always run: an
            # exact embedding elsewhere (e.g. a sanctioned look-alike) must not hide a partial match of
            # the real attack -- the contrastive scorer and the deletion certificate both rely on it.
            for idx, f in variants[1:]:
                found += self._run(pattern, idx, f, restrict, None, stats)
        # rank & deduplicate by mapping
        found.sort(key=lambda e: (-e.score, sorted(e.mapping.items())))
        uniq, seen = [], set()
        for f in found:
            k = frozenset(f.mapping.items())
            if k in seen:
                continue
            seen.add(k)
            uniq.append(f)
        # Truncate to max_emb *after* deduplication.  If we discard any unique embedding the
        # search result is no longer exhaustive: downstream robustness certificates must not
        # claim they have enumerated all embeddings.
        emb_truncated = len(uniq) > self.max_emb
        uniq = uniq[: self.max_emb]
        reasons = self._incomplete(stats, emb_truncated, relax_dropped)
        exhaustive = not reasons
        if exhaustive:
            confidence = 1.0
        elif stats.truncated:
            confidence = max(0.1, 1.0 - stats.truncated / max(1, stats.branches + stats.truncated))
        else:
            # the search tree was fully explored but some reported quantity is a bound; this is a
            # coarse heuristic, not a probability -- callers should rely on ``exhaustive``/reasons
            confidence = 0.9
        if not uniq:
            return MatchResult(similarity=0.0, node_mapping={}, matched_nodes=[], unmatched_observed_nodes=[],
                               unmatched_reference_nodes=sorted(pattern.nodes), individualization_count=stats.individualizations,
                               confidence=confidence, pattern_name=pattern.name, exhaustive=exhaustive, incomplete_reasons=reasons,
                               trace=trace or [])
        best = uniq[0]
        others = sorted({v for e in uniq[1:] for v in e.mapping.values()} - set(best.mapping.values()))
        return MatchResult(similarity=best.score, node_mapping=dict(best.mapping), matched_nodes=sorted(set(best.mapping.values())),
                           unmatched_observed_nodes=others,
                           unmatched_reference_nodes=sorted(set(pattern.nodes) - set(best.mapping)),
                           individualization_count=stats.individualizations, confidence=confidence,
                           pattern_name=pattern.name, evidence=best.evidence, edge_coverage=best.edge_coverage,
                           temporal_score=best.temporal_score, exhaustive=exhaustive, incomplete_reasons=reasons,
                           embeddings=uniq,
                           trace=trace or [])


def match_pattern(index: GraphIndex, pattern: Pattern, **kw) -> MatchResult:
    return PatternMatcher(index, **{k: v for k, v in kw.items() if k in
                                    ("max_individualizations", "max_branches", "max_embeddings", "budget", "use_temporal")}
                          ).match(pattern, **{k: v for k, v in kw.items() if k in ("restrict", "relax", "with_trace")})
