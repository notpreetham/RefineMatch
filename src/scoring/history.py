"""Benign access history: which logons the network has already seen, learned without labels.

On enterprise authentication data a lateral-movement *shape* (A logs on to B, B logs on to C) occurs
by chance thousands of times an hour, so role-based benign templates alone cannot separate attacks
from routine administration when no asset inventory exists. The access history provides the missing
benign contrast: a logon that the network has made before is explained by history, and a new logon
into a host that many distinct clients already use (a shared server) is mostly explained too.

    explanation(u -> v) = 1                                   if (u, v) was observed before
                        = log(1 + clients(v)) / log(1 + C)    otherwise

where clients(v) is the number of distinct historical sources that logged on to v and C is the
largest such number in the history. The value is label-free and has no tuned constant. It enters the
contrastive score as a benign similarity (see ``ContrastiveScorer.benign_search``), so the certificate
and the robustness bounds use it consistently. History describes the past: deleting or inserting
events in the current window cannot change it, which is why the robustness model treats it as fixed.
"""

from __future__ import annotations

import math
from collections import defaultdict
from typing import Dict, Iterable, Set, Tuple

from src.core.models import EventRecord

HISTORY_EVENT_TYPES = ("auth_remote",)


class AccessHistory:
    def __init__(self, types: Iterable[str] = HISTORY_EVENT_TYPES):
        self.types: Set[str] = set(types)
        self.edges: Set[Tuple[str, str]] = set()
        self.clients: Dict[str, Set[str]] = defaultdict(set)
        self.max_clients = 0
        self.n_updates = 0

    @property
    def active(self) -> bool:
        return bool(self.edges)

    def update(self, events: Iterable[EventRecord]) -> "AccessHistory":
        for e in events:
            if e.event_type not in self.types or e.source == e.destination:
                continue
            k = (e.source, e.destination)
            if k in self.edges:
                continue
            self.edges.add(k)
            c = self.clients[e.destination]
            c.add(e.source)
            if len(c) > self.max_clients:
                self.max_clients = len(c)
        self.n_updates += 1
        return self

    def seen(self, src: str, dst: str) -> bool:
        return (src, dst) in self.edges

    def n_clients(self, dst: str) -> int:
        c = self.clients.get(dst)
        return len(c) if c else 0

    def explanation(self, src: str, dst: str, event_type: str = "auth_remote") -> float:
        """How much benign history explains one logon, in [0, 1] (0 = entirely new and unexplained)."""
        if not self.edges or event_type not in self.types:
            return 0.0
        if (src, dst) in self.edges:
            return 1.0
        if self.max_clients <= 0:
            return 0.0
        return math.log1p(self.n_clients(dst)) / math.log1p(self.max_clients)

    def summary(self) -> dict:
        return {"edges": len(self.edges), "destinations": len(self.clients), "max_clients": self.max_clients,
                "updates": self.n_updates, "types": sorted(self.types)}
