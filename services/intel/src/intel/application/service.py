"""Use-case layer: fan out one observable across every capable source, cache
each provider answer, and aggregate into a :class:`Verdict`.

Concurrency: providers are queried with ``asyncio.gather`` so total latency is
the slowest single provider, not the sum. The cache sits *around* each provider
call (not around the whole verdict) so a warm VirusTotal answer is reused even
when a colder provider still needs a live call.
"""

from __future__ import annotations

import asyncio
import logging

from sentinel_core.schema import ObservableType, ProviderReport, Verdict

from ..domain.aggregate import aggregate
from ..domain.base import ThreatIntelSource
from ..infrastructure.cache import IntelCache, cache_key

logger = logging.getLogger(__name__)


class IntelService:
    def __init__(
        self,
        sources: list[ThreatIntelSource],
        cache: IntelCache,
        *,
        cache_ttl: int = 3600,
    ) -> None:
        self._sources = sources
        self._cache = cache
        self._ttl = cache_ttl

    def active_sources(self, otype: ObservableType | None = None) -> list[str]:
        """Names of enabled sources, optionally filtered by capability. Powers
        the /health and /providers endpoints so operators can see what's live."""
        return [
            s.name
            for s in self._sources
            if s.enabled and (otype is None or s.supports(otype))
        ]

    async def enrich(self, observable: str, otype: ObservableType) -> Verdict:
        """Look ``observable`` up across every capable, enabled source."""
        candidates = [s for s in self._sources if s.enabled and s.supports(otype)]
        reports = await asyncio.gather(
            *(self._lookup_cached(s, observable, otype) for s in candidates)
        )
        return aggregate(observable, otype, list(reports))

    async def _lookup_cached(
        self, source: ThreatIntelSource, observable: str, otype: ObservableType
    ) -> ProviderReport:
        key = cache_key(source.name, otype.value, observable)
        cached = await self._cache.get(key)
        if cached is not None:
            return cached
        report = await source.lookup(observable, otype)
        # Only cache real answers, never transient errors — otherwise a blip
        # would be frozen for the whole TTL.
        if report.error is None:
            await self._cache.set(key, report, self._ttl)
        return report
