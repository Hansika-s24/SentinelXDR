"""The ``ThreatIntelSource`` contract and a shared base that makes every source
safe-by-construction.

Each provider is one small subclass declaring *what* it queries and *how* to
parse the answer. The base owns the cross-cutting behaviour — capability check,
enabled/disabled gating, rate limiting, retry, and turning any failure into a
well-formed ``UNKNOWN`` :class:`ProviderReport`. That last point is the whole
graceful-degradation story: a source can never take the pipeline down, it can
only decline to contribute.
"""

from __future__ import annotations

import abc
import logging
from typing import Protocol, runtime_checkable

import httpx
from sentinel_core.schema import Disposition, ObservableType, ProviderReport

from ..infrastructure.http import RateLimiter, RetryPolicy, request_with_retry

logger = logging.getLogger(__name__)


@runtime_checkable
class ThreatIntelSource(Protocol):
    """Structural contract every provider satisfies. The service depends only on
    this — sources are swappable and individually mockable."""

    name: str

    @property
    def enabled(self) -> bool: ...

    def supports(self, otype: ObservableType) -> bool: ...

    async def lookup(self, observable: str, otype: ObservableType) -> ProviderReport: ...


class BaseSource(abc.ABC):
    """Template-method base: subclasses implement :meth:`_fetch`; the base makes
    it robust."""

    #: Human-readable provider id used in reports and cache keys.
    name: str = "base"
    #: Which observable kinds this provider can answer for.
    supported_types: frozenset[ObservableType] = frozenset()
    #: Providers that need no key are always on; key-based ones override
    #: :attr:`enabled` to reflect whether their key was configured.
    requires_key: bool = False

    def __init__(
        self,
        client: httpx.AsyncClient,
        *,
        rate_limiter: RateLimiter | None = None,
        retry: RetryPolicy | None = None,
    ) -> None:
        self._client = client
        self._rate = rate_limiter or RateLimiter(0.0)
        self._retry = retry or RetryPolicy()

    @property
    def enabled(self) -> bool:
        return True

    def supports(self, otype: ObservableType) -> bool:
        return otype in self.supported_types

    async def lookup(self, observable: str, otype: ObservableType) -> ProviderReport:
        """Public entrypoint: gate, throttle, fetch, and never raise."""
        if not self.enabled:
            return self._skip("provider disabled (missing API key)")
        if not self.supports(otype):
            return self._skip(f"{self.name} does not support {otype.value}")
        try:
            await self._rate.acquire()
            return await self._fetch(observable, otype)
        except Exception as exc:  # noqa: BLE001 - resilience boundary by design
            logger.warning("%s lookup failed for %s: %s", self.name, observable, exc)
            return self._skip(f"lookup error: {exc}")

    @abc.abstractmethod
    async def _fetch(self, observable: str, otype: ObservableType) -> ProviderReport:
        """Do the actual HTTP call + parse. May raise; the base catches it."""

    # -- helpers ---------------------------------------------------------

    async def _request(self, method: str, url: str, **kwargs: object) -> httpx.Response:
        """Issue an HTTP request through this source's client with retry/backoff."""
        return await request_with_retry(self._client, method, url, self._retry, **kwargs)

    def _skip(self, reason: str) -> ProviderReport:
        """A well-formed 'no answer' report — the unit of graceful degradation."""
        return ProviderReport(
            provider=self.name, disposition=Disposition.UNKNOWN, error=reason
        )

    def _report(
        self,
        disposition: Disposition,
        *,
        score: int | None = None,
        categories: list[str] | None = None,
        raw: dict | None = None,
    ) -> ProviderReport:
        return ProviderReport(
            provider=self.name,
            disposition=disposition,
            score=score,
            categories=categories or [],
            raw=raw or {},
        )
