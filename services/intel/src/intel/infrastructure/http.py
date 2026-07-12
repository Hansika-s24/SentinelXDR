"""HTTP resilience primitives shared by every provider source.

Two concerns live here, deliberately separated from the sources so each source
stays a thin "build request / parse response" adapter:

* :class:`RateLimiter` — a minimum-interval throttle per provider, because the
  free tiers we target (VirusTotal 4/min, AbuseIPDB, etc.) will 429 us
  otherwise.
* :func:`request_with_retry` — exponential backoff on transient failures
  (429 + 5xx + network errors). Retrying a 404 or a 401 is pointless, so those
  fall straight through to the caller.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass

import httpx

# Statuses worth retrying: rate-limited or server-side transient failures.
_RETRYABLE_STATUS = {429, 500, 502, 503, 504}


class RateLimiter:
    """Serialises calls so consecutive requests are at least ``min_interval``
    apart. Async-safe via an internal lock; a no-op when interval is 0."""

    def __init__(self, min_interval: float) -> None:
        self._min_interval = min_interval
        self._lock = asyncio.Lock()
        self._last = 0.0

    async def acquire(self) -> None:
        if self._min_interval <= 0:
            return
        async with self._lock:
            wait = self._min_interval - (time.monotonic() - self._last)
            if wait > 0:
                await asyncio.sleep(wait)
            self._last = time.monotonic()


@dataclass(slots=True)
class RetryPolicy:
    attempts: int = 3
    base_delay: float = 0.5


class TransientHTTPError(Exception):
    """Raised internally to trigger a retry; never escapes ``request_with_retry``."""


async def request_with_retry(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    policy: RetryPolicy,
    **kwargs: object,
) -> httpx.Response:
    """Issue an HTTP request, retrying transient failures with backoff.

    Returns the final :class:`httpx.Response` (which may still be a 4xx the
    source chooses to interpret, e.g. VT's 404 == "not seen"). Raises the last
    exception only if every attempt hit a network/transient error.
    """
    last_exc: Exception | None = None
    for attempt in range(1, policy.attempts + 1):
        try:
            response = await client.request(method, url, **kwargs)  # type: ignore[arg-type]
        except (httpx.TransportError, httpx.TimeoutException) as exc:
            last_exc = exc
        else:
            if response.status_code not in _RETRYABLE_STATUS:
                return response
            last_exc = TransientHTTPError(f"{url} -> {response.status_code}")
        if attempt < policy.attempts:
            # Exponential backoff: base * 2^(attempt-1). Kept short in tests via
            # a base_delay of 0 so the suite doesn't actually sleep.
            await asyncio.sleep(policy.base_delay * (2 ** (attempt - 1)))
    assert last_exc is not None
    raise last_exc
