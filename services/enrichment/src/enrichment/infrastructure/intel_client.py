"""Client to the intel service, behind a Protocol so the enrichment use case is
testable without a running intel service (or any network)."""

from __future__ import annotations

import logging
from typing import Protocol

import httpx
from sentinel_core.schema import Disposition, ObservableType, Verdict

logger = logging.getLogger(__name__)

_ENDPOINT = {
    ObservableType.IP: ("/api/v1/enrich/ip", "ip"),
    ObservableType.HASH: ("/api/v1/enrich/hash", "hash"),
    ObservableType.DOMAIN: ("/api/v1/enrich/domain", "domain"),
    ObservableType.CVE: ("/api/v1/enrich/cve", "cve"),
}


class IntelClient(Protocol):
    async def enrich(self, observable: str, otype: ObservableType) -> Verdict: ...


class HttpIntelClient:
    """Talks to the intel service over HTTP. A failed call degrades to an
    UNKNOWN verdict so intel being down slows enrichment, never breaks it."""

    def __init__(self, base_url: str, client: httpx.AsyncClient) -> None:
        self._base = base_url.rstrip("/")
        self._client = client

    async def enrich(self, observable: str, otype: ObservableType) -> Verdict:
        path, param = _ENDPOINT[otype]
        try:
            resp = await self._client.get(
                f"{self._base}{path}", params={param: observable}
            )
            resp.raise_for_status()
            return Verdict.model_validate(resp.json())
        except Exception as exc:  # noqa: BLE001 - resilience boundary
            logger.warning("intel lookup failed for %s: %s", observable, exc)
            return Verdict(
                observable=observable, type=otype, disposition=Disposition.UNKNOWN
            )


class StaticIntelClient:
    """In-memory client for tests/demos. Returns pre-seeded verdicts and an
    UNKNOWN verdict for anything unseen."""

    def __init__(self, verdicts: dict[str, Verdict] | None = None) -> None:
        self._verdicts = verdicts or {}

    def seed(self, verdict: Verdict) -> None:
        self._verdicts[verdict.observable.lower()] = verdict

    async def enrich(self, observable: str, otype: ObservableType) -> Verdict:
        return self._verdicts.get(
            observable.lower(),
            Verdict(observable=observable, type=otype, disposition=Disposition.UNKNOWN),
        )
