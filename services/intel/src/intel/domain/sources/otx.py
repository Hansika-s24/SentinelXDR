"""AlienVault OTX source (IP, domain, hash).

OTX is community pulse data: an indicator appearing in many "pulses" (curated
threat reports) is a soft signal of maliciousness. We scale the pulse count into
a score and use SUSPICIOUS rather than MALICIOUS, since pulse membership is
weaker evidence than an engine detection.
"""

from __future__ import annotations

import httpx
from sentinel_core.schema import Disposition, ObservableType, ProviderReport

from ..base import BaseSource

_BASE = "https://otx.alienvault.com/api/v1/indicators"
_SECTION = {
    ObservableType.IP: "IPv4",
    ObservableType.DOMAIN: "domain",
    ObservableType.HASH: "file",
}


class OTXSource(BaseSource):
    name = "otx"
    supported_types = frozenset(
        {ObservableType.IP, ObservableType.DOMAIN, ObservableType.HASH}
    )
    requires_key = True

    def __init__(
        self, client: httpx.AsyncClient, api_key: str = "", **kw: object
    ) -> None:
        super().__init__(client, **kw)  # type: ignore[arg-type]
        self._key = api_key

    @property
    def enabled(self) -> bool:
        return bool(self._key)

    async def _fetch(self, observable: str, otype: ObservableType) -> ProviderReport:
        url = f"{_BASE}/{_SECTION[otype]}/{observable}/general"
        resp = await self._request("GET", url, headers={"X-OTX-API-KEY": self._key})
        if resp.status_code == 404:
            return self._report(Disposition.BENIGN, score=0, raw={"not_found": True})
        resp.raise_for_status()
        body = resp.json()
        pulses = int(body.get("pulse_info", {}).get("count", 0))
        if pulses >= 5:
            disposition, score = Disposition.MALICIOUS, min(60 + pulses, 100)
        elif pulses >= 1:
            disposition, score = Disposition.SUSPICIOUS, min(40 + pulses * 4, 100)
        else:
            disposition, score = Disposition.BENIGN, 0
        return self._report(
            disposition,
            score=score,
            categories=[f"{pulses} OTX pulses"] if pulses else [],
            raw={"pulse_count": pulses},
        )
