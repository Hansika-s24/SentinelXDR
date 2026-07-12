"""VirusTotal v3 source (IP, domain, file hash).

VT returns per-engine ``last_analysis_stats``; we turn the malicious/suspicious
engine counts into a disposition and a 0-100 score. A 404 means "VT has never
seen this indicator", which is genuinely useful negative information, so we map
it to BENIGN rather than an error.
"""

from __future__ import annotations

import httpx
from sentinel_core.schema import Disposition, ObservableType, ProviderReport

from ..base import BaseSource

_BASE = "https://www.virustotal.com/api/v3"
_PATH = {
    ObservableType.IP: "ip_addresses",
    ObservableType.DOMAIN: "domains",
    ObservableType.HASH: "files",
}


class VirusTotalSource(BaseSource):
    name = "virustotal"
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
        url = f"{_BASE}/{_PATH[otype]}/{observable}"
        resp = await self._request("GET", url, headers={"x-apikey": self._key})
        if resp.status_code == 404:
            return self._report(Disposition.BENIGN, score=0, raw={"not_found": True})
        resp.raise_for_status()
        stats = (
            resp.json()
            .get("data", {})
            .get("attributes", {})
            .get("last_analysis_stats", {})
        )
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        total = sum(int(v) for v in stats.values()) or 1
        score = min(int((malicious + suspicious) / total * 100), 100)
        if malicious >= 3:
            disposition = Disposition.MALICIOUS
        elif malicious + suspicious >= 1:
            disposition = Disposition.SUSPICIOUS
        else:
            disposition = Disposition.BENIGN
        return self._report(
            disposition,
            score=score,
            categories=[f"{malicious} engines flagged malicious"] if malicious else [],
            raw={"last_analysis_stats": stats},
        )
