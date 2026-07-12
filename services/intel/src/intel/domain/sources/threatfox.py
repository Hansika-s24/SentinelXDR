"""ThreatFox (abuse.ch) source (IP, domain, hash, URL).

ThreatFox is a curated IOC database: a hit means the indicator is a *known* IOC
tied to a malware family, so a match is strong MALICIOUS evidence. abuse.ch now
gates the API behind an Auth-Key header, so this source disables itself without
one. The API is a single POST endpoint with a JSON ``query`` body.
"""

from __future__ import annotations

import httpx
from sentinel_core.schema import Disposition, ObservableType, ProviderReport

from ..base import BaseSource

_URL = "https://threatfox-api.abuse.ch/api/v1/"


class ThreatFoxSource(BaseSource):
    name = "threatfox"
    supported_types = frozenset(
        {
            ObservableType.IP,
            ObservableType.DOMAIN,
            ObservableType.HASH,
            ObservableType.URL,
        }
    )
    requires_key = True

    def __init__(
        self, client: httpx.AsyncClient, auth_key: str = "", **kw: object
    ) -> None:
        super().__init__(client, **kw)  # type: ignore[arg-type]
        self._key = auth_key

    @property
    def enabled(self) -> bool:
        return bool(self._key)

    async def _fetch(self, observable: str, otype: ObservableType) -> ProviderReport:
        resp = await self._request(
            "POST",
            _URL,
            headers={"Auth-Key": self._key},
            json={"query": "search_ioc", "search_term": observable},
        )
        resp.raise_for_status()
        body = resp.json()
        if body.get("query_status") != "ok" or not body.get("data"):
            # "no_result" is ThreatFox's normal negative — not an error.
            return self._report(
                Disposition.BENIGN,
                score=0,
                raw={"query_status": body.get("query_status")},
            )
        entries = body["data"]
        families = sorted(
            {e.get("malware_printable") for e in entries if e.get("malware_printable")}
        )
        return self._report(
            Disposition.MALICIOUS,
            score=90,
            categories=[f"known IOC: {f}" for f in families] or ["known IOC"],
            raw={"match_count": len(entries), "malware": families},
        )
