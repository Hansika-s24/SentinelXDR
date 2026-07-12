"""AbuseIPDB source (IP only).

Returns an ``abuseConfidenceScore`` (0-100) which maps almost directly onto our
score. We treat >=50 as malicious and >=25 as suspicious — AbuseIPDB's own
guidance for "likely" vs "possibly" abusive.
"""

from __future__ import annotations

import httpx
from sentinel_core.schema import Disposition, ObservableType, ProviderReport

from ..base import BaseSource

_URL = "https://api.abuseipdb.com/api/v2/check"


class AbuseIPDBSource(BaseSource):
    name = "abuseipdb"
    supported_types = frozenset({ObservableType.IP})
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
        resp = await self._request(
            "GET",
            _URL,
            headers={"Key": self._key, "Accept": "application/json"},
            params={"ipAddress": observable, "maxAgeInDays": 90},
        )
        resp.raise_for_status()
        data = resp.json().get("data", {})
        confidence = int(data.get("abuseConfidenceScore", 0))
        if confidence >= 50:
            disposition = Disposition.MALICIOUS
        elif confidence >= 25:
            disposition = Disposition.SUSPICIOUS
        else:
            disposition = Disposition.BENIGN
        categories = []
        if data.get("totalReports"):
            categories.append(f"{data['totalReports']} abuse reports")
        return self._report(
            disposition,
            score=confidence,
            categories=categories,
            raw={
                "abuseConfidenceScore": confidence,
                "countryCode": data.get("countryCode"),
            },
        )
