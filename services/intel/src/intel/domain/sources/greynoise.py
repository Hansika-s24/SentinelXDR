"""GreyNoise Community source (IP only).

GreyNoise tells you whether an IP is "internet background noise" (mass scanners)
and gives a ``classification`` of malicious/benign/unknown. The Community
endpoint works without a key at a low rate; a key just raises limits, so this
source stays enabled either way.
"""

from __future__ import annotations

import httpx
from sentinel_core.schema import Disposition, ObservableType, ProviderReport

from ..base import BaseSource

_URL = "https://api.greynoise.io/v3/community/{ip}"

_CLASSIFICATION = {
    "malicious": Disposition.MALICIOUS,
    "benign": Disposition.BENIGN,
    "unknown": Disposition.UNKNOWN,
}


class GreyNoiseSource(BaseSource):
    name = "greynoise"
    supported_types = frozenset({ObservableType.IP})
    requires_key = False  # community endpoint is keyless

    def __init__(
        self, client: httpx.AsyncClient, api_key: str = "", **kw: object
    ) -> None:
        super().__init__(client, **kw)  # type: ignore[arg-type]
        self._key = api_key

    async def _fetch(self, observable: str, otype: ObservableType) -> ProviderReport:
        headers = {"key": self._key} if self._key else {}
        resp = await self._request("GET", _URL.format(ip=observable), headers=headers)
        if resp.status_code == 404:
            # Not observed by GreyNoise — no opinion.
            return self._report(Disposition.UNKNOWN, raw={"seen": False})
        resp.raise_for_status()
        body = resp.json()
        classification = str(body.get("classification", "unknown")).lower()
        disposition = _CLASSIFICATION.get(classification, Disposition.UNKNOWN)
        score = {Disposition.MALICIOUS: 80, Disposition.BENIGN: 0}.get(disposition)
        categories = []
        if body.get("noise"):
            categories.append("internet scanner (noise)")
        if body.get("name"):
            categories.append(str(body["name"]))
        return self._report(
            disposition,
            score=score,
            categories=categories,
            raw={"classification": classification, "noise": body.get("noise")},
        )
