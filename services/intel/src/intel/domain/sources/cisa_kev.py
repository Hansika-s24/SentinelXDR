"""CISA Known Exploited Vulnerabilities source (CVE only), no API key.

KEV is a single JSON feed of CVEs with confirmed in-the-wild exploitation. A CVE
appearing here is the strongest possible "patch this now" signal, so a match is
MALICIOUS with a top score. The whole feed is fetched once and memoised in-process
(with a TTL) rather than downloaded per lookup — it's a few hundred KB and shared
across every CVE query.
"""

from __future__ import annotations

import time

import httpx
from sentinel_core.schema import Disposition, ObservableType, ProviderReport

from ..base import BaseSource

_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)


class CisaKevSource(BaseSource):
    name = "cisa_kev"
    supported_types = frozenset({ObservableType.CVE})
    requires_key = False

    def __init__(
        self, client: httpx.AsyncClient, feed_ttl: int = 21600, **kw: object
    ) -> None:
        super().__init__(client, **kw)  # type: ignore[arg-type]
        self._feed_ttl = feed_ttl
        self._catalog: dict[str, dict] | None = None
        self._loaded_at = 0.0

    async def _ensure_feed(self) -> dict[str, dict]:
        if (
            self._catalog is not None
            and (time.monotonic() - self._loaded_at) < self._feed_ttl
        ):
            return self._catalog
        resp = await self._request("GET", _URL)
        resp.raise_for_status()
        vulns = resp.json().get("vulnerabilities", [])
        self._catalog = {v["cveID"].upper(): v for v in vulns if v.get("cveID")}
        self._loaded_at = time.monotonic()
        return self._catalog

    async def _fetch(self, observable: str, otype: ObservableType) -> ProviderReport:
        catalog = await self._ensure_feed()
        entry = catalog.get(observable.upper())
        if entry is None:
            return self._report(Disposition.BENIGN, score=0, raw={"in_kev": False})
        return self._report(
            Disposition.MALICIOUS,
            score=100,
            categories=["CISA KEV: actively exploited"],
            raw={
                "in_kev": True,
                "vendorProject": entry.get("vendorProject"),
                "product": entry.get("product"),
                "dateAdded": entry.get("dateAdded"),
                "requiredAction": entry.get("requiredAction"),
            },
        )
