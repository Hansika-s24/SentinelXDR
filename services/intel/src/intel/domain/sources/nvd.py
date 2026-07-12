"""NVD CVE source (CVE only).

NVD is severity context, not reputation: it gives a CVSS base score and vector.
We surface CVSS (scaled to 0-100) and map high CVSS to SUSPICIOUS so a dangerous
but not-yet-exploited CVE still raises the aggregate score, while leaving the
"actively exploited" MALICIOUS call to CISA KEV. Works without a key (low rate);
a key raises limits.
"""

from __future__ import annotations

import httpx
from sentinel_core.schema import Disposition, ObservableType, ProviderReport

from ..base import BaseSource

_URL = "https://services.nvd.nist.gov/rest/json/2.0/cves/2.0"


class NvdSource(BaseSource):
    name = "nvd"
    supported_types = frozenset({ObservableType.CVE})
    requires_key = False

    def __init__(
        self, client: httpx.AsyncClient, api_key: str = "", **kw: object
    ) -> None:
        super().__init__(client, **kw)  # type: ignore[arg-type]
        self._key = api_key

    async def _fetch(self, observable: str, otype: ObservableType) -> ProviderReport:
        headers = {"apiKey": self._key} if self._key else {}
        resp = await self._request(
            "GET", _URL, headers=headers, params={"cveId": observable}
        )
        resp.raise_for_status()
        vulns = resp.json().get("vulnerabilities", [])
        if not vulns:
            return self._report(Disposition.UNKNOWN, raw={"found": False})
        cve = vulns[0].get("cve", {})
        cvss, severity = _best_cvss(cve.get("metrics", {}))
        if cvss is None:
            return self._report(Disposition.UNKNOWN, raw={"found": True, "cvss": None})
        disposition = Disposition.SUSPICIOUS if cvss >= 7.0 else Disposition.BENIGN
        return self._report(
            disposition,
            score=int(cvss * 10),
            categories=[f"CVSS {cvss} ({severity})"] if severity else [f"CVSS {cvss}"],
            raw={"cvss": cvss, "severity": severity},
        )


def _best_cvss(metrics: dict) -> tuple[float | None, str | None]:
    """Prefer CVSS v3.1 > v3.0 > v2, returning (baseScore, baseSeverity)."""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if entries:
            data = entries[0].get("cvssData", {})
            severity = entries[0].get("baseSeverity") or data.get("baseSeverity")
            return data.get("baseScore"), severity
    return None, None
