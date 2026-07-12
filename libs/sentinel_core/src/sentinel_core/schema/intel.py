"""Threat-intelligence wire models shared by the ``intel`` producer and every
consumer (``enrichment``, ``correlation``).

Why these live in ``sentinel_core`` and not in the intel service: a verdict is a
cross-service contract. The enrichment service attaches verdicts to events and
the correlation service reads them back for risk scoring. If the shape lived
inside one service, the others would import that service — a dependency arrow in
the wrong direction. Keeping the contract in the core library keeps every arrow
pointing inward.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field


def _utcnow() -> datetime:
    return datetime.now(UTC)


class ObservableType(str, Enum):
    """The kinds of indicator the intel layer knows how to look up."""

    IP = "ip"
    DOMAIN = "domain"
    HASH = "hash"
    URL = "url"
    CVE = "cve"


class Disposition(str, Enum):
    """A provider's (or the aggregate) judgement about an observable.

    Ordered via :pyattr:`weight` so the aggregator can take the "worst" opinion
    across providers without a pile of if/elif branches.
    """

    BENIGN = "benign"
    UNKNOWN = "unknown"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"

    @property
    def weight(self) -> int:
        return {
            Disposition.BENIGN: 0,
            Disposition.UNKNOWN: 1,
            Disposition.SUSPICIOUS: 2,
            Disposition.MALICIOUS: 3,
        }[self]


class ProviderReport(BaseModel):
    """One provider's answer for one observable.

    ``error`` being set (with ``disposition == UNKNOWN``) is how graceful
    degradation is represented: a provider that is down, rate-limited, or
    missing an API key contributes a report that says "I couldn't answer",
    never a crash and never a false BENIGN.
    """

    model_config = ConfigDict(extra="forbid")

    provider: str
    disposition: Disposition = Disposition.UNKNOWN
    #: Provider-native confidence/reputation on a 0-100 scale when available.
    score: int | None = Field(default=None, ge=0, le=100)
    categories: list[str] = Field(default_factory=list)
    #: True when the answer came from cache rather than a live call.
    cached: bool = False
    error: str | None = None
    retrieved_at: datetime = Field(default_factory=_utcnow)
    raw: dict = Field(default_factory=dict, repr=False)


class Verdict(BaseModel):
    """Aggregated judgement over one observable, fanned out across providers.

    The individual :class:`ProviderReport` list is retained deliberately: the
    verdict is explainable, so an analyst (and the risk engine) can see *which*
    provider said what, not just a single opaque score.
    """

    model_config = ConfigDict(extra="forbid")

    observable: str
    type: ObservableType
    disposition: Disposition = Disposition.UNKNOWN
    #: Aggregate 0-100 malice score derived from the reports.
    score: int = Field(default=0, ge=0, le=100)
    sources: list[ProviderReport] = Field(default_factory=list)
    summary: str | None = None

    @property
    def is_malicious(self) -> bool:
        return self.disposition is Disposition.MALICIOUS

    def provider_names(self) -> list[str]:
        return [r.provider for r in self.sources]
