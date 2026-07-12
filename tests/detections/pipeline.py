"""In-process detection pipeline: raw telemetry -> UnifiedEvent -> Signal ->
Incident, with every external dependency faked.

This is the heart of the detection-as-code harness. It wires the REAL service
logic (normalizers, the enricher, the correlation rule engine + scorer + MITRE
mapper, the incident builder) together but replaces I/O (intel HTTP, GeoIP,
Redis, Postgres) with in-memory doubles — so a recorded telemetry fixture can be
asserted to produce the expected detection, offline and deterministically.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from correlation.config import CorrelationSettings
from correlation.factory import build_service as build_correlation
from enrichment.application.service import EnrichmentService
from enrichment.infrastructure.geoip import StaticGeoIp
from enrichment.infrastructure.intel_client import StaticIntelClient
from incident.application.service import IncidentService
from incident.infrastructure.db.base import Database
from normalization.domain.normalizers import build_default_registry
from sentinel_core.schema import (
    Incident,
    Signal,
    SourceSystem,
    UnifiedEvent,
    Verdict,
)

_REPO = Path(__file__).resolve().parents[2]
_RULES = str(_REPO / "services" / "correlation" / "rules")
_ATTACK = str(_REPO / "services" / "correlation" / "data" / "attack_techniques.json")


@dataclass
class PipelineResult:
    events: list[UnifiedEvent] = field(default_factory=list)
    enriched: list[UnifiedEvent] = field(default_factory=list)
    signals: list[Signal] = field(default_factory=list)
    incidents: list[Incident] = field(default_factory=list)

    def rule_ids(self) -> set[str]:
        return {s.rule_id for s in self.signals}

    def techniques(self) -> set[str]:
        return {m.technique_id for s in self.signals for m in s.mitre}


class DetectionPipeline:
    """Runs telemetry through the real detection logic with fake I/O."""

    def __init__(self, db: Database, verdicts: list[Verdict] | None = None) -> None:
        self._registry = build_default_registry()

        intel = StaticIntelClient()
        for verdict in verdicts or []:
            intel.seed(verdict)
        # A little geo data so enrichment annotates a country where relevant.
        geoip = StaticGeoIp({"45.155.205.233": "RU", "203.0.113.9": "NL"})
        self._enrichment = EnrichmentService(intel=intel, geoip=geoip)

        settings = CorrelationSettings(
            environment="test", rules_path=_RULES, mitre_data_path=_ATTACK
        )
        self._correlation = build_correlation(settings)
        self._incident = IncidentService(db)

    async def run(self, records: list[tuple[SourceSystem, dict]]) -> PipelineResult:
        result = PipelineResult()
        for source, raw in records:
            event = self._registry.get(source).normalize(raw)
            result.events.append(event)

            enriched = await self._enrichment.enrich_one(event)
            result.enriched.append(enriched)

            for signal in await self._correlation.process_event(enriched):
                result.signals.append(signal)
                incident = await self._incident.handle_signal(signal)
                if incident is not None:
                    result.incidents.append(incident)
        return result
