"""Builds a wired CorrelationService from settings.

Split out from ``main`` so tests can construct the same service (with a static
asset provider) without touching FastAPI or Redis.
"""

from __future__ import annotations

from .application.service import CorrelationService
from .config import CorrelationSettings
from .domain.dedup import Deduplicator
from .domain.mitre import MitreMapper
from .domain.rules import RuleEngine
from .domain.window import EventWindow
from .infrastructure.asset_client import AssetCriticalityProvider, DefaultCriticality
from .infrastructure.loaders import load_rules, load_technique_map


def build_service(
    settings: CorrelationSettings,
    assets: AssetCriticalityProvider | None = None,
) -> CorrelationService:
    engine = RuleEngine(load_rules(settings.rules_path))
    mapper = MitreMapper(load_technique_map(settings.mitre_data_path))
    window = EventWindow(
        settings.correlation_window_seconds, max_events=settings.max_window_events
    )
    dedup = Deduplicator(settings.dedup_window_seconds)
    return CorrelationService(
        engine=engine,
        mapper=mapper,
        assets=assets or DefaultCriticality(),
        window=window,
        dedup=dedup,
        signal_cooldown_seconds=settings.signal_cooldown_seconds,
        incident_score_threshold=settings.incident_score_threshold,
    )
