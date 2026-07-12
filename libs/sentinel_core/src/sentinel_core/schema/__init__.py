"""Unified event schema — the internal contract of SentinelXDR."""

from .correlation import RiskBreakdown, RiskComponent, Signal
from .entities import (
    Actor,
    FileInfo,
    Host,
    MitreTechnique,
    NetworkEndpoint,
    NetworkInfo,
    Process,
)
from .enums import EventCategory, EventOutcome, Severity, SourceSystem
from .event import UnifiedEvent
from .incident import (
    AssetCriticality,
    Incident,
    IncidentStatus,
    TimelineEntry,
)
from .intel import Disposition, ObservableType, ProviderReport, Verdict

__all__ = [
    # entities
    "Actor",
    "FileInfo",
    "Host",
    "MitreTechnique",
    "NetworkEndpoint",
    "NetworkInfo",
    "Process",
    # enums
    "EventCategory",
    "EventOutcome",
    "Severity",
    "SourceSystem",
    # event
    "UnifiedEvent",
    # intel
    "Disposition",
    "ObservableType",
    "ProviderReport",
    "Verdict",
    # correlation
    "RiskBreakdown",
    "RiskComponent",
    "Signal",
    # incident
    "AssetCriticality",
    "Incident",
    "IncidentStatus",
    "TimelineEntry",
]
