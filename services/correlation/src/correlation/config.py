"""Correlation-service settings."""

from __future__ import annotations

from pydantic_settings import SettingsConfigDict
from sentinel_core.config import CoreSettings


class CorrelationSettings(CoreSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_", extra="ignore")

    #: Directory of YAML detection rules loaded at startup.
    rules_path: str = "/app/services/correlation/rules"
    #: Path to the vendored ATT&CK technique->tactic map (offline, CI-friendly).
    mitre_data_path: str = "/app/services/correlation/data/attack_techniques.json"

    #: Detection-dedup window: identical dedup_keys within this many seconds
    #: collapse to one, so a flapping sensor can't spam the correlator.
    dedup_window_seconds: int = 300
    #: Sliding correlation window: how far back rules look when grouping events.
    correlation_window_seconds: int = 900
    #: A just-emitted signal for the same (rule, group) is suppressed for this
    #: long, so one ongoing attack doesn't produce a new signal per event.
    signal_cooldown_seconds: int = 600
    #: Cap the in-memory window so a burst can't grow memory unbounded.
    max_window_events: int = 5000

    #: Signals scoring at/above this are worth turning into incidents; surfaced
    #: on the signal so the incident service has a single threshold to trust.
    incident_score_threshold: int = 70

    consumer_group: str = "correlation"
    consumer_name: str = "correlation-1"
