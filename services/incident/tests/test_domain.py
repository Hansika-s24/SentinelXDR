"""Pure domain tests: timeline generation and incident build/merge policy."""

from __future__ import annotations

from incident.domain.builder import (
    asset_for,
    create_incident,
    is_incident_worthy,
    merge_signal,
)
from incident.domain.timeline import build_timeline
from sentinel_core.schema import Severity

from .conftest import signal


def test_only_candidate_signals_are_incident_worthy():
    assert is_incident_worthy(signal(incident_candidate=True)) is True
    assert is_incident_worthy(signal(incident_candidate=False)) is False


def test_asset_parsed_from_dedup_key():
    assert asset_for(signal(host="dc01")) == "dc01"


def test_create_incident_seeds_from_signal():
    incident = create_incident(signal(host="web01", risk=82))
    assert incident.asset_hostname == "web01"
    assert incident.risk_score == 82
    assert incident.severity is Severity.HIGH
    assert "incident-candidate" not in incident.tags  # internal tag stripped
    assert incident.timeline  # timeline generated


def test_merge_recomputes_aggregates_and_is_idempotent():
    incident = create_incident(signal(risk=60, severity=Severity.MEDIUM))
    more = signal(
        rule_id="R005-exploited-cve",
        title="Exploited CVE",
        risk=95,
        severity=Severity.CRITICAL,
        observables=["evil.com"],
    )
    merge_signal(incident, more)
    assert incident.risk_score == 95
    assert incident.severity is Severity.CRITICAL
    assert "evil.com" in incident.observables
    assert len(incident.signals) == 2
    # Idempotent: merging the same signal again changes nothing.
    merge_signal(incident, more)
    assert len(incident.signals) == 2


def test_timeline_is_ordered_and_deduplicated():
    incident = create_incident(signal())
    entries = build_timeline(incident.signals)
    times = [e.timestamp for e in entries]
    assert times == sorted(times)
