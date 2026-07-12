"""Unit tests for the pure correlation domain: dedup, scoring, MITRE, rules."""

from __future__ import annotations

from correlation.domain.dedup import Deduplicator
from correlation.domain.mitre import MitreMapper
from correlation.domain.rules import MatchSpec, Rule, RuleEngine
from correlation.domain.scoring import score_signal
from sentinel_core.schema import AssetCriticality, EventCategory, Severity

from .conftest import event


def test_dedup_collapses_within_window():
    dedup = Deduplicator(window_seconds=300)
    e1 = event(dest_ip="1.2.3.4", action="ids_alert")
    e2 = event(dest_ip="1.2.3.4", action="ids_alert", offset_seconds=10)
    assert dedup.is_duplicate(e1) is False  # first is unique
    assert dedup.is_duplicate(e2) is True  # same key within window


def test_dedup_expires_after_window():
    dedup = Deduplicator(window_seconds=60)
    assert dedup.is_duplicate(event(action="a", dest_ip="9.9.9.9")) is False
    assert (
        dedup.is_duplicate(event(action="a", dest_ip="9.9.9.9", offset_seconds=120))
        is False
    )


def test_scoring_is_transparent_and_sums():
    events = [
        event(tags=["intel:malicious"], severity=Severity.HIGH),
        event(tags=["intel:malicious"], offset_seconds=5),
    ]
    breakdown = score_signal(
        events,
        seed_severity=Severity.HIGH,
        asset_criticality=AssetCriticality.CROWN_JEWEL,
    )
    names = {c.name for c in breakdown.components}
    assert {"severity_seed", "intel_malicious", "asset_criticality"}.issubset(names)
    # total is the clamped sum of the parts — reproducible from the breakdown.
    assert breakdown.total == min(sum(c.points for c in breakdown.components), 100)
    assert breakdown.total > Severity.HIGH.score  # intel + asset pushed it up


def test_mitre_mapper_resolves_names():
    mapper = MitreMapper({"T1059.001": {"name": "PowerShell", "tactic": "execution"}})
    resolved = mapper.enrich(["T1059.001", "T9999", "T1059.001"])
    assert resolved[0].technique_name == "PowerShell"
    assert resolved[0].tactic == "execution"
    assert resolved[1].technique_name is None  # unknown id tolerated
    assert len(resolved) == 2  # de-duplicated


def test_rule_threshold_requires_enough_events():
    rule = Rule(
        id="T",
        title="burst",
        group_by="dest_ip",
        threshold=3,
        match=MatchSpec(category=[EventCategory.INTRUSION_DETECTION]),
    )
    engine = RuleEngine([rule])
    two = [
        event(category=EventCategory.INTRUSION_DETECTION, dest_ip="5.5.5.5")
        for _ in range(2)
    ]
    assert engine.evaluate(two) == []
    three = [
        event(category=EventCategory.INTRUSION_DETECTION, dest_ip="5.5.5.5")
        for _ in range(3)
    ]
    signals = engine.evaluate(three)
    assert len(signals) == 1
    assert signals[0].event_count == 3
