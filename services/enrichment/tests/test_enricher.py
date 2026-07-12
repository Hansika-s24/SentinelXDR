"""Pure enricher tests: tagging, severity escalation, GeoIP annotation."""

from __future__ import annotations

from enrichment.domain.enricher import enrich_event
from sentinel_core.schema import Disposition, ObservableType, Severity

from .conftest import make_event, malicious_verdict


def _geo(mapping):
    return lambda ip: mapping.get(ip)


def test_malicious_verdict_tags_and_escalates():
    event = make_event(severity=Severity.LOW)
    verdicts = [malicious_verdict("45.155.205.233", ObservableType.IP)]
    verdicts[0].sources = []  # no provider names -> still tags intel:malicious
    enriched = enrich_event(event, verdicts, _geo({}))
    assert "intel:malicious" in enriched.tags
    assert enriched.severity is Severity.HIGH  # escalated from LOW
    assert enriched.observables == ["45.155.205.233"]


def test_geo_country_annotated_on_destination():
    event = make_event()
    enriched = enrich_event(event, [], _geo({"45.155.205.233": "RU"}))
    assert enriched.destination_endpoint.geo_country == "RU"
    assert "geo:RU" in enriched.tags


def test_benign_does_not_escalate_or_downgrade():
    event = make_event(severity=Severity.MEDIUM)
    enriched = enrich_event(event, [], _geo({}))
    assert enriched.severity is Severity.MEDIUM  # unchanged
    assert not any(t.startswith("intel:") for t in enriched.tags)


def test_input_event_not_mutated():
    event = make_event(severity=Severity.LOW)
    before = event.model_dump_json()
    enrich_event(event, [malicious_verdict("x", ObservableType.IP)], _geo({}))
    assert event.model_dump_json() == before  # enrich returns a copy


def test_suspicious_tag_from_provider_names():
    event = make_event()
    v = malicious_verdict("45.155.205.233", ObservableType.IP)
    v.disposition = Disposition.SUSPICIOUS
    from sentinel_core.schema import ProviderReport

    v.sources = [ProviderReport(provider="otx", disposition=Disposition.SUSPICIOUS)]
    enriched = enrich_event(event, [v], _geo({}))
    assert "intel:suspicious" in enriched.tags
    assert "intel:otx" in enriched.tags
