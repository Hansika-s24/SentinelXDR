"""Observable-extraction tests (pure)."""

from __future__ import annotations

from enrichment.domain.extract import extract_observables
from sentinel_core.schema import NetworkEndpoint, ObservableType, Process

from .conftest import make_event


def test_extracts_structured_and_text_observables():
    obs = extract_observables(make_event())
    kinds = {(v, t) for v, t in obs}
    assert ("45.155.205.233", ObservableType.IP) in kinds
    assert ("a" * 64, ObservableType.HASH) in kinds
    assert ("CVE-2021-44228", ObservableType.CVE) in kinds
    assert ("evil.example.com", ObservableType.DOMAIN) in kinds


def test_private_ips_are_ignored():
    event = make_event(
        message=None,
        raw={},
        destination_endpoint=NetworkEndpoint(ip="10.0.0.5", port=22),
        process=Process(name="sshd"),  # no hashes -> no hash observables
    )
    values = [v for v, _ in extract_observables(event)]
    assert "10.0.0.5" not in values


def test_deduplicates_repeated_indicators():
    event = make_event(message="45.155.205.233 45.155.205.233 45.155.205.233")
    ips = [v for v, t in extract_observables(event) if t is ObservableType.IP]
    assert ips.count("45.155.205.233") == 1
