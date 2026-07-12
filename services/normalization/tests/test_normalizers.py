"""Unit tests for the source normalizers. These are pure/no-I/O, so they run
fast and pin the exact mapping contract each sensor relies on."""

from __future__ import annotations

import pytest
from normalization.domain.base import NormalizationError
from normalization.domain.normalizers import (
    SuricataNormalizer,
    SysmonNormalizer,
    WazuhNormalizer,
    ZeekConnNormalizer,
)
from sentinel_core.schema import (
    EventCategory,
    EventOutcome,
    Severity,
    SourceSystem,
)

from .conftest import load_fixture


def test_suricata_maps_severity_and_endpoints():
    event = SuricataNormalizer().normalize(load_fixture("suricata_alert.json"))

    assert event.source is SourceSystem.SURICATA
    assert event.category is EventCategory.INTRUSION_DETECTION
    assert event.severity is Severity.HIGH  # suricata severity 1 -> HIGH
    assert event.source_endpoint.ip == "185.220.101.45"
    assert event.destination_endpoint.port == 445
    assert "ETERNALBLUE" in event.message
    assert event.raw  # original preserved


def test_sysmon_parses_process_and_hashes():
    event = SysmonNormalizer().normalize(load_fixture("sysmon_process.json"))

    assert event.category is EventCategory.PROCESS
    assert event.action == "process_create"
    assert event.actor.name == "jsmith"
    assert event.actor.domain == "ACME"
    assert event.process.name.endswith("cmd.exe")
    assert event.process.parent_name.endswith("powershell.exe")
    assert event.process.pid == 4812
    assert event.process.hashes["md5"].startswith("a1b2")
    assert "sha256" in event.process.hashes


def test_sysmon_rejects_non_process_events():
    with pytest.raises(NormalizationError):
        SysmonNormalizer().normalize({"EventID": 3})  # network conn, not handled


def test_zeek_maps_connection_state_to_outcome():
    event = ZeekConnNormalizer().normalize(load_fixture("zeek_conn.json"))

    assert event.category is EventCategory.NETWORK
    assert event.outcome is EventOutcome.SUCCESS  # conn_state "SF"
    assert event.destination_endpoint.ip == "203.0.113.77"
    assert event.network.bytes_received == 81920


def test_zeek_unknown_state_is_unknown_outcome():
    event = ZeekConnNormalizer().normalize({"ts": 0, "proto": "tcp"})
    assert event.outcome is EventOutcome.UNKNOWN


def test_wazuh_maps_level_and_extracts_mitre():
    event = WazuhNormalizer().normalize(load_fixture("wazuh_alert.json"))

    assert event.severity is Severity.HIGH  # level 10 -> HIGH
    assert event.host.hostname == "WIN-FILESERVER01"
    assert event.mitre[0].technique_id == "T1110"
    assert "authentication_failures" in event.tags


@pytest.mark.parametrize(
    "level,expected",
    [
        (0, Severity.INFORMATIONAL),
        (3, Severity.LOW),
        (6, Severity.MEDIUM),
        (9, Severity.HIGH),
        (13, Severity.CRITICAL),
    ],
)
def test_wazuh_severity_buckets(level, expected):
    event = WazuhNormalizer().normalize({"rule": {"level": level}})
    assert event.severity is expected
