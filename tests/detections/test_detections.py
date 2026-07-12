"""Detection-as-code: for each catalogued technique, feed its recorded telemetry
through the real pipeline and assert the expected signal, ATT&CK mapping, and
incident are produced.

A failure here means a detection regressed — a rule stopped firing, a mapping
broke, or scoring fell below the incident threshold. That's exactly what this
suite exists to catch, offline, in CI."""

from __future__ import annotations

import pytest

from .catalog import DETECTIONS, Detection
from .conftest import load_fixture
from .pipeline import DetectionPipeline

pytestmark = pytest.mark.anyio


@pytest.mark.parametrize("detection", DETECTIONS, ids=[d.technique for d in DETECTIONS])
async def test_technique_is_detected(detection: Detection, db):
    pipeline = DetectionPipeline(db, verdicts=list(detection.seed_verdicts))
    raw = load_fixture(detection.fixture)

    result = await pipeline.run([(detection.source, raw)])

    # 1) The expected rule fired.
    assert detection.expected_rule in result.rule_ids(), (
        f"{detection.technique}: expected rule {detection.expected_rule} did not "
        f"fire; got {result.rule_ids()}"
    )
    # 2) The signal carries the right ATT&CK technique.
    assert detection.technique in result.techniques(), (
        f"{detection.technique} missing from signal MITRE mapping {result.techniques()}"
    )
    # 3) A high-scoring detection escalated into an incident.
    assert result.incidents, f"{detection.technique} produced no incident"


async def test_c2_incident_is_intel_backed_and_scored(db):
    """Spot-check the richest path: C2 detection should be intel-tagged, mapped
    to T1071, and scored into an incident with an explainable breakdown."""
    detection = next(d for d in DETECTIONS if d.technique == "T1071")
    pipeline = DetectionPipeline(db, verdicts=list(detection.seed_verdicts))
    result = await pipeline.run([(detection.source, load_fixture(detection.fixture))])

    signal = next(s for s in result.signals if s.rule_id == "R001-malicious-outbound")
    assert "intel:malicious" in signal.tags
    assert signal.risk_breakdown is not None
    assert signal.risk_score >= 70  # crossed the incident threshold
    incident = result.incidents[0]
    assert incident.signals[0].mitre[0].technique_name == "Application Layer Protocol"


async def test_unmapped_benign_event_produces_no_incident(db):
    """A benign process event (no rule matches) must NOT create an incident —
    guards against false positives."""
    pipeline = DetectionPipeline(db)
    benign = {
        "EventID": 1,
        "UtcTime": "2024-03-01T09:00:00.000Z",
        "Computer": "WIN-WKS9",
        "User": "CORP\\alice",
        "Image": "C:\\Windows\\System32\\notepad.exe",
        "CommandLine": "notepad.exe report.txt",
        "ProcessId": "1001",
    }
    from sentinel_core.schema import SourceSystem

    result = await pipeline.run([(SourceSystem.SYSMON, benign)])
    assert result.signals == []
    assert result.incidents == []
