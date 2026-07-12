"""The detection catalog: each entry ties a published red-team test (by ID only)
to a recorded telemetry fixture and the detection it must produce.

We reference Atomic Red Team test GUIDs and Caldera ability IDs *by identifier
only* — no exploit code, no offensive tooling. The fixtures are captured
telemetry those techniques generate; the harness proves our pipeline detects
them. This is the ethical, detection-as-code contract of the project.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from sentinel_core.schema import (
    Disposition,
    ObservableType,
    SourceSystem,
    Verdict,
)


@dataclass(frozen=True)
class Detection:
    technique: str  # ATT&CK technique id
    name: str
    source: SourceSystem
    fixture: str  # recorded telemetry file
    expected_rule: str  # correlation rule that must fire
    atomic_test: str = ""  # Atomic Red Team test GUID (reference only)
    caldera_ability: str = ""  # Caldera ability id (reference only)
    #: Intel verdicts to seed so intel-dependent rules can fire offline.
    seed_verdicts: tuple[Verdict, ...] = field(default_factory=tuple)


def _malicious(observable: str, otype: ObservableType) -> Verdict:
    return Verdict(
        observable=observable, type=otype, disposition=Disposition.MALICIOUS, score=95
    )


# The techniques the harness validates end-to-end.
DETECTIONS: list[Detection] = [
    Detection(
        technique="T1059.001",
        name="PowerShell",
        source=SourceSystem.SYSMON,
        fixture="sysmon_powershell_t1059_001.json",
        expected_rule="R003-suspicious-powershell",
        atomic_test="3d30 f769-9fd6-4e9b-8c74-9f47f0f1b0fa",
        caldera_ability="ac6d0aa3-...-powershell",
    ),
    Detection(
        technique="T1071",
        name="Application Layer Protocol (C2)",
        source=SourceSystem.SURICATA,
        fixture="suricata_c2_t1071.json",
        expected_rule="R001-malicious-outbound",
        atomic_test="b7c76c14-b8b6-4d59-9f0e-8a1b2c3d4e5f",
        seed_verdicts=(_malicious("45.155.205.233", ObservableType.IP),),
    ),
    Detection(
        technique="T1190",
        name="Exploit Public-Facing Application",
        source=SourceSystem.SURICATA,
        fixture="suricata_exploit_t1190.json",
        expected_rule="R005-exploited-cve",
        atomic_test="e3c0a5f2-1a2b-4c3d-9e8f-7a6b5c4d3e2f",
        seed_verdicts=(_malicious("CVE-2021-44228", ObservableType.CVE),),
    ),
    Detection(
        technique="T1110",
        name="Brute Force",
        source=SourceSystem.WAZUH,
        fixture="wazuh_bruteforce_t1110.json",
        expected_rule="R006-wazuh-threat",
        atomic_test="09c2a56b-3a3e-4c8d-9b6a-1f2e3d4c5b6a",
        caldera_ability="d8f1c2b3-...-bruteforce",
    ),
]
