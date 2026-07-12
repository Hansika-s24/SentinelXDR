"""Controlled vocabularies for the SentinelXDR unified event schema.

Keeping these as enums (rather than free-form strings) is what allows the
correlation engine, risk scorer and dashboards to reason about events without
caring which sensor produced them. Every normalizer MUST map its source-specific
values onto these vocabularies.
"""

from __future__ import annotations

from enum import Enum


class Severity(str, Enum):
    """Normalized severity. String-valued for JSON friendliness, but ordered
    via :pyattr:`score` so downstream services can compare/threshold."""

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def score(self) -> int:
        """Base 0-100 contribution used as a seed for the risk engine."""
        return {
            Severity.INFORMATIONAL: 5,
            Severity.LOW: 25,
            Severity.MEDIUM: 50,
            Severity.HIGH: 75,
            Severity.CRITICAL: 95,
        }[self]

    def __lt__(self, other: Severity) -> bool:  # enables sorting/thresholds
        if not isinstance(other, Severity):
            return NotImplemented
        return self.score < other.score


class EventCategory(str, Enum):
    """High-level classification of what an event is about (ECS-aligned)."""

    AUTHENTICATION = "authentication"
    PROCESS = "process"
    NETWORK = "network"
    FILE = "file"
    DNS = "dns"
    INTRUSION_DETECTION = "intrusion_detection"
    MALWARE = "malware"
    CONFIGURATION = "configuration"
    SESSION = "session"
    THREAT = "threat"
    OTHER = "other"


class EventOutcome(str, Enum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


class SourceSystem(str, Enum):
    """Which sensor/integration produced the raw record."""

    WAZUH = "wazuh"
    SURICATA = "suricata"
    ZEEK = "zeek"
    SYSMON = "sysmon"
    AUDITD = "auditd"
    ELASTIC = "elastic"
    THEHIVE = "thehive"
    VELOCIRAPTOR = "velociraptor"
    UNKNOWN = "unknown"
