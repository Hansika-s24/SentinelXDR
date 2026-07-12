"""Normalizer for Wazuh alerts (alerts.json format).

Wazuh already carries a rule level and, frequently, MITRE ATT&CK IDs — so this
normalizer both maps severity and seeds the ``mitre`` list, giving the ATT&CK
mapper a head start.
"""

from __future__ import annotations

from sentinel_core.schema import (
    Actor,
    EventCategory,
    Host,
    MitreTechnique,
    Severity,
    SourceSystem,
    UnifiedEvent,
)

from ..base import BaseNormalizer


def _severity_from_level(level: int | None) -> Severity:
    """Wazuh rule levels run 0-15; bucket them onto our vocabulary."""
    if level is None:
        return Severity.INFORMATIONAL
    if level >= 12:
        return Severity.CRITICAL
    if level >= 8:
        return Severity.HIGH
    if level >= 4:
        return Severity.MEDIUM
    if level >= 1:
        return Severity.LOW
    return Severity.INFORMATIONAL


class WazuhNormalizer(BaseNormalizer):
    source = SourceSystem.WAZUH

    def normalize(self, raw: dict) -> UnifiedEvent:
        rule = raw.get("rule", {}) or {}
        agent = raw.get("agent", {}) or {}
        data = raw.get("data", {}) or {}

        mitre_ids = (rule.get("mitre", {}) or {}).get("id", []) or []
        mitre = [MitreTechnique(technique_id=tid) for tid in mitre_ids]

        return UnifiedEvent(
            source=self.source,
            timestamp=self.parse_timestamp(raw.get("timestamp")),
            category=EventCategory.THREAT,
            action="wazuh_alert",
            severity=_severity_from_level(rule.get("level")),
            message=rule.get("description"),
            host=Host(hostname=agent.get("name"), ip=agent.get("ip")),
            actor=Actor(name=data.get("srcuser") or data.get("dstuser")),
            mitre=mitre,
            tags=[g for g in (rule.get("groups") or [])],
            raw=raw,
        )
