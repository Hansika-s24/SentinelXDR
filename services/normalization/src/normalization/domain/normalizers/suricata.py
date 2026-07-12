"""Normalizer for Suricata EVE JSON alert records.

Reference format: Suricata writes newline-delimited JSON ("eve.json"); we handle
the ``event_type == "alert"`` records, which are the IDS detections that matter
for a SOC pipeline.
"""

from __future__ import annotations

from sentinel_core.schema import (
    EventCategory,
    NetworkEndpoint,
    NetworkInfo,
    Severity,
    SourceSystem,
    UnifiedEvent,
)

from ..base import BaseNormalizer

# Suricata severity: 1 = most severe ... 4 = least. Map onto our vocabulary.
_SEVERITY_MAP = {
    1: Severity.HIGH,
    2: Severity.MEDIUM,
    3: Severity.LOW,
    4: Severity.INFORMATIONAL,
}


class SuricataNormalizer(BaseNormalizer):
    source = SourceSystem.SURICATA

    def normalize(self, raw: dict) -> UnifiedEvent:
        alert = raw.get("alert", {}) or {}
        signature = alert.get("signature")

        return UnifiedEvent(
            source=self.source,
            timestamp=self.parse_timestamp(raw.get("timestamp")),
            category=EventCategory.INTRUSION_DETECTION,
            action="ids_alert",
            severity=_SEVERITY_MAP.get(alert.get("severity"), Severity.MEDIUM),
            message=signature,
            source_endpoint=NetworkEndpoint(
                ip=raw.get("src_ip"), port=raw.get("src_port")
            ),
            destination_endpoint=NetworkEndpoint(
                ip=raw.get("dest_ip"), port=raw.get("dest_port")
            ),
            network=NetworkInfo(
                transport=(raw.get("proto") or "").lower() or None,
                protocol=raw.get("app_proto"),
            ),
            tags=[t for t in [alert.get("category")] if t],
            raw=raw,
        )
