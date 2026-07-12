"""Normalizer for Zeek conn.log records (JSON output mode).

conn.log is Zeek's connection summary — the backbone for beaconing/exfil
detection later in the pipeline. We map connection state to an outcome so the
correlation engine can reason about failed vs. established flows.
"""

from __future__ import annotations

from sentinel_core.schema import (
    EventCategory,
    EventOutcome,
    NetworkEndpoint,
    NetworkInfo,
    Severity,
    SourceSystem,
    UnifiedEvent,
)

from ..base import BaseNormalizer

# Established / normally-closed connections are "success"; the rest suggest
# rejected, reset or half-open flows worth flagging.
_ESTABLISHED_STATES = {"SF", "S1", "S2", "S3", "RSTO", "RSTR"}


class ZeekConnNormalizer(BaseNormalizer):
    source = SourceSystem.ZEEK

    def normalize(self, raw: dict) -> UnifiedEvent:
        state = raw.get("conn_state")
        outcome = (
            EventOutcome.SUCCESS
            if state in _ESTABLISHED_STATES
            else EventOutcome.FAILURE
            if state
            else EventOutcome.UNKNOWN
        )

        return UnifiedEvent(
            source=self.source,
            timestamp=self.parse_timestamp(raw.get("ts")),
            category=EventCategory.NETWORK,
            action="network_connection",
            outcome=outcome,
            severity=Severity.INFORMATIONAL,
            message=f"{raw.get('proto', '?')} connection {state or ''}".strip(),
            source_endpoint=NetworkEndpoint(
                ip=raw.get("id.orig_h"), port=raw.get("id.orig_p")
            ),
            destination_endpoint=NetworkEndpoint(
                ip=raw.get("id.resp_h"), port=raw.get("id.resp_p")
            ),
            network=NetworkInfo(
                transport=(raw.get("proto") or "").lower() or None,
                protocol=raw.get("service"),
                bytes_sent=raw.get("orig_bytes"),
                bytes_received=raw.get("resp_bytes"),
            ),
            raw=raw,
        )
