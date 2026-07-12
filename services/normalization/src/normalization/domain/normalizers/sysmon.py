"""Normalizer for Windows Sysmon events (via WEF/Winlogbeat JSON).

We focus on Event ID 1 (process creation) — the highest-signal Sysmon event for
execution detection and ATT&CK mapping. The pattern extends cleanly to network
(ID 3), image load (ID 7), etc.: add a branch keyed on EventID.
"""

from __future__ import annotations

from sentinel_core.schema import (
    Actor,
    EventCategory,
    Host,
    Process,
    Severity,
    SourceSystem,
    UnifiedEvent,
)

from ..base import BaseNormalizer, NormalizationError


# Sysmon "Hashes" field looks like "MD5=...,SHA256=...". Parse into a dict.
def _parse_hashes(raw_hashes: str | None) -> dict[str, str]:
    if not raw_hashes:
        return {}
    out: dict[str, str] = {}
    for pair in raw_hashes.split(","):
        if "=" in pair:
            algo, _, value = pair.partition("=")
            out[algo.strip().lower()] = value.strip().lower()
    return out


class SysmonNormalizer(BaseNormalizer):
    source = SourceSystem.SYSMON

    def normalize(self, raw: dict) -> UnifiedEvent:
        event_id = raw.get("EventID")
        if event_id not in (1, "1"):
            raise NormalizationError(
                f"SysmonNormalizer only handles EventID 1, got {event_id!r}"
            )

        user = raw.get("User", "") or ""
        domain, _, username = user.rpartition("\\")

        return UnifiedEvent(
            source=self.source,
            timestamp=self.parse_timestamp(raw.get("UtcTime")),
            category=EventCategory.PROCESS,
            action="process_create",
            severity=Severity.LOW,  # correlation/risk engine may escalate later
            message=raw.get("CommandLine"),
            host=Host(hostname=raw.get("Computer")),
            actor=Actor(name=username or None, domain=domain or None),
            process=Process(
                name=raw.get("Image"),
                pid=_to_int(raw.get("ProcessId")),
                command_line=raw.get("CommandLine"),
                parent_name=raw.get("ParentImage"),
                parent_pid=_to_int(raw.get("ParentProcessId")),
                hashes=_parse_hashes(raw.get("Hashes")),
            ),
            raw=raw,
        )


def _to_int(value: object) -> int | None:
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
