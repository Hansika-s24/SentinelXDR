"""Incident timeline generation (pure).

Given an incident's signals, produce an ordered, de-duplicated history. Ordering
is by timestamp; de-duplication is by (timestamp, summary) so re-processing the
same signal never doubles an entry. This is what an analyst reads top-to-bottom
to understand "what happened, in what order".
"""

from __future__ import annotations

from sentinel_core.schema import Signal, TimelineEntry


def build_timeline(signals: list[Signal]) -> list[TimelineEntry]:
    """Return ordered, de-duplicated timeline entries for a set of signals."""
    entries: list[TimelineEntry] = []
    for signal in signals:
        entries.append(
            TimelineEntry(
                timestamp=signal.first_seen,
                kind="signal",
                summary=f"[{signal.rule_id}] {signal.title} "
                f"(risk {signal.risk_score}, {signal.event_count} events)",
                ref_id=str(signal.signal_id),
            )
        )
        # A distinct closing entry when a signal spans time, so the timeline
        # shows duration rather than a single instant.
        if signal.last_seen > signal.first_seen:
            entries.append(
                TimelineEntry(
                    timestamp=signal.last_seen,
                    kind="signal",
                    summary=f"[{signal.rule_id}] activity continued",
                    ref_id=str(signal.signal_id),
                )
            )

    seen: set[tuple] = set()
    unique: list[TimelineEntry] = []
    for entry in sorted(entries, key=lambda e: e.timestamp):
        key = (entry.timestamp, entry.summary)
        if key not in seen:
            seen.add(key)
            unique.append(entry)
    return unique
