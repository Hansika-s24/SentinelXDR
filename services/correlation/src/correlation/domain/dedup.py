"""Detection deduplication over a sliding time window.

Uses ``UnifiedEvent.dedup_key`` (defined in the core schema) to collapse
identical detections: a sensor that re-fires the same alert every second should
produce one signal, not a thousand. Pure and in-memory — the window is just a
mapping of key -> last-seen time, pruned lazily.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from sentinel_core.schema import UnifiedEvent


class Deduplicator:
    def __init__(self, window_seconds: int) -> None:
        self._window = timedelta(seconds=window_seconds)
        self._seen: dict[str, datetime] = {}

    def is_duplicate(self, event: UnifiedEvent) -> bool:
        """Return True if this event repeats one seen within the window.

        Records the event's key either way, so the *first* occurrence returns
        False and refreshes the window for subsequent repeats.
        """
        key = event.dedup_key()
        now = event.ingested_at
        self._prune(now)
        previous = self._seen.get(key)
        self._seen[key] = now
        return previous is not None and (now - previous) <= self._window

    def _prune(self, now: datetime) -> None:
        cutoff = now - self._window
        stale = [k for k, ts in self._seen.items() if ts < cutoff]
        for key in stale:
            del self._seen[key]
