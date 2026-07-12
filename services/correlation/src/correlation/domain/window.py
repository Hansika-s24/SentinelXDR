"""In-memory sliding window of recent events the rule engine correlates over.

Correlation is inherently stateful — "5 failed logins in 10 minutes" needs
memory. This keeps a bounded, time-ordered buffer and evicts events older than
the window (or beyond a hard size cap so a burst can't exhaust memory). Pure and
deterministic given the events fed in.
"""

from __future__ import annotations

from collections import deque
from datetime import timedelta

from sentinel_core.schema import UnifiedEvent


class EventWindow:
    def __init__(self, window_seconds: int, max_events: int = 5000) -> None:
        self._window = timedelta(seconds=window_seconds)
        self._events: deque[UnifiedEvent] = deque(maxlen=max_events)

    def add(self, event: UnifiedEvent) -> None:
        self._events.append(event)
        self._evict(event.timestamp)

    def events(self) -> list[UnifiedEvent]:
        return list(self._events)

    def __len__(self) -> int:
        return len(self._events)

    def _evict(self, now) -> None:
        cutoff = now - self._window
        while self._events and self._events[0].timestamp < cutoff:
            self._events.popleft()
