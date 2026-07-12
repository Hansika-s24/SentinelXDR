"""Test scaffolding for the enrichment service.

Includes a tiny in-memory fake of the Redis Streams surface the pipeline uses,
so the full consume/enrich/publish loop is exercised without a real broker.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from sentinel_core.schema import (
    Disposition,
    EventCategory,
    NetworkEndpoint,
    ObservableType,
    Process,
    Severity,
    SourceSystem,
    UnifiedEvent,
    Verdict,
)


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


def make_event(**overrides) -> UnifiedEvent:
    """A representative event: outbound connection to a public IP from a process
    with a known hash, referencing a CVE in the message."""
    base = dict(
        source=SourceSystem.SYSMON,
        timestamp=datetime(2024, 1, 1, tzinfo=UTC),
        category=EventCategory.NETWORK,
        action="network_connect",
        severity=Severity.LOW,
        message="beacon to 45.155.205.233 exploiting CVE-2021-44228 via evil.example.com",
        destination_endpoint=NetworkEndpoint(ip="45.155.205.233", port=443),
        process=Process(
            name="rundll32.exe",
            hashes={"sha256": "a" * 64},
        ),
    )
    base.update(overrides)
    return UnifiedEvent(**base)


def malicious_verdict(observable: str, otype: ObservableType) -> Verdict:
    return Verdict(
        observable=observable,
        type=otype,
        disposition=Disposition.MALICIOUS,
        score=95,
        summary="known bad",
    )


class FakeStreamRedis:
    """Minimal in-memory Redis Streams double: enough of xadd/xgroup_create/
    xreadgroup/xack for one consumer group to drain a stream once."""

    def __init__(self) -> None:
        self.streams: dict[str, list[tuple[str, dict]]] = {}
        self._seq = 0
        self._delivered: dict[str, int] = {}
        self.acked: list[str] = []

    async def xadd(self, name: str, fields: dict, *a, **kw) -> str:
        self._seq += 1
        entry_id = f"{self._seq}-0"
        self.streams.setdefault(name, []).append((entry_id, dict(fields)))
        return entry_id

    async def xgroup_create(self, name, groupname, id="0", mkstream=False):
        self.streams.setdefault(name, [])
        self._delivered.setdefault(f"{name}:{groupname}", 0)

    async def xreadgroup(self, groupname, consumername, streams, count=None, block=None):
        out = []
        for name in streams:
            key = f"{name}:{groupname}"
            start = self._delivered.get(key, 0)
            entries = self.streams.get(name, [])[start:]
            if count:
                entries = entries[:count]
            if entries:
                self._delivered[key] = start + len(entries)
                out.append((name, entries))
        return out

    async def xack(self, name, groupname, *ids):
        self.acked.extend(ids)
        return len(ids)
