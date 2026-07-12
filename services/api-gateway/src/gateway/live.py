"""WebSocket fan-out for the live incident feed.

A single background task tails the incidents Redis stream and broadcasts each new
incident to every connected dashboard. The :class:`ConnectionManager` is pure
enough (no Redis) to unit-test the broadcast logic on its own.
"""

from __future__ import annotations

import asyncio
import logging

from fastapi import WebSocket

logger = logging.getLogger(__name__)


class ConnectionManager:
    def __init__(self) -> None:
        self._connections: set[WebSocket] = set()
        self._lock = asyncio.Lock()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        async with self._lock:
            self._connections.add(ws)

    async def disconnect(self, ws: WebSocket) -> None:
        async with self._lock:
            self._connections.discard(ws)

    async def broadcast(self, message: str) -> None:
        """Send to all clients, dropping any that error (client went away)."""
        async with self._lock:
            targets = list(self._connections)
        dead: list[WebSocket] = []
        for ws in targets:
            try:
                await ws.send_text(message)
            except Exception:  # noqa: BLE001 - a broken socket must not stop the rest
                dead.append(ws)
        if dead:
            async with self._lock:
                for ws in dead:
                    self._connections.discard(ws)

    @property
    def count(self) -> int:
        return len(self._connections)


async def stream_incidents(manager: ConnectionManager, redis_client, stream: str) -> None:
    """Tail the incidents stream from 'now' and broadcast each new entry."""
    last_id = "$"
    while True:
        try:
            response = await redis_client.xread({stream: last_id}, count=10, block=5000)
        except Exception:  # noqa: BLE001
            await asyncio.sleep(1)
            continue
        for _name, entries in response or []:
            for entry_id, fields in entries:
                last_id = entry_id
                payload = fields.get("event") or fields.get(b"event")
                if payload:
                    await manager.broadcast(
                        payload.decode() if isinstance(payload, bytes) else payload
                    )
