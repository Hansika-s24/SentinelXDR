"""Redis Streams consumer-group helper shared by every pipeline stage.

Why it lives here and takes a *duck-typed* client: ``sentinel_core`` must stay
dependency-light (pydantic only) so any service can import it without pulling a
redis client into its own test environment. Every method this helper calls
(``xgroup_create``, ``xreadgroup``, ``xack``, ``xadd``) is part of the
``redis.asyncio`` API, but we never import redis here — tests inject a fake
client that records calls. That is dependency inversion applied to infrastructure.

Consumer groups (not plain XREAD) are deliberate: they give at-least-once
delivery with acknowledgements, so a stage can crash mid-batch and another
replica reprocesses the un-acked entries instead of dropping them.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any, Protocol


class RedisStreamClient(Protocol):
    """The slice of ``redis.asyncio.Redis`` this module needs. Anything that
    satisfies these signatures (including a test fake) works."""

    async def xgroup_create(
        self, name: str, groupname: str, id: str = ..., mkstream: bool = ...
    ) -> Any: ...

    async def xreadgroup(
        self,
        groupname: str,
        consumername: str,
        streams: dict[str, str],
        count: int | None = ...,
        block: int | None = ...,
    ) -> Any: ...

    async def xack(self, name: str, groupname: str, *ids: str) -> Any: ...

    async def xadd(self, name: str, fields: dict, *args: Any, **kwargs: Any) -> Any: ...


@dataclass(slots=True)
class StreamMessage:
    """One entry read from a stream: its id and decoded field mapping."""

    id: str
    fields: dict[str, str]


class StreamConsumer:
    """Reads a stream as part of a named consumer group and acks processed ids.

    Usage::

        consumer = StreamConsumer(redis, stream, group="enrichment", name="worker-1")
        await consumer.ensure_group()
        async for msg in consumer.read():
            handle(msg.fields["event"])
            await consumer.ack(msg.id)
    """

    def __init__(
        self,
        client: RedisStreamClient,
        stream: str,
        group: str,
        consumer: str,
        *,
        batch_size: int = 50,
        block_ms: int = 2000,
    ) -> None:
        self._client = client
        self._stream = stream
        self._group = group
        self._consumer = consumer
        self._batch = batch_size
        self._block = block_ms

    async def ensure_group(self) -> None:
        """Create the consumer group, tolerating "already exists".

        ``mkstream=True`` also creates the stream if the upstream stage hasn't
        published yet, so start-up ordering between services doesn't matter.
        """
        try:
            await self._client.xgroup_create(
                self._stream, self._group, id="0", mkstream=True
            )
        except Exception as exc:  # noqa: BLE001 - redis raises a generic error here
            # BUSYGROUP => the group already exists, which is the normal case on
            # every restart. Any other error is real and must propagate.
            if "BUSYGROUP" not in str(exc):
                raise

    async def read(self) -> AsyncIterator[StreamMessage]:
        """Yield new messages for this consumer. One poll cycle; call in a loop.

        Blocks up to ``block_ms`` for new entries, then returns empty — the
        caller's outer loop decides whether to keep going, which keeps shutdown
        responsive.
        """
        response = await self._client.xreadgroup(
            self._group,
            self._consumer,
            {self._stream: ">"},
            count=self._batch,
            block=self._block,
        )
        if not response:
            return
        for _stream_name, entries in response:
            for entry_id, fields in entries:
                yield StreamMessage(id=_as_str(entry_id), fields=_decode(fields))

    async def ack(self, message_id: str) -> None:
        await self._client.xack(self._stream, self._group, message_id)


class StreamProducer:
    """Publishes a single JSON payload per entry onto a stream.

    Mirrors the normalization service's publisher: one ``{key: json}`` field per
    entry keeps the stream schema stable as models evolve — consumers always
    ``model_validate_json`` the value.
    """

    def __init__(
        self, client: RedisStreamClient, stream: str, field: str = "event"
    ) -> None:
        self._client = client
        self._stream = stream
        self._field = field

    async def publish_json(self, payload: str) -> None:
        await self._client.xadd(self._stream, {self._field: payload})


def _as_str(value: Any) -> str:
    return value.decode() if isinstance(value, bytes) else str(value)


def _decode(fields: Any) -> dict[str, str]:
    """Normalise field maps whether the client decodes responses or not."""
    return {_as_str(k): _as_str(v) for k, v in dict(fields).items()}
