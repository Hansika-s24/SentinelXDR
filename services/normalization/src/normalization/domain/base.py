"""Normalizer abstraction + registry.

Design: each log source gets one :class:`BaseNormalizer` subclass (Strategy).
They self-register via :func:`register`, and the service resolves the right one
by ``SourceSystem`` at runtime. Adding a source = adding one file; no existing
code changes. That's the Open/Closed principle in practice.
"""

from __future__ import annotations

import abc
from datetime import UTC, datetime

from sentinel_core.schema import SourceSystem, UnifiedEvent


class NormalizationError(Exception):
    """Raised when a raw record cannot be normalized (malformed / unexpected)."""


class BaseNormalizer(abc.ABC):
    """Strategy interface. Subclasses declare which source they handle and how
    to turn one raw record into a :class:`UnifiedEvent`."""

    #: The source system this normalizer is responsible for.
    source: SourceSystem

    @abc.abstractmethod
    def normalize(self, raw: dict) -> UnifiedEvent:
        """Convert a single raw record to a UnifiedEvent.

        Implementations must be pure (no I/O) so they are trivially testable
        and safe to run in parallel.
        """

    # -- shared helpers available to all normalizers ----------------------

    @staticmethod
    def parse_timestamp(value: object) -> datetime:
        """Best-effort timestamp parsing across the formats sensors emit:
        ISO-8601 strings (with/without 'Z') and epoch seconds/millis."""
        if isinstance(value, datetime):
            return value if value.tzinfo else value.replace(tzinfo=UTC)
        if isinstance(value, (int, float)):
            # Heuristic: values > 1e12 are milliseconds.
            seconds = value / 1000 if value > 1_000_000_000_000 else value
            return datetime.fromtimestamp(seconds, tz=UTC)
        if isinstance(value, str) and value:
            text = value.replace("Z", "+00:00")
            try:
                dt = datetime.fromisoformat(text)
                return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
            except ValueError:
                pass
        return datetime.now(UTC)


class NormalizerRegistry:
    """Maps a :class:`SourceSystem` to its normalizer instance."""

    def __init__(self) -> None:
        self._normalizers: dict[SourceSystem, BaseNormalizer] = {}

    def register(self, normalizer: BaseNormalizer) -> None:
        self._normalizers[normalizer.source] = normalizer

    def get(self, source: SourceSystem) -> BaseNormalizer:
        try:
            return self._normalizers[source]
        except KeyError as exc:
            raise NormalizationError(
                f"No normalizer registered for source '{source.value}'"
            ) from exc

    def supported(self) -> list[SourceSystem]:
        return sorted(self._normalizers, key=lambda s: s.value)
