"""GeoIP country lookup behind a Protocol.

The MaxMind database is licence-gated and large, so it must be optional: if the
``.mmdb`` isn't present the service loads a :class:`NullGeoIp` that returns
``None`` for every IP, and enrichment carries on without geo data. Tests use
:class:`StaticGeoIp` with a hand-built map.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Protocol

logger = logging.getLogger(__name__)


class GeoIpLookup(Protocol):
    def country(self, ip: str) -> str | None: ...


class NullGeoIp:
    """No database available — always "unknown". Keeps the pipeline running."""

    def country(self, ip: str) -> str | None:
        return None


class StaticGeoIp:
    """Deterministic lookup from a dict, for tests and offline demos."""

    def __init__(self, mapping: dict[str, str]) -> None:
        self._mapping = mapping

    def country(self, ip: str) -> str | None:
        return self._mapping.get(ip)


class MaxMindGeoIp:
    """Wraps a geoip2 Reader over a GeoLite2-Country database."""

    def __init__(self, reader) -> None:
        self._reader = reader

    def country(self, ip: str) -> str | None:
        try:
            return self._reader.country(ip).country.iso_code
        except Exception:  # noqa: BLE001 - address-not-found etc. are non-fatal
            return None


def load_geoip(db_path: str) -> GeoIpLookup:
    """Factory: real reader if the db exists and geoip2 is installed, else Null."""
    if not Path(db_path).is_file():
        logger.warning("GeoIP database not found at %s; geo enrichment disabled", db_path)
        return NullGeoIp()
    try:
        import geoip2.database

        return MaxMindGeoIp(geoip2.database.Reader(db_path))
    except Exception as exc:  # noqa: BLE001
        logger.warning("failed to load GeoIP database: %s; geo enrichment disabled", exc)
        return NullGeoIp()
