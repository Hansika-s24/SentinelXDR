"""Reusable entity sub-models composed into :class:`UnifiedEvent`.

Every field is optional: no single sensor populates all of them, and forcing
required fields would make normalization brittle. Downstream services should
treat missing data as "unknown", never as "false".
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class _Entity(BaseModel):
    """Base config shared by all entity models."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Host(_Entity):
    hostname: str | None = None
    ip: str | None = None
    os: str | None = None
    domain: str | None = None


class NetworkEndpoint(_Entity):
    ip: str | None = None
    port: int | None = Field(default=None, ge=0, le=65535)
    domain: str | None = None
    geo_country: str | None = None  # populated later by the GeoIP enricher


class Actor(_Entity):
    """A user or service principal involved in the event."""

    name: str | None = None
    domain: str | None = None
    sid: str | None = None  # Windows SID, useful for AD correlation


class Process(_Entity):
    name: str | None = None
    pid: int | None = None
    command_line: str | None = None
    parent_name: str | None = None
    parent_pid: int | None = None
    # hash algo -> value, e.g. {"sha256": "..."}; keys lowercased on ingest.
    hashes: dict[str, str] = Field(default_factory=dict)


class FileInfo(_Entity):
    name: str | None = None
    path: str | None = None
    hashes: dict[str, str] = Field(default_factory=dict)


class NetworkInfo(_Entity):
    protocol: str | None = None       # dns, http, tls...
    transport: str | None = None      # tcp, udp, icmp
    bytes_sent: int | None = Field(default=None, ge=0)
    bytes_received: int | None = Field(default=None, ge=0)


class MitreTechnique(_Entity):
    technique_id: str                 # e.g. "T1059.001"
    technique_name: str | None = None
    tactic: str | None = None         # e.g. "execution"
