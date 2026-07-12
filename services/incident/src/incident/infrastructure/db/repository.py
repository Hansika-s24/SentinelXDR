"""Repositories: the only place that knows how Incidents/Assets are persisted.

They translate between ORM rows and the domain/wire models, so use cases work
purely in terms of :class:`Incident` / :class:`AssetCriticality` and never see
SQLAlchemy. Swapping the store would touch only this file.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sentinel_core.schema import AssetCriticality, Incident, IncidentStatus, Severity
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .models import AssetRow, IncidentRow

# Statuses in which an incident can still absorb new signals.
_OPEN_STATUSES = ("new", "triaged", "in_progress")


class IncidentRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def add(self, incident: Incident) -> None:
        self._session.add(_to_row(incident))
        await self._session.commit()

    async def update(self, incident: Incident) -> None:
        row = await self._session.get(IncidentRow, str(incident.incident_id))
        if row is None:
            return await self.add(incident)
        _apply(row, incident)
        await self._session.commit()

    async def get(self, incident_id: str) -> Incident | None:
        row = await self._session.get(IncidentRow, incident_id)
        return _to_model(row) if row else None

    async def find_open_for_asset(
        self, hostname: str, within: timedelta
    ) -> Incident | None:
        cutoff = datetime.now(UTC) - within
        stmt = (
            select(IncidentRow)
            .where(
                IncidentRow.asset_hostname == hostname,
                IncidentRow.status.in_(_OPEN_STATUSES),
                IncidentRow.updated_at >= cutoff,
            )
            .order_by(IncidentRow.updated_at.desc())
            .limit(1)
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return _to_model(row) if row else None

    async def list(self, limit: int = 100) -> list[Incident]:
        stmt = select(IncidentRow).order_by(IncidentRow.updated_at.desc()).limit(limit)
        rows = (await self._session.execute(stmt)).scalars().all()
        return [_to_model(r) for r in rows]


class AssetRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def upsert(
        self,
        hostname: str,
        *,
        ip: str | None = None,
        criticality: AssetCriticality = AssetCriticality.MEDIUM,
        owner: str | None = None,
        tags: list[str] | None = None,
    ) -> None:
        row = await self._session.get(AssetRow, hostname)
        if row is None:
            row = AssetRow(hostname=hostname)
            self._session.add(row)
        row.ip = ip
        row.criticality = criticality.value
        row.owner = owner
        row.tags = tags or []
        await self._session.commit()

    async def criticality_for(self, hostname: str) -> AssetCriticality:
        row = await self._session.get(AssetRow, hostname)
        return AssetCriticality(row.criticality) if row else AssetCriticality.MEDIUM

    async def get(self, hostname: str) -> AssetRow | None:
        return await self._session.get(AssetRow, hostname)

    async def list(self) -> list[AssetRow]:
        rows = (await self._session.execute(select(AssetRow))).scalars().all()
        return list(rows)


# -- row <-> model translation -------------------------------------------


def _to_row(incident: Incident) -> IncidentRow:
    return IncidentRow(
        id=str(incident.incident_id),
        title=incident.title,
        status=incident.status.value,
        severity=incident.severity.value,
        risk_score=incident.risk_score,
        asset_hostname=incident.asset_hostname,
        external_ref=incident.external_ref,
        created_at=incident.created_at,
        updated_at=incident.updated_at,
        payload=incident.model_dump(mode="json"),
    )


def _apply(row: IncidentRow, incident: Incident) -> None:
    row.title = incident.title
    row.status = incident.status.value
    row.severity = incident.severity.value
    row.risk_score = incident.risk_score
    row.asset_hostname = incident.asset_hostname
    row.external_ref = incident.external_ref
    row.updated_at = incident.updated_at
    row.payload = incident.model_dump(mode="json")


def _to_model(row: IncidentRow) -> Incident:
    # The JSON payload is the source of truth; promoted columns are projections.
    incident = Incident.model_validate(row.payload)
    incident.status = IncidentStatus(row.status)
    incident.severity = Severity(row.severity)
    incident.external_ref = row.external_ref
    return incident
