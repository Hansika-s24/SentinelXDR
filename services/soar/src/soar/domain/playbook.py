"""Playbook model + matcher (pure).

A playbook is declarative data: a ``condition`` on the incident and an ordered
list of ``actions``. The engine decides *which* playbooks apply to an incident;
executing their actions is the service's job. Keeping match logic pure means the
"when does this playbook fire" question is testable without any action side
effects.
"""

from __future__ import annotations

from pydantic import BaseModel, Field
from sentinel_core.schema import Incident, Severity


class PlaybookCondition(BaseModel):
    min_risk: int = 0
    severity_in: list[Severity] = Field(default_factory=list)  # any-of
    tags_any: list[str] = Field(default_factory=list)
    tags_all: list[str] = Field(default_factory=list)
    mitre_any: list[str] = Field(default_factory=list)

    def matches(self, incident: Incident) -> bool:
        if incident.risk_score < self.min_risk:
            return False
        if self.severity_in and incident.severity not in self.severity_in:
            return False
        tags = set(incident.tags)
        if self.tags_any and tags.isdisjoint(self.tags_any):
            return False
        if self.tags_all and not set(self.tags_all).issubset(tags):
            return False
        if self.mitre_any:
            tids = {m.technique_id for s in incident.signals for m in s.mitre}
            if tids.isdisjoint(self.mitre_any):
                return False
        return True


class ActionSpec(BaseModel):
    type: str
    params: dict = Field(default_factory=dict)


class Playbook(BaseModel):
    id: str
    title: str
    condition: PlaybookCondition = Field(default_factory=PlaybookCondition)
    actions: list[ActionSpec] = Field(default_factory=list)


class PlaybookEngine:
    def __init__(self, playbooks: list[Playbook]) -> None:
        self._playbooks = playbooks

    @property
    def playbooks(self) -> list[Playbook]:
        return self._playbooks

    def match(self, incident: Incident) -> list[Playbook]:
        """Return every playbook whose condition the incident satisfies."""
        return [pb for pb in self._playbooks if pb.condition.matches(incident)]
