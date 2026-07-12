"""Declarative rule engine: YAML rules group related events into Signals.

A rule is data, not code — so detection engineers add coverage by editing YAML,
never by touching Python (Open/Closed). Each rule declares:

* ``match`` — predicates every event must satisfy to be considered.
* ``group_by`` — which key ties events together (host, dest_ip, actor, dedup_key).
* ``threshold`` — how many matching events in a group before a Signal fires.

The engine is pure: :meth:`RuleEngine.evaluate` takes the current window of
events and returns candidate Signals. Scoring and MITRE resolution are layered on
by the service, keeping each concern independently testable.
"""

from __future__ import annotations

from collections import defaultdict

from pydantic import BaseModel, Field
from sentinel_core.schema import (
    EventCategory,
    MitreTechnique,
    Severity,
    Signal,
    UnifiedEvent,
)


class MatchSpec(BaseModel):
    """Predicate set applied to a single event (all present clauses must hold)."""

    category: list[EventCategory] = Field(default_factory=list)  # any-of
    source: list[str] = Field(default_factory=list)  # any-of
    action: str | None = None
    message_contains: str | None = None
    tags_all: list[str] = Field(default_factory=list)  # all required
    tags_any: list[str] = Field(default_factory=list)  # at least one
    min_severity: Severity | None = None

    def matches(self, event: UnifiedEvent) -> bool:
        if self.category and event.category not in self.category:
            return False
        if self.source and event.source.value not in self.source:
            return False
        if self.action and event.action != self.action:
            return False
        if self.message_contains and (
            not event.message
            or self.message_contains.lower() not in event.message.lower()
        ):
            return False
        tags = set(event.tags)
        if self.tags_all and not set(self.tags_all).issubset(tags):
            return False
        if self.tags_any and tags.isdisjoint(self.tags_any):
            return False
        return not (self.min_severity and event.severity < self.min_severity)


class Rule(BaseModel):
    id: str
    title: str
    severity: Severity = Severity.MEDIUM
    mitre: list[str] = Field(default_factory=list)
    group_by: str = "host"  # host | dedup_key | dest_ip | actor
    threshold: int = 1
    match: MatchSpec = Field(default_factory=MatchSpec)

    def group_key(self, event: UnifiedEvent) -> str | None:
        if self.group_by == "host":
            return event.host.hostname or event.host.ip
        if self.group_by == "dedup_key":
            return event.dedup_key()
        if self.group_by == "dest_ip":
            return event.destination_endpoint.ip
        if self.group_by == "src_ip":
            return event.source_endpoint.ip
        if self.group_by == "actor":
            return event.actor.name
        return None


class RuleEngine:
    def __init__(self, rules: list[Rule]) -> None:
        self._rules = rules

    @property
    def rules(self) -> list[Rule]:
        return self._rules

    def evaluate(self, events: list[UnifiedEvent]) -> list[Signal]:
        """Return one candidate Signal per (rule, group) meeting its threshold."""
        signals: list[Signal] = []
        for rule in self._rules:
            matched = [e for e in events if rule.match.matches(e)]
            if not matched:
                continue
            groups: dict[str, list[UnifiedEvent]] = defaultdict(list)
            for event in matched:
                key = rule.group_key(event)
                if key:
                    groups[key].append(event)
            for key, group in groups.items():
                if len(group) >= rule.threshold:
                    signals.append(_build_signal(rule, key, group))
        return signals


def _build_signal(rule: Rule, group_key: str, events: list[UnifiedEvent]) -> Signal:
    ordered = sorted(events, key=lambda e: e.timestamp)
    observables = sorted({o for e in events for o in e.observables})
    # MITRE from the rule plus any source-provided ids already on the events.
    event_tids = [m.technique_id for e in events for m in e.mitre]
    mitre = [
        MitreTechnique(technique_id=t) for t in dict.fromkeys([*rule.mitre, *event_tids])
    ]
    tags = sorted({t for e in events for t in e.tags})
    return Signal(
        rule_id=rule.id,
        title=rule.title,
        severity=rule.severity,
        event_ids=[e.event_id for e in ordered],
        dedup_key=f"{rule.id}:{group_key}",
        observables=observables,
        mitre=mitre,
        first_seen=ordered[0].timestamp,
        last_seen=ordered[-1].timestamp,
        event_count=len(events),
        tags=tags,
    )
