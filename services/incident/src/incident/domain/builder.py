"""Incident construction & merge policy (pure).

Decides how a Signal becomes (or folds into) an Incident:

* Only signals flagged ``incident-candidate`` by the correlation scorer are
  incident-worthy — the score threshold lives in one place, upstream.
* A new incident's severity/risk mirror the triggering signal.
* Merging an additional signal recomputes severity (max) and risk (max), extends
  observables/tags, and rebuilds the timeline — so an incident always reflects
  the union of everything correlated to it.

No I/O: the caller decides *whether* an open incident exists to merge into.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sentinel_core.schema import (
    Incident,
    Severity,
    Signal,
)

from .timeline import build_timeline

INCIDENT_CANDIDATE_TAG = "incident-candidate"


def _higher(a: Severity, b: Severity) -> Severity:
    """Return the more severe of two levels.

    We cannot use ``max()`` here: ``Severity`` is ``(str, Enum)``, so ``>`` uses
    str's alphabetical comparison ("critical" < "medium"), not our intended
    order. Comparing ``.score`` is the correct, explicit ordering.
    """
    return a if a.score >= b.score else b


def is_incident_worthy(signal: Signal) -> bool:
    return INCIDENT_CANDIDATE_TAG in signal.tags


def asset_for(signal: Signal) -> str | None:
    """Best-effort primary asset from a signal's dedup_key (``rule:group``)."""
    if signal.dedup_key and ":" in signal.dedup_key:
        return signal.dedup_key.split(":", 1)[1]
    return None


def create_incident(signal: Signal) -> Incident:
    """Build a fresh incident from a single incident-worthy signal."""
    incident = Incident(
        title=signal.title,
        severity=signal.severity,
        risk_score=signal.risk_score,
        signals=[signal],
        asset_hostname=asset_for(signal),
        observables=list(signal.observables),
        tags=[t for t in signal.tags if t != INCIDENT_CANDIDATE_TAG],
    )
    incident.timeline = build_timeline(incident.signals)
    return incident


def merge_signal(incident: Incident, signal: Signal) -> Incident:
    """Fold another signal into an existing incident, recomputing aggregates."""
    if any(s.signal_id == signal.signal_id for s in incident.signals):
        return incident  # idempotent: never add the same signal twice
    incident.signals.append(signal)
    incident.severity = _higher(incident.severity, signal.severity)
    incident.risk_score = max(incident.risk_score, signal.risk_score)
    incident.observables = sorted({*incident.observables, *signal.observables})
    incident.tags = sorted(
        {*incident.tags, *[t for t in signal.tags if t != INCIDENT_CANDIDATE_TAG]}
    )
    incident.timeline = build_timeline(incident.signals)
    incident.updated_at = datetime.now(UTC)
    return incident
