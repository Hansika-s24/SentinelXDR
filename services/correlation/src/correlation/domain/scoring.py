"""Transparent risk scoring.

The whole point: never return a bare number. :func:`score_signal` returns a
:class:`RiskBreakdown` listing every contribution and its reason, so a 0-100
score can always be explained to (and challenged by) an analyst.

Inputs combined:
* **severity seed** — the event severity's base points (from ``Severity.score``).
* **intel** — how many observables came back malicious/suspicious.
* **asset criticality** — a bonus for activity on important assets.
* **frequency** — more correlated events => more confidence it's real.

Pure function, no I/O; the caller supplies the already-known asset criticality.
"""

from __future__ import annotations

from sentinel_core.schema import (
    AssetCriticality,
    RiskBreakdown,
    RiskComponent,
    Severity,
    UnifiedEvent,
)


def score_signal(
    events: list[UnifiedEvent],
    *,
    seed_severity: Severity,
    asset_criticality: AssetCriticality = AssetCriticality.MEDIUM,
) -> RiskBreakdown:
    """Compute an explainable 0-100 score for a group of correlated events."""
    components: list[RiskComponent] = []

    # 1) Severity seed — the base signal strength.
    seed = seed_severity.score
    components.append(
        RiskComponent(
            name="severity_seed",
            points=seed,
            detail=f"seed severity '{seed_severity.value}' contributes {seed}",
        )
    )

    # 2) Intel — count malicious/suspicious signals across the events' tags.
    malicious = sum(1 for e in events if "intel:malicious" in e.tags)
    suspicious = sum(1 for e in events if "intel:suspicious" in e.tags)
    if malicious:
        pts = min(malicious * 15, 30)
        components.append(
            RiskComponent(
                name="intel_malicious",
                points=pts,
                detail=f"{malicious} event(s) tied to known-malicious intel (+{pts})",
            )
        )
    if suspicious:
        pts = min(suspicious * 7, 15)
        components.append(
            RiskComponent(
                name="intel_suspicious",
                points=pts,
                detail=f"{suspicious} event(s) tied to suspicious intel (+{pts})",
            )
        )

    # 3) Asset criticality — same activity matters more on a crown-jewel host.
    bonus = asset_criticality.bonus
    if bonus:
        components.append(
            RiskComponent(
                name="asset_criticality",
                points=bonus,
                detail=f"target asset criticality '{asset_criticality.value}' (+{bonus})",
            )
        )

    # 4) Frequency — corroboration from repeated correlated events.
    extra = max(len(events) - 1, 0)
    if extra:
        pts = min(extra * 3, 15)
        components.append(
            RiskComponent(
                name="event_frequency",
                points=pts,
                detail=f"{len(events)} correlated events add confidence (+{pts})",
            )
        )

    total = min(sum(c.points for c in components), 100)
    return RiskBreakdown(total=total, components=components)
