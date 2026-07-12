"""Deterministic templated report — the safety net when the LLM is unavailable,
times out, or returns something that won't validate.

Pure and reproducible: built entirely from the incident's own structured data.
It's less fluent than the model, but it's always correct and always available,
which is what makes the whole service safe to depend on.
"""

from __future__ import annotations

from sentinel_core.schema import Incident

from .report import AnalystReport

# A rough tactic ordering so the templated attack path reads like a kill chain.
_TACTIC_ORDER = [
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "command-and-control",
    "exfiltration",
    "impact",
]


def templated_report(incident: Incident) -> AnalystReport:
    techniques = [m for s in incident.signals for m in s.mitre]
    ordered = sorted(
        techniques,
        key=lambda m: _TACTIC_ORDER.index(m.tactic) if m.tactic in _TACTIC_ORDER else 99,
    )
    path = [
        f"{(m.tactic or 'unknown').replace('-', ' ').title()} "
        f"({m.technique_name or m.technique_id})"
        for m in ordered
    ]

    rules = ", ".join(s.rule_id for s in incident.signals)
    summary = (
        f"Incident '{incident.title}' on {incident.asset_hostname or 'an unknown host'} "
        f"scored {incident.risk_score}/100 ({incident.severity.value}). "
        f"Triggered by {len(incident.signals)} correlated signal(s) ({rules}). "
        f"{len(incident.observables)} observable(s) involved."
    )

    actions = ["Review the incident timeline and correlated events."]
    if "intel:malicious" in incident.tags and incident.observables:
        iocs = ", ".join(incident.observables[:3])
        actions.append(f"Block/deny the malicious observables ({iocs}).")
    if incident.asset_hostname:
        actions.append(f"Isolate and triage host {incident.asset_hostname}.")
    actions.append("Confirm containment and update the case status.")

    return AnalystReport(
        summary=summary,
        likely_attack_path=path,
        recommended_actions=actions,
        confidence=0.4,  # honest: a template is lower-confidence than analysis
        generated_by_fallback=True,
    )
