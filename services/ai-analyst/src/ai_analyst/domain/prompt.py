"""Strict prompt construction (pure).

The prompt does three things deliberately: (1) pins the model to the role of a
SOC analyst, (2) feeds it only the structured incident facts (no free web, no
speculation invited), and (3) demands JSON matching our schema. Grounding the
model in the incident's own signals/MITRE/observables is what keeps summaries
factual rather than invented.
"""

from __future__ import annotations

from sentinel_core.schema import Incident

_SYSTEM = (
    "You are a senior SOC analyst. Summarize the security incident below for an "
    "incident responder. Be concise and factual; use ONLY the provided data. Do "
    "not invent hosts, IPs, or techniques that are not present.\n\n"
    "Respond with a SINGLE JSON object and nothing else, matching exactly:\n"
    "{\n"
    '  "summary": "2-4 sentence plain-English summary",\n'
    '  "likely_attack_path": ["Tactic (Txxxx)", "..."],\n'
    '  "recommended_actions": ["action 1", "action 2"],\n'
    '  "confidence": 0.0-1.0\n'
    "}"
)


def build_prompt(incident: Incident) -> str:
    """Render the incident into the grounded, JSON-demanding prompt."""
    lines = [
        _SYSTEM,
        "\n--- INCIDENT ---",
        f"Title: {incident.title}",
        f"Severity: {incident.severity.value}  Risk: {incident.risk_score}/100",
        f"Asset: {incident.asset_hostname or 'unknown'}",
        f"Observables: {', '.join(incident.observables) or 'none'}",
        "Signals:",
    ]
    for signal in incident.signals:
        techniques = ", ".join(
            f"{m.technique_name or m.technique_id} ({m.technique_id})"
            for m in signal.mitre
        )
        lines.append(
            f"  - [{signal.rule_id}] {signal.title} "
            f"(risk {signal.risk_score}); ATT&CK: {techniques or 'n/a'}"
        )
    lines.append("\nReturn only the JSON object.")
    return "\n".join(lines)
