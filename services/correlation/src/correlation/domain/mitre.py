"""MITRE ATT&CK enrichment.

Given technique IDs (from a matched rule and/or from source-provided IDs already
on the event), resolve each to its name + tactic using an offline technique map.
The map is a vendored subset of the official ATT&CK STIX data so tests and CI run
with no network; :func:`load_technique_map` documents how to regenerate it from
``mitreattack-python`` for full coverage.

Pure: the mapper is a lookup, no I/O.
"""

from __future__ import annotations

from sentinel_core.schema import MitreTechnique


class MitreMapper:
    def __init__(self, techniques: dict[str, dict]) -> None:
        # techniques: {"T1059.001": {"name": "PowerShell", "tactic": "execution"}}
        self._techniques = techniques

    def resolve(self, technique_id: str) -> MitreTechnique:
        """Resolve one id to a full technique, tolerating unknown ids so a rule
        can reference a technique the vendored subset doesn't have yet."""
        meta = self._techniques.get(technique_id, {})
        return MitreTechnique(
            technique_id=technique_id,
            technique_name=meta.get("name"),
            tactic=meta.get("tactic"),
        )

    def enrich(self, technique_ids: list[str]) -> list[MitreTechnique]:
        """Resolve many ids, de-duplicated and order-stable."""
        seen: set[str] = set()
        out: list[MitreTechnique] = []
        for tid in technique_ids:
            if tid and tid not in seen:
                seen.add(tid)
                out.append(self.resolve(tid))
        return out
