"""Load YAML rules and the vendored ATT&CK technique map from disk.

Kept in infrastructure (not domain) because it's I/O. Both loaders are
defensive: a malformed rule file or missing data file degrades to an empty set
with a log line rather than crashing the service on boot.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

import yaml

from ..domain.rules import Rule

logger = logging.getLogger(__name__)


def load_rules(rules_path: str) -> list[Rule]:
    """Load every ``*.yaml``/``*.yml`` under ``rules_path`` into Rule models."""
    path = Path(rules_path)
    if not path.exists():
        logger.warning("rules path %s does not exist; no rules loaded", rules_path)
        return []
    rules: list[Rule] = []
    for file in sorted([*path.glob("*.yaml"), *path.glob("*.yml")]):
        try:
            docs = yaml.safe_load(file.read_text()) or []
            for doc in docs:
                rules.append(Rule.model_validate(doc))
        except Exception:  # noqa: BLE001 - one bad file shouldn't sink the rest
            logger.exception("failed to load rules from %s", file)
    logger.info("loaded %d correlation rules", len(rules))
    return rules


def load_technique_map(data_path: str) -> dict[str, dict]:
    """Load the technique_id -> {name, tactic} map.

    Regenerate the full map from the official STIX bundle with::

        from mitreattack.stix20 import MitreAttackData
        data = MitreAttackData("enterprise-attack.json")
        {t.external_references[0].external_id:
            {"name": t.name, "tactic": t.kill_chain_phases[0].phase_name}
         for t in data.get_techniques()}

    The vendored subset keeps CI offline; swap in the full file for coverage.
    """
    path = Path(data_path)
    if not path.is_file():
        logger.warning(
            "ATT&CK data %s not found; techniques won't resolve names", data_path
        )
        return {}
    try:
        return json.loads(path.read_text())
    except Exception:  # noqa: BLE001
        logger.exception("failed to load ATT&CK data from %s", data_path)
        return {}
