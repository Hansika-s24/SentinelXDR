"""Load YAML playbooks from disk into Playbook models (defensive: a bad file logs
and is skipped rather than crashing SOAR on boot)."""

from __future__ import annotations

import logging
from pathlib import Path

import yaml

from ..domain.playbook import Playbook

logger = logging.getLogger(__name__)


def load_playbooks(path: str) -> list[Playbook]:
    directory = Path(path)
    if not directory.exists():
        logger.warning("playbooks path %s missing; none loaded", path)
        return []
    playbooks: list[Playbook] = []
    for file in sorted([*directory.glob("*.yaml"), *directory.glob("*.yml")]):
        try:
            for doc in yaml.safe_load(file.read_text()) or []:
                playbooks.append(Playbook.model_validate(doc))
        except Exception:  # noqa: BLE001
            logger.exception("failed to load playbooks from %s", file)
    logger.info("loaded %d playbooks", len(playbooks))
    return playbooks
