"""Builds a wired SoarService (shared by main and tests)."""

from __future__ import annotations

import httpx

from .application.service import SoarService
from .config import SoarSettings
from .domain.playbook import PlaybookEngine
from .infrastructure.actions import build_actions
from .infrastructure.audit import Database
from .infrastructure.loaders import load_playbooks


def build_service(
    settings: SoarSettings, db: Database, client: httpx.AsyncClient
) -> SoarService:
    engine = PlaybookEngine(load_playbooks(settings.playbooks_path))
    actions = build_actions(settings, client)
    return SoarService(engine=engine, actions=actions, db=db, settings=settings)
