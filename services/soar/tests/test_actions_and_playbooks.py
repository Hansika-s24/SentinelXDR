"""The safety model is the most important thing to test here: destructive
actions must be dry-run unless BOTH the master switch and their own flag are on."""

from __future__ import annotations

import pytest
from soar.domain.action import ActionContext, ActionStatus
from soar.domain.playbook import Playbook, PlaybookEngine
from soar.infrastructure.actions import BlockIpAction, DiscordNotify

from .conftest import incident, mock_client

pytestmark = pytest.mark.anyio


def _ctx(inc, *, enabled=False, per=None, params=None):
    return ActionContext(
        incident=inc,
        params=params or {},
        actions_enabled=enabled,
        per_action_enabled=per or {},
    )


async def test_block_ip_is_dry_run_by_default():
    action = BlockIpAction.__new__(BlockIpAction)  # bypass ctor; not needed for dry-run
    action._settings = None
    action._client = None
    result = await action.execute(_ctx(incident()))
    assert result.status is ActionStatus.DRY_RUN
    assert result.dry_run is True
    assert "45.155.205.233" in result.detail  # shows what it WOULD block


async def test_block_ip_stays_dry_run_without_its_own_flag():
    action = BlockIpAction.__new__(BlockIpAction)
    action._settings = None
    action._client = None
    # master switch on, but enable_block_ip missing -> still dry-run.
    result = await action.execute(_ctx(incident(), enabled=True, per={"block_ip": False}))
    assert result.dry_run is True


async def test_block_ip_executes_only_when_fully_enabled():
    from soar.config import SoarSettings

    calls: list = []
    settings = SoarSettings(firewall_api_url="http://fw.local")
    action = BlockIpAction(settings, mock_client(calls))
    result = await action.execute(_ctx(incident(), enabled=True, per={"block_ip": True}))
    assert result.status is ActionStatus.EXECUTED
    assert result.dry_run is False
    assert any("/block" in u for u in calls)


async def test_notification_delivers_when_enabled():
    calls: list = []
    action = DiscordNotify("http://discord.webhook", mock_client(calls))
    result = await action.execute(_ctx(incident(), enabled=True))
    assert result.status is ActionStatus.EXECUTED
    assert calls  # posted to the webhook


def test_playbook_condition_matching():
    engine = PlaybookEngine(
        [
            Playbook.model_validate(
                {"id": "P", "title": "t", "condition": {"min_risk": 80}, "actions": []}
            )
        ]
    )
    assert engine.match(incident(risk=90))  # over threshold
    assert not engine.match(incident(risk=50))  # under threshold
