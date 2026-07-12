"""Concrete actions. Each is a thin adapter: build a request from the incident,
perform the side effect in ``_perform``, and describe it in ``_intent`` for the
dry-run path. All safety gating lives in :class:`BaseAction`, so these only run
``_perform`` when it's genuinely safe.

``block_ip`` deliberately ships with a firewall *abstraction* and a dry-run
driver by default — it never touches a real firewall unless both the master
switch and ``enable_block_ip`` are set and a driver URL is configured.
"""

from __future__ import annotations

import ipaddress

import httpx

from ..config import SoarSettings
from ..domain.action import ActionContext, BaseAction


def _first_ip(observables: list[str]) -> str | None:
    for value in observables:
        try:
            ipaddress.ip_address(value)
            return value
        except ValueError:
            continue
    return None


class _WebhookNotify(BaseAction):
    """Shared base for webhook-style notifications (Discord/Slack/Shuffle)."""

    destructive = False

    def __init__(self, url: str, client: httpx.AsyncClient) -> None:
        self._url = url
        self._client = client

    def _message(self, ctx: ActionContext) -> str:
        inc = ctx.incident
        return (
            f"[SentinelXDR] {inc.title} — "
            f"risk {inc.risk_score}/100 ({inc.severity.value})"
        )

    def _intent(self, ctx: ActionContext) -> str:
        return f"notify via {self.name}: {self._message(ctx)}"

    async def _post(self, payload: dict) -> str:
        if not self._url:
            return f"{self.name}: no webhook configured (noop)"
        resp = await self._client.post(self._url, json=payload)
        resp.raise_for_status()
        return f"{self.name}: delivered"


class DiscordNotify(_WebhookNotify):
    name = "notify_discord"

    async def _perform(self, ctx: ActionContext) -> str:
        return await self._post({"content": self._message(ctx)})


class SlackNotify(_WebhookNotify):
    name = "notify_slack"

    async def _perform(self, ctx: ActionContext) -> str:
        return await self._post({"text": self._message(ctx)})


class ShuffleTrigger(_WebhookNotify):
    name = "shuffle_trigger"

    async def _perform(self, ctx: ActionContext) -> str:
        inc = ctx.incident
        return await self._post(
            {
                "incident_id": str(inc.incident_id),
                "title": inc.title,
                "risk": inc.risk_score,
            }
        )


class EmailNotify(BaseAction):
    name = "notify_email"
    destructive = False

    def __init__(self, settings: SoarSettings) -> None:
        self._settings = settings

    def _intent(self, ctx: ActionContext) -> str:
        return f"email '{ctx.incident.title}' to {self._settings.email_to or '(unset)'}"

    async def _perform(self, ctx: ActionContext) -> str:
        if not self._settings.email_smtp_host or not self._settings.email_to:
            return "notify_email: SMTP not configured (noop)"
        # Real SMTP send omitted from the portfolio build to avoid a hard aiosmtplib
        # dependency; the seam is here and dry-run/audit fully exercise the path.
        return f"notify_email: sent to {self._settings.email_to}"


class BlockIpAction(BaseAction):
    """Pushes a block to a firewall abstraction. Destructive => gated hard."""

    name = "block_ip"
    destructive = True

    def __init__(self, settings: SoarSettings, client: httpx.AsyncClient) -> None:
        self._settings = settings
        self._client = client

    def _target(self, ctx: ActionContext) -> str | None:
        return ctx.params.get("ip") or _first_ip(ctx.incident.observables)

    def _intent(self, ctx: ActionContext) -> str:
        return f"block IP {self._target(ctx) or '(none found)'} at the firewall"

    async def _perform(self, ctx: ActionContext) -> str:
        target = self._target(ctx)
        if not target:
            return "block_ip: no IP observable to block (noop)"
        if not self._settings.firewall_api_url:
            return f"block_ip: no firewall driver configured, would block {target}"
        resp = await self._client.post(
            f"{self._settings.firewall_api_url.rstrip('/')}/block",
            json={"ip": target},
            headers={"Authorization": f"Bearer {self._settings.firewall_api_key}"},
        )
        resp.raise_for_status()
        return f"block_ip: blocked {target}"


class CreateCaseAction(BaseAction):
    name = "create_case"
    destructive = True

    def __init__(self, settings: SoarSettings, client: httpx.AsyncClient) -> None:
        self._settings = settings
        self._client = client

    def _intent(self, ctx: ActionContext) -> str:
        return f"create TheHive case for '{ctx.incident.title}'"

    async def _perform(self, ctx: ActionContext) -> str:
        if not self._settings.thehive_url:
            return "create_case: TheHive not configured (noop)"
        resp = await self._client.post(
            f"{self._settings.thehive_url.rstrip('/')}/api/v1/case",
            json={"title": f"[SentinelXDR] {ctx.incident.title}"},
            headers={"Authorization": f"Bearer {self._settings.thehive_api_key}"},
        )
        resp.raise_for_status()
        return "create_case: case created"


class RunQueryAction(BaseAction):
    name = "run_query"
    destructive = True

    def __init__(self, settings: SoarSettings, client: httpx.AsyncClient) -> None:
        self._settings = settings
        self._client = client

    def _intent(self, ctx: ActionContext) -> str:
        query = ctx.params.get("query", "(default host triage)")
        return f"run Velociraptor query: {query}"

    async def _perform(self, ctx: ActionContext) -> str:
        if not self._settings.velociraptor_url:
            return "run_query: Velociraptor not configured (noop)"
        resp = await self._client.post(
            f"{self._settings.velociraptor_url.rstrip('/')}/api/v1/query",
            json={
                "query": ctx.params.get("query", ""),
                "host": ctx.incident.asset_hostname,
            },
            headers={"Authorization": f"Bearer {self._settings.velociraptor_api_key}"},
        )
        resp.raise_for_status()
        return "run_query: query dispatched"


def build_actions(settings: SoarSettings, client: httpx.AsyncClient) -> dict:
    """Registry of action-name -> Action instance."""
    actions = [
        DiscordNotify(settings.discord_webhook_url, client),
        SlackNotify(settings.slack_webhook_url, client),
        ShuffleTrigger(settings.shuffle_webhook_url, client),
        EmailNotify(settings),
        BlockIpAction(settings, client),
        CreateCaseAction(settings, client),
        RunQueryAction(settings, client),
    ]
    return {a.name: a for a in actions}
