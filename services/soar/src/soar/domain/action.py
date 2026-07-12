"""The Action contract and a safe-by-construction base.

Every playbook step is an Action behind this Protocol, so each is unit-testable
and swappable. The base enforces the safety model in one place:

* Nothing runs for real unless the master switch ``soar_actions_enabled`` is on.
* Destructive actions ALSO require their own per-action enable flag.
* Otherwise the action is **dry-run**: it records what it *would* have done to the
  audit trail and returns success, with zero side effects.

Subclasses implement only ``_perform`` (the real side effect) and declare whether
they're destructive. They never decide dry-run themselves — that's centralised
here so a new action can't accidentally be unsafe.
"""

from __future__ import annotations

import abc
from dataclasses import dataclass, field
from enum import Enum
from typing import Protocol, runtime_checkable

from sentinel_core.schema import Incident


class ActionStatus(str, Enum):
    EXECUTED = "executed"
    DRY_RUN = "dry_run"
    SKIPPED = "skipped"  # not enabled / not applicable
    FAILED = "failed"


@dataclass(slots=True)
class ActionContext:
    """Everything an action needs: the incident, its step params, and the safety
    flags resolved from settings."""

    incident: Incident
    params: dict = field(default_factory=dict)
    actions_enabled: bool = False
    per_action_enabled: dict[str, bool] = field(default_factory=dict)


@dataclass(slots=True)
class ActionResult:
    action: str
    status: ActionStatus
    detail: str
    dry_run: bool = False


@runtime_checkable
class Action(Protocol):
    name: str
    destructive: bool

    async def execute(self, ctx: ActionContext) -> ActionResult: ...


class BaseAction(abc.ABC):
    name: str = "base"
    destructive: bool = False

    async def execute(self, ctx: ActionContext) -> ActionResult:
        """Resolve the safety gate, then either perform or dry-run."""
        if not self._is_live(ctx):
            reason = self._why_not_live(ctx)
            return ActionResult(
                action=self.name,
                status=ActionStatus.DRY_RUN,
                dry_run=True,
                detail=f"[dry-run] would {self._intent(ctx)} ({reason})",
            )
        try:
            detail = await self._perform(ctx)
            return ActionResult(
                action=self.name, status=ActionStatus.EXECUTED, detail=detail
            )
        except Exception as exc:  # noqa: BLE001 - report, never crash the playbook
            return ActionResult(
                action=self.name,
                status=ActionStatus.FAILED,
                detail=f"action failed: {exc}",
            )

    def _is_live(self, ctx: ActionContext) -> bool:
        if not ctx.actions_enabled:
            return False
        # Destructive actions additionally require their own explicit enable flag.
        return not (
            self.destructive and not ctx.per_action_enabled.get(self.name, False)
        )

    def _why_not_live(self, ctx: ActionContext) -> str:
        if not ctx.actions_enabled:
            return "soar_actions_enabled=false"
        return f"enable_{self.name}=false"

    @abc.abstractmethod
    async def _perform(self, ctx: ActionContext) -> str:
        """Do the real side effect; return a human-readable detail string."""

    @abc.abstractmethod
    def _intent(self, ctx: ActionContext) -> str:
        """Describe what this action would do, for the dry-run audit line."""
