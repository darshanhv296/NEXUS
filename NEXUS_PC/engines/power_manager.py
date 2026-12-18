"""Controlled PC shutdown and restart manager for NEXUS."""

from __future__ import annotations

import subprocess
import sys
from typing import Any

from config import AgentConfig
from core.audit import AuditLogger
from core.permissions import PermissionManager


class PowerValidationError(ValueError):
    """Raised when a power request is invalid or violates safety constraints."""


class PowerManager:
    """Executes shutdown/restart only with explicit confirmation and a cancellation window."""

    ALLOWED_ACTIONS = {"shutdown", "restart"}

    def __init__(
        self,
        config: AgentConfig,
        permissions: PermissionManager,
        audit: AuditLogger,
    ) -> None:
        self._config = config
        self._permissions = permissions
        self._audit = audit

    def _validate_action(self, action: str) -> str:
        if not isinstance(action, str) or action.lower() not in self.ALLOWED_ACTIONS:
            raise PowerValidationError(f"Unsupported power action: {action!r}. Only 'shutdown' or 'restart' allowed.")
        return action.lower()

    def _validate_delay(self, delay_sec: int | None) -> int:
        delay = int(delay_sec if delay_sec is not None else self._config.power_default_delay_sec)
        if not (self._config.power_min_delay_sec <= delay <= self._config.power_max_delay_sec):
            raise PowerValidationError(
                f"delay_sec must be between {self._config.power_min_delay_sec} and {self._config.power_max_delay_sec}."
            )
        return delay

    def request_power_action(self, action: str, delay_sec: int | None = None) -> dict[str, Any]:
        """Issue a confirmation token for a shutdown or restart request."""
        act = self._validate_action(action)
        delay = self._validate_delay(delay_sec)
        record = self._permissions.issue_confirmation(
            action=f"power.{act}",
            target="local_machine",
            metadata={"delay_sec": delay},
        )
        self._audit.record(
            operation=f"power.request.{act}",
            status="pending_confirmation",
            details={"delay_sec": delay},
        )
        return {
            "action": act,
            "delay_sec": delay,
            "confirmation_token": record.token,
            "expires_in_sec": self._config.confirmation_ttl_sec,
        }

    def execute_power_action(
        self,
        action: str,
        confirmation_token: str | None,
        delay_sec: int | None = None,
        queued_on_reconnect: bool = False,
    ) -> dict[str, Any]:
        """Execute shutdown or restart after validating confirmation token."""
        if queued_on_reconnect:
            raise PowerValidationError("Power commands cannot be queued for execution after a reconnect.")

        act = self._validate_action(action)
        delay = self._validate_delay(delay_sec)
        self._permissions.consume_confirmation(
            confirmation_token,
            expected_action=f"power.{act}",
            expected_target="local_machine",
        )

        flag = "/s" if act == "shutdown" else "/r"
        cmd = ["shutdown.exe", flag, "/t", str(delay), "/c", f"NEXUS controlled {act}"]
        if sys.platform == "win32":
            subprocess.run(
                cmd,
                check=True,
                shell=False,
                capture_output=True,
                text=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
            )

        self._audit.record(
            operation=f"power.execute.{act}",
            status="scheduled",
            details={"delay_sec": delay, "command": cmd},
        )
        return {"action": act, "scheduled": True, "delay_sec": delay}

    def cancel_power_action(self) -> dict[str, Any]:
        """Abort a pending scheduled Windows shutdown/restart."""
        if sys.platform == "win32":
            subprocess.run(
                ["shutdown.exe", "/a"],
                check=False,
                shell=False,
                capture_output=True,
                text=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
            )
        self._audit.record(operation="power.cancel", status="executed", details={})
        return {"cancelled": True}
