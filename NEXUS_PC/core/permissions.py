"""Permission model, operation allowlisting, emergency stop, and confirmation tokens."""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable


class PermissionScope(str, Enum):
    """Coarse permission scopes for NEXUS operations."""

    STATUS_READ = "status:read"
    CAPTURE_READ = "capture:read"
    INPUT_CONTROL = "input:control"
    APP_CONTROL = "app:control"
    PROJECT_MANAGE = "project:manage"
    COMMAND_RUN = "command:run"
    COMMAND_INSTALL = "command:install"
    TASK_MANAGE = "task:manage"
    FILE_READ = "file:read"
    FILE_WRITE = "file:write"
    FILE_DELETE = "file:delete"
    POWER_CONTROL = "power:control"
    SECURITY_CONTROL = "security:control"


# Explicit operation allowlist -> required scope
OPERATION_SCOPES: dict[str, PermissionScope] = {
    "agent.status": PermissionScope.STATUS_READ,
    "agent.audit": PermissionScope.STATUS_READ,
    "auth.session_status": PermissionScope.STATUS_READ,
    "auth.heartbeat": PermissionScope.STATUS_READ,
    "auth.disconnect": PermissionScope.STATUS_READ,
    "desktop.capture": PermissionScope.CAPTURE_READ,
    "desktop.capture_to_file": PermissionScope.CAPTURE_READ,
    "desktop.stream_start": PermissionScope.CAPTURE_READ,
    "desktop.stream_stop": PermissionScope.CAPTURE_READ,
    "video.stream_start": PermissionScope.CAPTURE_READ,
    "video.stream_stop": PermissionScope.CAPTURE_READ,
    "video.request_keyframe": PermissionScope.CAPTURE_READ,
    "desktop.display_info": PermissionScope.CAPTURE_READ,
    "mouse.move": PermissionScope.INPUT_CONTROL,
    "mouse.move_relative": PermissionScope.INPUT_CONTROL,
    "mouse.click": PermissionScope.INPUT_CONTROL,
    "mouse.double_click": PermissionScope.INPUT_CONTROL,
    "mouse.scroll": PermissionScope.INPUT_CONTROL,
    "mouse.press": PermissionScope.INPUT_CONTROL,
    "mouse.release": PermissionScope.INPUT_CONTROL,
    "mouse.drag": PermissionScope.INPUT_CONTROL,
    "mouse.release_all": PermissionScope.INPUT_CONTROL,
    "keyboard.type": PermissionScope.INPUT_CONTROL,
    "keyboard.press": PermissionScope.INPUT_CONTROL,
    "keyboard.release": PermissionScope.INPUT_CONTROL,
    "keyboard.shortcut": PermissionScope.INPUT_CONTROL,
    "keyboard.release_all": PermissionScope.INPUT_CONTROL,
    "app.list_windows": PermissionScope.APP_CONTROL,
    "app.focus": PermissionScope.APP_CONTROL,
    "app.minimize": PermissionScope.APP_CONTROL,
    "app.maximize": PermissionScope.APP_CONTROL,
    "app.restore": PermissionScope.APP_CONTROL,
    "app.close": PermissionScope.APP_CONTROL,
    "app.search": PermissionScope.APP_CONTROL,
    "app.list": PermissionScope.APP_CONTROL,
    "app.refresh": PermissionScope.APP_CONTROL,
    "app.icon": PermissionScope.APP_CONTROL,
    "app.launch": PermissionScope.APP_CONTROL,
    "app.capture_window": PermissionScope.CAPTURE_READ,
    "app.status": PermissionScope.APP_CONTROL,
    "app.vscode_status": PermissionScope.APP_CONTROL,
    "app.vscode_open": PermissionScope.APP_CONTROL,
    "app.browser_status": PermissionScope.APP_CONTROL,
    "app.browser_navigate": PermissionScope.APP_CONTROL,
    "project.register": PermissionScope.PROJECT_MANAGE,
    "project.list": PermissionScope.PROJECT_MANAGE,
    "project.remove": PermissionScope.PROJECT_MANAGE,
    "command.list_types": PermissionScope.COMMAND_RUN,
    "command.run": PermissionScope.COMMAND_RUN,
    "terminal.session_start": PermissionScope.COMMAND_RUN,
    "terminal.input": PermissionScope.COMMAND_RUN,
    "terminal.output": PermissionScope.COMMAND_RUN,
    "terminal.list": PermissionScope.COMMAND_RUN,
    "terminal.close": PermissionScope.COMMAND_RUN,
    "task.status": PermissionScope.TASK_MANAGE,
    "task.output": PermissionScope.TASK_MANAGE,
    "task.send_input": PermissionScope.TASK_MANAGE,
    "task.list": PermissionScope.TASK_MANAGE,
    "task.cancel": PermissionScope.TASK_MANAGE,
    "power.request": PermissionScope.POWER_CONTROL,
    "power.execute": PermissionScope.POWER_CONTROL,
    "power.cancel": PermissionScope.POWER_CONTROL,
    "security.emergency_stop": PermissionScope.SECURITY_CONTROL,
    "security.clear_emergency_stop": PermissionScope.SECURITY_CONTROL,
    "security.set_input_enabled": PermissionScope.SECURITY_CONTROL,
    "security.request_confirmation": PermissionScope.SECURITY_CONTROL,
    "security.pair_status": PermissionScope.STATUS_READ,
    "security.permissions": PermissionScope.STATUS_READ,
    "security.health": PermissionScope.STATUS_READ,
}


LOCAL_APPROVAL_ONLY_ACTIONS = frozenset({"command.dependency_install"})


class PermissionDeniedError(PermissionError):
    """Raised when an operation is blocked by permissions, input-disable, or missing confirmation."""


class FocusLostError(PermissionDeniedError):
    """Raised when the expected foreground window lost focus before or during input."""


@dataclass
class ConfirmationRecord:
    """Single-use, time-bounded local confirmation token record."""

    token: str
    action: str
    target: str
    expires_at: float
    metadata: dict[str, Any]


class PermissionManager:
    """Enforces operation allowlist, input-disable, emergency stop, and confirmation workflows."""

    def __init__(self, input_enabled: bool = True, confirmation_ttl_sec: int = 120) -> None:
        self._lock = threading.RLock()
        self._input_enabled = input_enabled
        self._emergency_stop = False
        self._confirmation_ttl_sec = confirmation_ttl_sec
        self._confirmations: dict[str, ConfirmationRecord] = {}
        self._denied_scopes: set[PermissionScope] = set()
        self._emergency_stop_hooks: list[Callable[[], None]] = []

    @property
    def input_enabled(self) -> bool:
        with self._lock:
            return self._input_enabled and not self._emergency_stop

    @property
    def emergency_stop_active(self) -> bool:
        with self._lock:
            return self._emergency_stop

    def set_input_enabled(self, enabled: bool) -> None:
        with self._lock:
            self._input_enabled = bool(enabled)

    def register_emergency_stop_hook(self, hook: Callable[[], None]) -> None:
        """Register a callback (e.g., release held keys/buttons) invoked on emergency stop."""
        with self._lock:
            self._emergency_stop_hooks.append(hook)

    def trigger_emergency_stop(self) -> None:
        """Immediately disable all input, block new mutating actions, and run release hooks."""
        with self._lock:
            self._emergency_stop = True
            self._input_enabled = False
            hooks = list(self._emergency_stop_hooks)
        for hook in hooks:
            try:
                hook()
            except Exception:
                pass

    def clear_emergency_stop(self) -> None:
        """Clear emergency stop (input remains disabled until explicitly re-enabled)."""
        with self._lock:
            self._emergency_stop = False

    def deny_scope(self, scope: PermissionScope) -> None:
        with self._lock:
            self._denied_scopes.add(scope)

    def allow_scope(self, scope: PermissionScope) -> None:
        with self._lock:
            self._denied_scopes.discard(scope)

    def assert_scope(self, scope: PermissionScope) -> None:
        """Enforce a specific permission scope (used for direction-dependent actions)."""
        with self._lock:
            if scope in self._denied_scopes:
                raise PermissionDeniedError(f"Permission scope '{scope.value}' is currently denied.")
            if self._emergency_stop and scope not in (
                PermissionScope.STATUS_READ,
                PermissionScope.SECURITY_CONTROL,
                PermissionScope.TASK_MANAGE,
            ):
                raise PermissionDeniedError("Emergency stop is active; operation blocked.")
            if scope == PermissionScope.INPUT_CONTROL and not self._input_enabled:
                raise PermissionDeniedError("Input is currently disabled.")

    def check_operation(self, operation: str, payload: dict[str, Any] | None = None) -> PermissionScope:
        """Verify operation is allowlisted and its scope is permitted."""
        if operation not in OPERATION_SCOPES:
            raise PermissionDeniedError(f"Operation '{operation}' is not in the allowlist.")
        scope = OPERATION_SCOPES[operation]
        with self._lock:
            if scope in self._denied_scopes:
                raise PermissionDeniedError(f"Permission scope '{scope.value}' is currently denied.")
            if self._emergency_stop and scope not in (
                PermissionScope.STATUS_READ,
                PermissionScope.SECURITY_CONTROL,
                PermissionScope.TASK_MANAGE,
            ):
                raise PermissionDeniedError("Emergency stop is active; operation blocked.")
            if scope == PermissionScope.INPUT_CONTROL and not self._input_enabled:
                raise PermissionDeniedError("Input is currently disabled.")
        return scope

    def assert_input_allowed(self) -> None:
        """Verify mouse/keyboard injection is currently permitted."""
        with self._lock:
            if self._emergency_stop:
                raise PermissionDeniedError("Input blocked: emergency stop is active.")
            if not self._input_enabled:
                raise PermissionDeniedError("Input blocked: global input-disable is active.")

    def issue_confirmation(
        self,
        action: str,
        target: str,
        metadata: dict[str, Any] | None = None,
    ) -> ConfirmationRecord:
        """Create a single-use, time-bounded confirmation token for destructive/power actions."""
        now = time.monotonic()
        with self._lock:
            self._purge_expired_locked(now)
            token = secrets.token_urlsafe(24)
            record = ConfirmationRecord(
                token=token,
                action=action,
                target=target,
                expires_at=now + self._confirmation_ttl_sec,
                metadata=metadata or {},
            )
            self._confirmations[token] = record
            return record

    def consume_confirmation(
        self,
        token: str | None,
        expected_action: str,
        expected_target: str,
        *,
        require_local_approval: bool = False,
    ) -> ConfirmationRecord:
        """Validate and consume a single-use confirmation token."""
        if not token or not isinstance(token, str):
            raise PermissionDeniedError(
                f"Explicit confirmation token required for action '{expected_action}'."
            )
        now = time.monotonic()
        with self._lock:
            self._purge_expired_locked(now)
            record = self._confirmations.get(token)
            if record is None:
                raise PermissionDeniedError("Invalid or expired confirmation token.")
            if record.action != expected_action or record.target != expected_target:
                raise PermissionDeniedError("Confirmation token does not match requested action or target.")
            if (require_local_approval or expected_action in LOCAL_APPROVAL_ONLY_ACTIONS) and not record.metadata.get("local_approved"):
                raise PermissionDeniedError(
                    f"Action '{expected_action}' requires explicit local PC approval."
                )
            del self._confirmations[token]
            return record

    def _purge_expired_locked(self, now: float) -> None:
        expired = [tok for tok, rec in self._confirmations.items() if rec.expires_at <= now]
        for tok in expired:
            del self._confirmations[tok]
