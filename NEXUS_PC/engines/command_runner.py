"""Restricted, centrally gated command execution engine for NEXUS 296."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from config import AgentConfig, BASE_DIR
from core.audit import AuditLogger
from core.command_security import CommandSecurityGate
from core.permissions import PermissionManager
from engines.project_manager import ProjectManager
from engines.task_manager import TaskManager


APPROVED_BUILD_TEST_TOOLS: dict[str, list[str]] = {
    "pytest": [sys.executable, "-m", "pytest"],
    "unittest": [sys.executable, "-m", "unittest"],
    "compileall": [sys.executable, "-m", "compileall"],
    "gradle": ["gradlew"],
    "npm_test": ["npm", "test"],
    "npm_build": ["npm", "run", "build"],
    "npm_lint": ["npm", "run", "lint"],
}


class CommandValidationError(ValueError):
    """Raised when a structured command request fails validation or allowlist checks."""


def execute_internal_dir(target_dir: Path) -> str:
    """Safely format a directory listing without spawning a shell."""
    if not target_dir.is_dir():
        raise CommandValidationError(f"dir target is not a directory: {target_dir}")
    entries = sorted(target_dir.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower()))
    lines = [
        ("<DIR>  " if e.is_dir() else f"{e.stat().st_size:>10d} ") + e.name
        for e in entries[:500]
    ]
    if len(entries) > 500:
        lines.append(f"... ({len(entries) - 500} more entries truncated)")
    return "\n".join(lines) + ("\n" if lines else "")


def execute_internal_type(target_file: Path, max_bytes: int) -> str:
    """Safely read a bounded text file without spawning a shell."""
    if not target_file.is_file():
        raise CommandValidationError(f"type target is not a file: {target_file}")
    size = target_file.stat().st_size
    if size > max_bytes:
        raise CommandValidationError(f"File size ({size}) exceeds max_text_file_read_bytes ({max_bytes}).")
    return target_file.read_text(encoding="utf-8", errors="replace")


class CommandRunner:
    """Validates structured command requests via CommandSecurityGate and executes them via TaskManager."""

    SUPPORTED_CATEGORIES = {
        "python_script",
        "python_module",
        "pytest",
        "git_status",
        "git_diff",
        "git_log",
        "approved_build_test",
        "dependency_install",
        "dir",
        "type",
    }

    def __init__(
        self,
        config: AgentConfig,
        projects: ProjectManager,
        tasks: TaskManager,
        permissions: PermissionManager,
        security_gate: CommandSecurityGate | None = None,
    ) -> None:
        self._config = config
        self._projects = projects
        self._tasks = tasks
        self._permissions = permissions
        self._security_gate = security_gate or CommandSecurityGate(
            policy_path=BASE_DIR / "config" / "command_allowlist.json",
            projects=projects,
            audit=AuditLogger(config),
            storage_dir=config.storage_dir,
            base_dir=BASE_DIR,
            remote_execution_enabled=bool(getattr(config, "remote_terminal_enabled", True)),
        )

    @staticmethod
    def _validate_args(args: Any) -> list[str]:
        if args is None:
            return []
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            raise CommandValidationError("args must be a list of strings.")
        return list(args)

    def run(
        self,
        project_name: str,
        category: str,
        args: list[str] | None = None,
        timeout_sec: int | None = None,
        confirmation_token: str | None = None,
        request_id: str | None = None,
        session_id: str | None = None,
        enable_stdin: bool = False,
    ) -> dict[str, Any]:
        """Validate through CommandSecurityGate and launch an approved command."""
        clean_args = self._validate_args(args)
        clean_proj = (project_name or "").strip()
        if clean_proj in ("", "__pc__", "pc_root"):
            project_root, _ = self._projects.resolve_browse_path(".", must_exist=True)
            resolved_project_id: int | None = None
            resolved_project_name = "__pc__"
        else:
            project = self._projects.get_project(clean_proj)
            project_root = self._projects.resolve_project_path(clean_proj, ".")
            resolved_project_id = project["id"]
            resolved_project_name = project["name"]

        t_sec = int(timeout_sec if timeout_sec is not None else self._config.default_command_timeout_sec)
        if not (1 <= t_sec <= self._config.max_command_timeout_sec):
            raise CommandValidationError(
                f"timeout_sec must be between 1 and {self._config.max_command_timeout_sec}."
            )

        clean_category = "dir" if category == "ls" else category
        if clean_category not in self.SUPPORTED_CATEGORIES:
            raise CommandValidationError(
                f"Unsupported command category '{category}'. Allowed: {sorted(self.SUPPORTED_CATEGORIES)}"
            )

        auth = self._security_gate.authorize_command_run(
            category=clean_category,
            args=clean_args,
            cwd=project_root,
            project_name=resolved_project_name,
            session_id=session_id,
        )

        if auth.requires_confirmation:
            self._permissions.consume_confirmation(
                confirmation_token,
                expected_action=auth.confirmation_action,
                expected_target=resolved_project_name,
            )

        if auth.handler == "internal":
            target = Path(auth.args[0])
            if auth.internal_op == "dir":
                stdout_text = execute_internal_dir(target)
            elif auth.internal_op == "type":
                stdout_text = execute_internal_type(target, int(self._config.max_text_file_read_bytes))
            else:
                raise CommandValidationError(f"Unsupported internal operation: {auth.internal_op}")
            return self._tasks.start_internal_task(
                project_id=resolved_project_id,
                project_name=resolved_project_name,
                command_category=clean_category,
                args=clean_args,
                working_dir=project_root,
                stdout_text=stdout_text,
                timeout_sec=min(t_sec, auth.timeout_sec),
                request_id=request_id,
                session_id=session_id,
            )

        return self._tasks.start_process_task(
            project_id=resolved_project_id,
            project_name=resolved_project_name,
            command_category=clean_category,
            argv=auth.argv,
            working_dir=project_root,
            timeout_sec=min(t_sec, auth.timeout_sec),
            request_id=request_id,
            session_id=session_id,
            enable_stdin=enable_stdin,
            allow_child_processes=auth.allow_child_processes,
            is_untrusted=auth.is_untrusted,
            allow_network=auth.allow_network,
        )
