"""Tests for CommandRunner allowlisting, execution, and rejection of unsafe commands."""

from __future__ import annotations

import time
import uuid
from pathlib import Path

from agent import Remote296Agent


def _wait_task(agent: Remote296Agent, task_id: str, timeout: float = 5.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        resp = agent.adapter.handle_request(
            {"request_id": uuid.uuid4().hex, "operation": "task.status", "payload": {"task_id": task_id}}
        )
        assert resp.ok
        if resp.data["status"] in ("completed", "failed", "cancelled"):
            return resp.data
        time.sleep(0.05)
    raise TimeoutError(f"Task {task_id} did not finish in time.")


def test_run_approved_python_script(agent_instance: Remote296Agent, sample_project: tuple[str, Path]) -> None:
    proj_name, _ = sample_project
    resp = agent_instance.adapter.handle_request(
        {
            "request_id": uuid.uuid4().hex,
            "operation": "command.run",
            "payload": {"project_name": proj_name, "category": "python_script", "args": ["hello.py"]},
        }
    )
    assert resp.ok, resp.error
    task = _wait_task(agent_instance, resp.data["task_id"])
    assert task["status"] == "completed"
    assert task["exit_code"] == 0
    assert "hello from remote 296" in task["stdout_preview"]


def test_reject_traversal_and_unsafe_commands(agent_instance: Remote296Agent, sample_project: tuple[str, Path]) -> None:
    proj_name, _ = sample_project

    # Disallowed category
    r1 = agent_instance.adapter.handle_request(
        {
            "request_id": uuid.uuid4().hex,
            "operation": "command.run",
            "payload": {"project_name": proj_name, "category": "powershell", "args": ["whoami"]},
        }
    )
    assert not r1.ok

    # Shell metacharacter injection
    r2 = agent_instance.adapter.handle_request(
        {
            "request_id": uuid.uuid4().hex,
            "operation": "command.run",
            "payload": {"project_name": proj_name, "category": "pytest", "args": ["test.py; calc.exe"]},
        }
    )
    assert not r2.ok

    # Dependency install without confirmation token
    r3 = agent_instance.adapter.handle_request(
        {
            "request_id": uuid.uuid4().hex,
            "operation": "command.run",
            "payload": {"project_name": proj_name, "category": "dependency_install", "args": ["pytest"]},
        }
    )
    assert not r3.ok
    assert r3.error["code"] == "PermissionDeniedError"
