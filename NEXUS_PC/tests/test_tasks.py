"""Tests for TaskManager monitoring, cancellation, output retrieval, and restart safety."""

from __future__ import annotations

import time
import uuid
from pathlib import Path

from agent import Remote296Agent
from config import AgentConfig


def test_task_cancel_and_output(agent_instance: Remote296Agent, sample_project: tuple[str, Path]) -> None:
    proj_name, _ = sample_project
    start_resp = agent_instance.adapter.handle_request(
        {
            "request_id": uuid.uuid4().hex,
            "operation": "command.run",
            "payload": {"project_name": proj_name, "category": "python_script", "args": ["slow.py"]},
        }
    )
    assert start_resp.ok
    task_id = start_resp.data["task_id"]

    # Duplicate active task must be rejected
    dup_resp = agent_instance.adapter.handle_request(
        {
            "request_id": uuid.uuid4().hex,
            "operation": "command.run",
            "payload": {"project_name": proj_name, "category": "python_script", "args": ["slow.py"]},
        }
    )
    assert not dup_resp.ok
    assert dup_resp.error["code"] == "DuplicateTaskError"

    time.sleep(0.2)
    cancel_resp = agent_instance.adapter.handle_request(
        {"request_id": uuid.uuid4().hex, "operation": "task.cancel", "payload": {"task_id": task_id}}
    )
    assert cancel_resp.ok
    assert cancel_resp.data["status"] == "cancelled"

    out_resp = agent_instance.adapter.handle_request(
        {"request_id": uuid.uuid4().hex, "operation": "task.output", "payload": {"task_id": task_id}}
    )
    assert out_resp.ok
    assert out_resp.data["status"] == "cancelled"


def test_restart_marks_stale_tasks_interrupted_without_replay(tmp_path: Path) -> None:
    storage_dir = tmp_path / "storage"
    cfg = AgentConfig(
        base_dir=tmp_path,
        storage_dir=storage_dir,
        logs_dir=storage_dir / "logs",
        task_logs_dir=storage_dir / "logs" / "tasks",
        database_dir=storage_dir / "database",
        database_path=storage_dir / "database" / "restart_test.db",
        captures_dir=storage_dir / "captures",
        pid_file=storage_dir / "agent.pid",
        stop_file=storage_dir / "agent.stop",
        heartbeat_file=storage_dir / "heartbeat.json",
        keystore_file=storage_dir / ".keystore",
        enable_network_servers=False,
    )
    proj_dir = tmp_path / "proj"
    proj_dir.mkdir()

    agent1 = Remote296Agent(config=cfg)
    proj = agent1.projects.register_project("p1", str(proj_dir))
    agent1.db.create_task(
        {
            "task_id": "task_stale_001",
            "project_id": proj["id"],
            "project_name": "p1",
            "command_category": "python_script",
            "executable": "python",
            "args": ["hello.py"],
            "working_dir": str(proj_dir),
            "status": "running",
            "log_path": str(cfg.task_logs_dir / "task_stale_001.log"),
            "timeout_sec": 60,
            "created_at": "2026-01-01T00:00:00+00:00",
        }
    )
    agent1.db.close()

    # Second startup must mark stale task as interrupted and NOT replay it
    agent2 = Remote296Agent(config=cfg)
    try:
        task = agent2.tasks.get_task("task_stale_001")
        assert task["status"] == "interrupted"
        assert agent2.tasks.active_task_count() == 0
    finally:
        agent2.db.close()
