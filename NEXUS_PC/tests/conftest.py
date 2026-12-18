"""Pytest fixtures for REMOTE 296 V1 tests."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

import pytest

from agent import Remote296Agent
from config import AgentConfig


@pytest.fixture()
def agent_instance(tmp_path: Path) -> Remote296Agent:
    """Create an isolated Remote296Agent using a temporary storage directory."""
    storage_dir = tmp_path / "storage"
    cfg = AgentConfig(
        base_dir=tmp_path,
        storage_dir=storage_dir,
        logs_dir=storage_dir / "logs",
        task_logs_dir=storage_dir / "logs" / "tasks",
        database_dir=storage_dir / "database",
        database_path=storage_dir / "database" / "test_remote296.db",
        captures_dir=storage_dir / "captures",
        pid_file=storage_dir / "agent.pid",
        stop_file=storage_dir / "agent.stop",
        heartbeat_file=storage_dir / "heartbeat.json",
        keystore_file=storage_dir / ".keystore",
        heartbeat_interval_sec=0.5,
        enable_network_servers=False,
    )
    agent = Remote296Agent(config=cfg, debug=False)
    agent.start(install_signal_handlers=False)
    yield agent
    agent.stop(reason="test_teardown")


@pytest.fixture()
def sample_project(tmp_path: Path, agent_instance: Remote296Agent) -> tuple[str, Path]:
    """Create and register a temporary project directory."""
    proj_dir = tmp_path / "demo_project"
    proj_dir.mkdir(parents=True, exist_ok=True)
    (proj_dir / "hello.py").write_text("print('hello from remote 296')\n", encoding="utf-8")
    (proj_dir / "slow.py").write_text("import time\ntime.sleep(30)\n", encoding="utf-8")
    resp = agent_instance.adapter.handle_request(
        {
            "request_id": f"reg-{uuid.uuid4().hex[:8]}",
            "operation": "project.register",
            "payload": {"name": "demo", "path": str(proj_dir)},
        }
    )
    assert resp.ok, resp.error
    return "demo", proj_dir
