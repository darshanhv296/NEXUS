"""Tests verifying that dedicated remote file-access operations are completely disabled."""

from __future__ import annotations

import uuid
from pathlib import Path

from agent import Remote296Agent
from config import AgentConfig
from gateway.request_schema import AgentRequest


def _make_config(tmp_path: Path) -> AgentConfig:
    return AgentConfig(
        base_dir=tmp_path,
        env="development",
        connection_mode="api",
        manual_password="StrongPassword!123",
        rotating_credential_mode="disabled",
        app_encryption_enabled=True,
        enable_network_servers=False,
        render_enabled=False,
    )


def _req(action: str, payload: dict | None = None) -> AgentRequest:
    return AgentRequest.from_dict(
        {
            "protocol": "REMOTE296",
            "version": "2.0",
            "request_id": f"req_{uuid.uuid4().hex[:10]}",
            "action": action,
            "payload": payload or {},
            "session_id": "sess_files_removed",
        },
        strict_protocol=True,
    )


def test_all_remote_file_operations_are_rejected(tmp_path: Path) -> None:
    ag = Remote296Agent(_make_config(tmp_path))
    try:
        proj_dir = tmp_path / "p1"
        proj_dir.mkdir()
        r_proj = ag.adapter.handle_request(
            _req("project.register", {"name": "p1", "path": str(proj_dir)}),
            strict_protocol=True,
        )
        assert r_proj.ok

        removed_actions = [
            ("file.list", {"project_name": "p1", "relative_dir": "."}),
            ("file.metadata", {"project_name": "p1", "relative_path": "a.txt"}),
            ("file.read", {"project_name": "p1", "relative_path": "a.txt"}),
            ("file.write", {"project_name": "p1", "relative_path": "a.txt", "content": "x"}),
            ("file.mkdir", {"project_name": "p1", "relative_path": "sub"}),
            ("file.rename", {"project_name": "p1", "source_path": "a.txt", "dest_path": "b.txt"}),
            ("file.copy", {"project_name": "p1", "source_path": "a.txt", "dest_path": "b.txt"}),
            ("file.delete", {"project_name": "p1", "relative_path": "a.txt"}),
            ("file.transfer_init", {"project_name": "p1", "relative_path": "a.txt", "direction": "download"}),
            ("file.transfer_chunk", {"transfer_id": "x", "chunk_index": 0}),
            ("file.transfer_complete", {"transfer_id": "x"}),
            ("file.transfer_cancel", {"transfer_id": "x"}),
        ]
        for action, payload in removed_actions:
            res = ag.adapter.handle_request(_req(action, payload), strict_protocol=True)
            assert not res.ok, f"Expected {action} to be rejected"
            assert res.error["code"] == "PermissionDeniedError"
    finally:
        ag.stop("done")
