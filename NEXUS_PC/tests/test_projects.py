"""Tests for ProjectManager registration, listing, removal, and path isolation."""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest

from agent import Remote296Agent
from engines.project_manager import PathTraversalError, ProjectNotFoundError


def test_project_register_list_remove(tmp_path: Path, agent_instance: Remote296Agent) -> None:
    proj_dir = tmp_path / "proj_a"
    proj_dir.mkdir()

    reg = agent_instance.adapter.handle_request(
        {
            "request_id": uuid.uuid4().hex,
            "operation": "project.register",
            "payload": {"name": "proj_a", "path": str(proj_dir)},
        }
    )
    assert reg.ok
    assert reg.data["name"] == "proj_a"

    lst = agent_instance.adapter.handle_request(
        {"request_id": uuid.uuid4().hex, "operation": "project.list", "payload": {}}
    )
    assert lst.ok
    assert len(lst.data["projects"]) == 1
    assert lst.data["projects"][0]["exists"] is True

    rem = agent_instance.adapter.handle_request(
        {"request_id": uuid.uuid4().hex, "operation": "project.remove", "payload": {"name": "proj_a"}}
    )
    assert rem.ok
    assert rem.data["removed"] is True


def test_project_missing_directory_rejected(tmp_path: Path, agent_instance: Remote296Agent) -> None:
    missing = tmp_path / "does_not_exist"
    resp = agent_instance.adapter.handle_request(
        {
            "request_id": uuid.uuid4().hex,
            "operation": "project.register",
            "payload": {"name": "missing_proj", "path": str(missing)},
        }
    )
    assert not resp.ok
    assert resp.error["code"] == "ProjectNotFoundError"


def test_project_path_traversal_blocked(tmp_path: Path, agent_instance: Remote296Agent, sample_project: tuple[str, Path]) -> None:
    name, _ = sample_project
    outside = tmp_path / "secret.txt"
    outside.write_text("top-secret", encoding="utf-8")

    with pytest.raises(PathTraversalError):
        agent_instance.projects.resolve_project_path(name, "../secret.txt")

    with pytest.raises(PathTraversalError):
        agent_instance.projects.resolve_project_path(name, str(outside))

    with pytest.raises(ProjectNotFoundError):
        agent_instance.projects.get_project("nonexistent")
