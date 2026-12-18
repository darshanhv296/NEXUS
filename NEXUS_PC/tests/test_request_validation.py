"""Tests for gateway request validation, allowlisting, and duplicate request rejection."""

from __future__ import annotations

import uuid

from agent import Remote296Agent


def test_malformed_and_disallowed_requests(agent_instance: Remote296Agent) -> None:
    # Missing request_id
    r1 = agent_instance.adapter.handle_request({"operation": "agent.status", "payload": {}})
    assert not r1.ok
    assert r1.error["code"] == "RequestValidationError"

    # Disallowed operation
    r2 = agent_instance.adapter.handle_request(
        {"request_id": uuid.uuid4().hex, "operation": "system.exec_powershell", "payload": {}}
    )
    assert not r2.ok
    assert r2.error["code"] == "PermissionDeniedError"


def test_duplicate_request_id_rejected(agent_instance: Remote296Agent) -> None:
    req_id = f"dup-{uuid.uuid4().hex}"
    r1 = agent_instance.adapter.handle_request(
        {"request_id": req_id, "operation": "agent.status", "payload": {}}
    )
    assert r1.ok

    r2 = agent_instance.adapter.handle_request(
        {"request_id": req_id, "operation": "agent.status", "payload": {}}
    )
    assert not r2.ok
    assert r2.error["code"] == "DuplicateRequestError"


def test_mouse_and_keyboard_validation(agent_instance: Remote296Agent) -> None:
    # Negative coordinates rejected
    r1 = agent_instance.adapter.handle_request(
        {"request_id": uuid.uuid4().hex, "operation": "mouse.move", "payload": {"x": -10, "y": 50}}
    )
    assert not r1.ok
    assert r1.error["code"] == "MouseValidationError"

    # Unknown keyboard key rejected
    r2 = agent_instance.adapter.handle_request(
        {"request_id": uuid.uuid4().hex, "operation": "keyboard.press", "payload": {"key": "invalid_key_xyz"}}
    )
    assert not r2.ok
    assert r2.error["code"] == "KeyboardValidationError"
