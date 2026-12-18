"""Tests for PermissionManager, emergency stop, input-disable, and PowerManager safety."""

from __future__ import annotations

import uuid
from unittest.mock import patch

from agent import Remote296Agent


def test_emergency_stop_and_input_disable(agent_instance: Remote296Agent) -> None:
    # Disable input
    r1 = agent_instance.adapter.handle_request(
        {
            "request_id": uuid.uuid4().hex,
            "operation": "security.set_input_enabled",
            "payload": {"enabled": False},
        }
    )
    assert r1.ok
    assert r1.data["input_enabled"] is False

    # Mouse move must be blocked
    r2 = agent_instance.adapter.handle_request(
        {"request_id": uuid.uuid4().hex, "operation": "mouse.move", "payload": {"x": 100, "y": 100}}
    )
    assert not r2.ok
    assert r2.error["code"] == "PermissionDeniedError"

    # Trigger emergency stop
    r3 = agent_instance.adapter.handle_request(
        {"request_id": uuid.uuid4().hex, "operation": "security.emergency_stop", "payload": {}}
    )
    assert r3.ok
    assert r3.data["emergency_stop"] is True

    # Mutating non-security operation blocked during emergency stop
    r4 = agent_instance.adapter.handle_request(
        {"request_id": uuid.uuid4().hex, "operation": "project.list", "payload": {}}
    )
    assert not r4.ok
    assert r4.error["code"] == "PermissionDeniedError"


def test_power_requires_confirmation_and_rejects_queued(agent_instance: Remote296Agent) -> None:
    # Execute without confirmation must fail
    r_no_tok = agent_instance.adapter.handle_request(
        {
            "request_id": uuid.uuid4().hex,
            "operation": "power.execute",
            "payload": {"action": "restart", "delay_sec": 20},
        }
    )
    assert not r_no_tok.ok
    assert r_no_tok.error["code"] == "PermissionDeniedError"

    # Request confirmation
    r_req = agent_instance.adapter.handle_request(
        {
            "request_id": uuid.uuid4().hex,
            "operation": "power.request",
            "payload": {"action": "restart", "delay_sec": 20},
        }
    )
    assert r_req.ok
    token = r_req.data["confirmation_token"]

    # Queued on reconnect must be rejected
    r_queued = agent_instance.adapter.handle_request(
        {
            "request_id": uuid.uuid4().hex,
            "operation": "power.execute",
            "confirmation_token": token,
            "payload": {"action": "restart", "delay_sec": 20, "queued_on_reconnect": True},
        }
    )
    assert not r_queued.ok
    assert r_queued.error["code"] == "PowerValidationError"

    # Valid confirmed execution (mocked subprocess.run so we don't restart the PC)
    with patch("engines.power_manager.subprocess.run") as mock_run:
        r_exec = agent_instance.adapter.handle_request(
            {
                "request_id": uuid.uuid4().hex,
                "operation": "power.execute",
                "confirmation_token": token,
                "payload": {"action": "restart", "delay_sec": 20},
            }
        )
        assert r_exec.ok
        assert r_exec.data["scheduled"] is True
        mock_run.assert_called_once()
