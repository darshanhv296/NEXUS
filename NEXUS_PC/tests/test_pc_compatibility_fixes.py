"""Regression tests for PC Agent <-> Android APK compatibility fixes."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any
from unittest.mock import patch

from agent import Remote296Agent
from gateway.request_schema import PROTOCOL_NAME, PROTOCOL_VERSION


def _req(action: str, payload: dict[str, Any] | None = None, *, session_id: str | None = None) -> dict[str, Any]:
    return {
        "protocol": PROTOCOL_NAME,
        "version": PROTOCOL_VERSION,
        "request_id": f"req_{uuid.uuid4().hex[:16]}",
        "action": action,
        "session_id": session_id,
        "payload": payload or {},
    }


def test_app_list_has_icon_and_graceful_no_icon_response(agent_instance: Remote296Agent) -> None:
    disc = agent_instance.apps._discoverer
    with (
        patch.object(disc, "_scan_start_menu_shortcuts", return_value=[]),
        patch.object(disc, "_scan_registry_apps", return_value=[]),
        patch.object(
            disc,
            "_scan_start_apps_uwp",
            return_value=[{"display_name": "Calendar UWP", "aumid": "Microsoft.WindowsCommunicationsApps!App", "source": "uwp_start_apps"}],
        ),
    ):
        r_list = agent_instance.adapter.handle_request(_req("app.list", {"refresh": True}), strict_protocol=True)
        assert r_list.ok, r_list.error
        uwp_entry = next(a for a in r_list.data["apps"] if a["display_name"] == "Calendar UWP")
        assert uwp_entry["has_icon"] is False
        assert uwp_entry["icon_available"] is False

        # Valid UWP app without icon path returns ok=True with image_base64=None (no not_found storm)
        r_icon = agent_instance.adapter.handle_request(
            _req("app.icon", {"app_id": uwp_entry["app_id"]}),
            strict_protocol=True,
        )
        assert r_icon.ok, r_icon.error
        assert r_icon.data["has_icon"] is False
        assert r_icon.data["image_base64"] is None

    # Unknown app_id still returns ApplicationNotFoundError
    r_missing = agent_instance.adapter.handle_request(_req("app.icon", {"app_id": "nonexistent_app_xyz"}), strict_protocol=True)
    assert not r_missing.ok and r_missing.error["code"] == "ApplicationNotFoundError"


def test_terminal_list_includes_bounded_output_for_reattachment(agent_instance: Remote296Agent) -> None:
    s = agent_instance.adapter.handle_request(
        _req("terminal.session_start", {"shell": "powershell", "project_name": "__pc__"}, session_id="s_reattach"),
        strict_protocol=True,
    )
    assert s.ok, s.error
    tid = s.data["terminal_id"]
    try:
        agent_instance.adapter.handle_request(
            _req("terminal.input", {"terminal_id": tid, "input": "pwd\n"}, session_id="s_reattach"),
            strict_protocol=True,
        )
        listed = agent_instance.adapter.handle_request(_req("terminal.list", {}, session_id="s_reattach"), strict_protocol=True)
        assert listed.ok, listed.error
        sess = next(x for x in listed.data["sessions"] if x["terminal_id"] == tid)
        assert "output" in sess
        assert len(sess["output"]) <= 8192
        assert sess["cwd"] in sess["output"]
    finally:
        agent_instance.adapter.handle_request(_req("terminal.close", {"terminal_id": tid}, session_id="s_reattach"), strict_protocol=True)
