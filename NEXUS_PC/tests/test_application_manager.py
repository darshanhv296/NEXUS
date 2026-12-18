"""Mocked automated tests for ApplicationManager (VS Code & Browser detection/focus)."""

from __future__ import annotations

import uuid
from types import SimpleNamespace
from unittest.mock import patch

from agent import Remote296Agent


def test_vscode_and_browser_detection_and_focus(agent_instance: Remote296Agent) -> None:
    fake_windows = [
        {"hwnd": 101, "pid": 4001, "process_name": "Code.exe", "title": "REMOTE_296_AGENT - Visual Studio Code"},
        {"hwnd": 202, "pid": 5002, "process_name": "msedge.exe", "title": "New Tab - Microsoft Edge"},
    ]

    with patch.object(agent_instance.apps, "list_windows", return_value=fake_windows):
        vsc = agent_instance.adapter.handle_request(
            {"request_id": uuid.uuid4().hex, "operation": "app.vscode_status", "payload": {}}
        )
        assert vsc.ok
        assert vsc.data["running"] is True
        assert vsc.data["pids"] == [4001]
        assert vsc.data["windows"][0]["hwnd"] == 101

        brw = agent_instance.adapter.handle_request(
            {"request_id": uuid.uuid4().hex, "operation": "app.browser_status", "payload": {}}
        )
        assert brw.ok
        assert brw.data["running"] is True
        assert brw.data["windows"][0]["hwnd"] == 202

        with (
            patch("engines.application_manager.win32gui.IsIconic", return_value=False),
            patch("engines.application_manager.win32gui.ShowWindow"),
            patch("engines.application_manager.win32gui.SetForegroundWindow") as mock_fg,
        ):
            foc = agent_instance.adapter.handle_request(
                {"request_id": uuid.uuid4().hex, "operation": "app.focus", "payload": {"hwnd": 101}}
            )
            assert foc.ok
            assert foc.data["focused"] is True
            assert foc.data["window"]["hwnd"] == 101
            mock_fg.assert_called_once_with(101)
