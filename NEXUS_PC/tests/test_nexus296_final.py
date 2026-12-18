"""Final NEXUS 296 integration & security regression tests for REMOTE 296 PC Agent."""

from __future__ import annotations

import hashlib
import io
import time
import uuid
from pathlib import Path
from unittest.mock import patch

import pytest
from PIL import Image

from agent import Remote296Agent
from config import AgentConfig
from engines.desktop_capture import DesktopCaptureEngine, DesktopStreamManager
from gateway.request_schema import AgentRequest


def _make_config(tmp_path: Path, **overrides) -> AgentConfig:
    defaults = dict(
        base_dir=tmp_path,
        env="development",
        connection_mode="api",
        manual_password="StrongPassword!123",
        rotating_credential_mode="disabled",
        app_encryption_enabled=True,
        enable_network_servers=False,
        render_enabled=False,
        approved_browse_roots=(tmp_path / "browse_root",),
        session_idle_timeout_sec=300,
    )
    defaults.update(overrides)
    (tmp_path / "browse_root").mkdir(parents=True, exist_ok=True)
    return AgentConfig(**defaults)


def _req(action: str, payload: dict | None = None, session_id: str | None = "sess_nexus") -> AgentRequest:
    return AgentRequest.from_dict(
        {
            "protocol": "REMOTE296",
            "version": "2.0",
            "request_id": f"req_{uuid.uuid4().hex[:10]}",
            "action": action,
            "payload": payload or {},
            "session_id": session_id,
        },
        strict_protocol=True,
    )


def test_keyboard_precheck_binds_input_desktop(tmp_path: Path) -> None:
    ag = Remote296Agent(_make_config(tmp_path))
    try:
        with patch("engines.keyboard_engine.is_interactive_desktop_available", return_value=(True, "ok")), patch(
            "engines.keyboard_engine.ensure_thread_input_desktop", return_value=True
        ) as mock_bind:
            ag.keyboard._precheck()
            mock_bind.assert_called_once()
    finally:
        ag.stop("done")


def test_desktop_capture_composites_cursor_when_available(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    cap = DesktopCaptureEngine(cfg)
    blank = Image.new("RGB", (320, 240), color=(20, 20, 20))

    with patch("engines.desktop_capture.ImageGrab.grab", return_value=blank), patch(
        "engines.desktop_capture.ensure_thread_input_desktop", return_value=True
    ), patch.object(cap, "_composite_cursor") as mock_cursor:
        frame = cap.capture_frame(force=True, include_cursor=True)
        assert len(frame.data) > 0
        mock_cursor.assert_called_once()

    # Verify fallback arrow draw actually modifies pixels when cursor pos is inside frame
    blank2 = Image.new("RGB", (200, 200), color=(10, 10, 10))
    import sys

    if sys.platform == "win32":
        with patch("win32gui.GetCursorInfo", side_effect=RuntimeError("no cursor info")), patch(
            "win32gui.GetCursorPos", return_value=(50, 50)
        ):
            cap._composite_cursor(blank2, origin_x=0, origin_y=0)
            assert blank2.getpixel((51, 55)) != (10, 10, 10)


def test_independent_desktop_and_window_streams_and_adaptive_scale(tmp_path: Path) -> None:
    ag = Remote296Agent(_make_config(tmp_path))
    try:
        q = ag.desktop_stream.register_subscriber("sub_1")
        assert q is not None
        sample = Image.new("RGB", (640, 360), color=(30, 60, 90))
        buf = io.BytesIO()
        sample.save(buf, format="JPEG", quality=75)
        raw = buf.getvalue()

        with patch.object(
            ag.desktop_capture,
            "capture_window",
            return_value={
                "hwnd": 9999,
                "title": "Notepad",
                "process_name": "notepad.exe",
                "pid": 1234,
                "width": 640,
                "height": 360,
                "source_width": 640,
                "source_height": 360,
                "format": "JPEG",
                "timestamp": "2026-01-01T00:00:00Z",
                "bytes": len(raw),
                "unchanged": False,
                "image_base64": "AAAA",
            },
        ), patch("engines.desktop_capture.ImageGrab.grab", return_value=sample), patch(
            "engines.desktop_capture.ensure_thread_input_desktop", return_value=True
        ):
            r_desk = ag.adapter.handle_request(
                _req("desktop.stream_start", {"fps": 10, "max_width": 1280, "max_height": 720}),
                strict_protocol=True,
            )
            assert r_desk.ok and r_desk.data["desktop_streaming"] is True

            r_win = ag.adapter.handle_request(
                _req("desktop.stream_start", {"fps": 8, "hwnd": 9999}),
                strict_protocol=True,
            )
            assert r_win.ok and r_win.data["window_streaming"] is True
            assert r_win.data["desktop_streaming"] is True

            # Stopping window stream MUST NOT stop the active desktop stream
            r_stop_win = ag.adapter.handle_request(
                _req("desktop.stream_stop", {"hwnd": 9999}),
                strict_protocol=True,
            )
            assert r_stop_win.ok
            assert r_stop_win.data["window_streaming"] is False
            assert r_stop_win.data["desktop_streaming"] is True

            # Backpressure scales effective resolution as well as FPS and quality
            ag.desktop_stream.report_backpressure(True)
            st = ag.desktop_stream.get_status()
            assert st["effective_max_width"] < 1280
            assert st["effective_max_height"] < 720
            assert st["effective_fps"] < 10.0
    finally:
        ag.desktop_stream.stop_stream(stop_all=True)
        ag.stop("done")


def test_removed_remote_file_operations_cannot_be_invoked(tmp_path: Path) -> None:
    ag = Remote296Agent(_make_config(tmp_path))
    try:
        for action, payload in (
            ("file.list", {"project_name": "", "relative_dir": "."}),
            ("file.read", {"project_name": "", "relative_path": "docs/hello.txt"}),
            ("file.transfer_init", {"project_name": "", "relative_path": "docs/up.bin", "direction": "upload"}),
        ):
            res = ag.adapter.handle_request(_req(action, payload), strict_protocol=True)
            assert not res.ok
            assert res.error["code"] == "PermissionDeniedError"
    finally:
        ag.stop("done")


def test_command_runner_maps_ls_alias_to_dir(tmp_path: Path) -> None:
    ag = Remote296Agent(_make_config(tmp_path))
    try:
        proj_dir = tmp_path / "proj_ls"
        proj_dir.mkdir(parents=True, exist_ok=True)
        (proj_dir / "sample.txt").write_text("ok", encoding="utf-8")
        ag.adapter.handle_request(_req("project.register", {"name": "proj_ls", "path": str(proj_dir)}), strict_protocol=True)
        r_ls = ag.adapter.handle_request(
            _req("command.run", {"project_name": "proj_ls", "category": "ls", "args": []}),
            strict_protocol=True,
        )
        assert r_ls.ok, r_ls.error
        assert r_ls.data["command_category"] == "dir"
    finally:
        ag.stop("done")


def test_activity_aware_session_idle_timeout(tmp_path: Path) -> None:
    ag = Remote296Agent(_make_config(tmp_path, session_idle_timeout_sec=5))
    try:
        ag.security._active_controller_session_id = "sess_idle_1"
        ag.security._last_activity_mono = time.monotonic() - 10.0

        # Active desktop stream protects session from idle timeout
        with patch.object(ag.desktop_stream._desktop_slot, "streaming", True):
            assert ag.check_idle_session() is False
            assert ag.security.active_controller_session_id == "sess_idle_1"

        # Active running task protects session from idle timeout
        ag.security._last_activity_mono = time.monotonic() - 10.0
        with patch.object(ag.tasks, "list_tasks", return_value=[{"status": "running"}]):
            assert ag.check_idle_session() is False
            assert ag.security.active_controller_session_id == "sess_idle_1"

        # Genuinely idle session is disconnected without killing agent
        ag.security._last_activity_mono = time.monotonic() - 10.0
        assert ag.check_idle_session() is True
        assert ag.security.active_controller_session_id is None
    finally:
        ag.stop("done")
