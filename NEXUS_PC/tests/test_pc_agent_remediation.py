"""Comprehensive regression tests for NEXUS 296 PC Agent remediation."""

from __future__ import annotations

import queue
import shutil
import sys
import time
import uuid
from pathlib import Path
from unittest.mock import patch

import pytest
from PIL import Image

from agent import Remote296Agent
from core.priority_queue import PRIORITY_SCREEN_FRAME, PriorityOutboundQueue
from engines.app_discovery import (
    DiscoveredApp,
    WindowsAppDiscoverer,
    _is_installer_or_untrusted_exe,
    _resolve_squirrel_target,
)
from engines.application_manager import ApplicationNotFoundError
from engines.desktop_capture import DesktopCaptureEngine, DesktopUnavailableError
from gateway.request_schema import PROTOCOL_NAME, PROTOCOL_VERSION


def _req(action: str, payload: dict | None = None) -> dict:
    return {
        "protocol": PROTOCOL_NAME,
        "version": PROTOCOL_VERSION,
        "request_id": f"req_{uuid.uuid4().hex[:16]}",
        "action": action,
        "payload": payload or {},
    }


def test_installer_filtering_and_squirrel_resolution(tmp_path: Path) -> None:
    assert _is_installer_or_untrusted_exe(r"C:\Temp\setup.exe") is True
    assert _is_installer_or_untrusted_exe(r"C:\ProgramData\Package Cache\{123}\vc_redist.x64.exe") is True
    assert _is_installer_or_untrusted_exe(r"C:\Users\u\AppData\Local\Discord\Update.exe") is True
    assert _is_installer_or_untrusted_exe(r"C:\Program Files\App\myapp.exe") is False

    # Squirrel Update.exe --processStart resolves to app-1.0.0\Discord.exe
    sq_root = tmp_path / "Discord"
    app_ver = sq_root / "app-1.0.9001"
    app_ver.mkdir(parents=True)
    upd = sq_root / "Update.exe"
    upd.write_bytes(b"MZ")
    real_exe = app_ver / "Discord.exe"
    real_exe.write_bytes(b"MZ")

    resolved, args = _resolve_squirrel_target(str(upd), "--processStart Discord.exe")
    assert resolved == str(real_exe.resolve())
    assert args == []

    # Bare Update.exe without --processStart is rejected
    bad_res, bad_args = _resolve_squirrel_target(str(upd), None)
    assert bad_res is None and bad_args == []


def test_uwp_apps_do_not_falsely_mark_all_uwp_running(agent_instance: Remote296Agent) -> None:
    fake_catalog = {
        "photos_1": DiscoveredApp(
            app_id="photos_1",
            display_name="Microsoft Photos",
            aumid="Microsoft.Windows.Photos_8wekyb3d8bbwe!App",
            available=True,
            installed=True,
            source="uwp_start_apps",
            process_names=["ApplicationFrameHost.exe"],
        ),
        "store_1": DiscoveredApp(
            app_id="store_1",
            display_name="Microsoft Store",
            aumid="Microsoft.WindowsStore_8wekyb3d8bbwe!App",
            available=True,
            installed=True,
            source="uwp_start_apps",
            process_names=["ApplicationFrameHost.exe"],
        ),
    }
    fake_windows = [
        {
            "hwnd": 55501,
            "pid": 9001,
            "process_name": "ApplicationFrameHost.exe",
            "title": "Microsoft Photos",
            "minimized": False,
        }
    ]
    with (
        patch.object(agent_instance.apps._discoverer, "get_catalog", return_value=fake_catalog),
        patch.object(agent_instance.apps, "_snapshot_runtime", return_value=(fake_windows, {"applicationframehost.exe": [9001]})),
    ):
        apps = agent_instance.apps.list_apps()
        by_id = {a["app_id"]: a for a in apps}
        assert by_id["photos_1"]["running"] is True
        assert by_id["photos_1"]["hwnd"] == 55501
        assert by_id["store_1"]["running"] is False
        assert by_id["store_1"]["hwnd"] is None
        assert by_id["store_1"]["pids"] == []
        assert agent_instance.apps._lookup_app_id_for_process("ApplicationFrameHost.exe") is None


def test_launch_app_refuses_installer_binary(agent_instance: Remote296Agent, tmp_path: Path) -> None:
    fake_setup = tmp_path / "setup.exe"
    fake_setup.write_bytes(b"MZ")
    fake_catalog = {
        "bad_inst": DiscoveredApp(
            app_id="bad_inst",
            display_name="Bad Installer",
            executable=str(fake_setup),
            available=True,
            installed=True,
            source="discovered",
        )
    }
    with patch.object(agent_instance.apps._discoverer, "get_catalog", return_value=fake_catalog):
        with pytest.raises(ApplicationNotFoundError, match="Refusing to launch installer"):
            agent_instance.apps.launch_app("bad_inst")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PrintWindow isolation test")
def test_grab_window_refuses_bitblt_desktop_leak_when_printwindow_fails() -> None:
    class _FakeDC:
        def GetSafeHdc(self):
            return 123
        def CreateCompatibleDC(self):
            return self
        def SelectObject(self, _):
            pass
        def DeleteDC(self):
            pass

    class _FakeBmp:
        def CreateCompatibleBitmap(self, *_):
            pass
        def GetHandle(self):
            return 1

    with (
        patch("win32gui.IsWindow", return_value=True),
        patch("win32gui.IsIconic", return_value=False),
        patch("win32gui.IsWindowVisible", return_value=True),
        patch("win32gui.GetWindowText", return_value="Test Window"),
        patch("win32process.GetWindowThreadProcessId", return_value=(1, 42)),
        patch("win32gui.GetWindowRect", return_value=(0, 0, 800, 600)),
        patch("win32gui.GetWindowDC", return_value=10),
        patch("win32ui.CreateDCFromHandle", return_value=_FakeDC()),
        patch("win32ui.CreateBitmap", return_value=_FakeBmp()),
        patch("win32gui.DeleteObject"),
        patch("win32gui.ReleaseDC"),
        patch("engines.desktop_capture.ctypes.windll.user32.PrintWindow", return_value=0),
    ):
        with pytest.raises(DesktopUnavailableError, match="cannot be captured in isolation"):
            DesktopCaptureEngine._grab_window_image_win32(99999)


@pytest.mark.skipif(sys.platform != "win32" or shutil.which("ffmpeg") is None, reason="Requires Windows + ffmpeg")
def test_video_request_keyframe_generates_real_idr_and_recovers_from_desktop_unavailable(
    agent_instance: Remote296Agent,
) -> None:
    configs: queue.Queue[dict] = queue.Queue()
    frames: queue.Queue[dict] = queue.Queue()
    desktop_events: queue.Queue[dict] = queue.Queue()
    agent_instance.event_bus.subscribe("video.config", lambda ev: configs.put(ev.payload))
    agent_instance.event_bus.subscribe("video.frame", lambda ev: frames.put(ev.payload))
    agent_instance.event_bus.subscribe("desktop.changed", lambda ev: desktop_events.put(ev.payload))

    state_flag = {"ok": True}

    def fake_desktop_avail():
        if state_flag["ok"]:
            return True, "ok"
        return False, "locked"

    with (
        patch("engines.video_streamer.is_interactive_desktop_available", side_effect=fake_desktop_avail),
        patch("PIL.ImageGrab.grab", return_value=Image.new("RGB", (640, 360), color=(30, 70, 130))),
    ):
        r_start = agent_instance.adapter.handle_request(
            _req("video.stream_start", {"stream_mode": "desktop", "width": 640, "height": 360, "fps": 30, "bitrate_kbps": 800}),
            strict_protocol=True,
        )
        assert r_start.ok, r_start.error
        sid = r_start.data["stream_id"]
        try:
            cfg1 = configs.get(timeout=8.0)
            assert cfg1["stream_id"] == sid

            # Drain initial frames
            first = frames.get(timeout=8.0)
            assert first["stream_id"] == sid
            while not frames.empty():
                frames.get_nowait()

            # Trigger real IDR keyframe recovery
            r_kf = agent_instance.adapter.handle_request(_req("video.request_keyframe"), strict_protocol=True)
            assert r_kf.ok and r_kf.data["accepted"] is True and r_kf.data["idr_restart"] is True

            cfg2 = configs.get(timeout=8.0)
            assert cfg2["stream_id"] == sid
            idr_seen = False
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                try:
                    f = frames.get(timeout=0.5)
                    if f["is_keyframe"]:
                        idr_seen = True
                        break
                except queue.Empty:
                    pass
            assert idr_seen, "Expected a genuine IDR frame after request_keyframe()"

            # Simulate transient desktop unavailability -> recovery
            state_flag["ok"] = False
            ev_down = desktop_events.get(timeout=5.0)
            assert ev_down["desktop_available"] is False
            state_flag["ok"] = True
            ev_up = desktop_events.get(timeout=5.0)
            assert ev_up["desktop_available"] is True
        finally:
            r_stop = agent_instance.adapter.handle_request(_req("video.stream_stop"), strict_protocol=True)
            assert r_stop.ok and r_stop.data["stopped"] is True


def test_priority_queue_screen_frame_count() -> None:
    pq = PriorityOutboundQueue(maxsize=32, max_screen_frames=12)
    assert pq.screen_frame_count() == 0
    pq.put_nowait({"_screen_frame_id": "f1"}, priority=PRIORITY_SCREEN_FRAME)
    pq.put_nowait({"_screen_frame_id": "f1"}, priority=PRIORITY_SCREEN_FRAME)
    pq.put_nowait({"_screen_frame_id": "f2"}, priority=PRIORITY_SCREEN_FRAME)
    assert pq.screen_frame_count() == 2


def test_app_list_returns_full_az_catalog_within_relay_limit(agent_instance: Remote296Agent) -> None:
    import json

    fake_catalog = {
        f"app_{chr(97 + (i % 26))}_{i:03d}": DiscoveredApp(
            app_id=f"app_{chr(97 + (i % 26))}_{i:03d}",
            display_name=f"{chr(65 + (i % 26))}App_{i:03d}",
            executable=rf"C:\Apps\{chr(65 + (i % 26))}App_{i:03d}.exe",
            available=True,
            installed=True,
            source="start_menu",
        )
        for i in range(260)
    }
    with (
        patch.object(agent_instance.apps._discoverer, "get_catalog", return_value=fake_catalog),
        patch.object(agent_instance.apps, "_snapshot_runtime", return_value=([], {})),
    ):
        resp = agent_instance.adapter.handle_request(_req("app.list", {}), strict_protocol=True)
        assert resp.ok, resp.error
        apps = resp.data["apps"]
        assert len(apps) == 260
        assert resp.data["has_more"] is False
        letters = {a["name"][0].upper() for a in apps}
        assert all(ch in letters for ch in "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
        raw_bytes = len(json.dumps(resp.data, separators=(",", ":")).encode("utf-8"))
        assert raw_bytes < 44000


def test_terminal_cls_builtin_and_headless_creationflags(agent_instance: Remote296Agent) -> None:
    import subprocess
    from core.command_security import CommandBlockedError

    sess = agent_instance.adapter.handle_request(_req("terminal.session_start", {}), strict_protocol=True)
    assert sess.ok, sess.error
    tid = sess.data["terminal_id"]

    r_pwd = agent_instance.adapter.handle_request(
        _req("terminal.input", {"terminal_id": tid, "input": "pwd"}),
        strict_protocol=True,
    )
    assert r_pwd.ok

    r_cls = agent_instance.adapter.handle_request(
        _req("terminal.input", {"terminal_id": tid, "input": "cls"}),
        strict_protocol=True,
    )
    assert r_cls.ok
    out = agent_instance.adapter.handle_request(
        _req("terminal.output", {"terminal_id": tid}),
        strict_protocol=True,
    )
    assert out.ok and any("\x1b[2J\x1b[H" in c.get("chunk", "") for c in out.data["chunks"])

    # cls with arguments rejected
    r_bad = agent_instance.adapter.handle_request(
        _req("terminal.input", {"terminal_id": tid, "input": "cls /all"}),
        strict_protocol=True,
    )
    assert not r_bad.ok

    if sys.platform == "win32":
        with patch("engines.terminal_manager.subprocess.Popen") as mock_popen:
            mock_proc = mock_popen.return_value
            mock_proc.pid = 9999
            mock_proc.poll.return_value = 0
            mock_proc.returncode = 0
            mock_proc.stdout = iter([])
            mock_proc.stderr = iter([])
            agent_instance.adapter.handle_request(
                _req("terminal.input", {"terminal_id": tid, "input": "whoami"}),
                strict_protocol=True,
            )
            assert mock_popen.called
            cflags = mock_popen.call_args.kwargs.get("creationflags", 0)
            assert cflags & getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

