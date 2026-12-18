"""NEXUS Windows PC Agent integration and unit test suite (20 scenarios)."""

from __future__ import annotations

import base64
import hashlib
import io
import sys
import time
import uuid
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from PIL import Image

from agent import Remote296Agent
from config import AgentConfig
from core.crypto_channel import SessionCryptoChannel
from core.lifecycle import is_interactive_desktop_available
from engines.app_discovery import WindowsAppDiscoverer
from engines.command_runner import CommandRunner
from gateway.request_schema import PROTOCOL_NAME, PROTOCOL_VERSION
from server.relay_client import RelayState


def _req(action: str, payload: dict[str, Any] | None = None, *, session_id: str | None = None, confirmation_token: str | None = None) -> dict[str, Any]:
    return {
        "protocol": PROTOCOL_NAME,
        "version": PROTOCOL_VERSION,
        "request_id": f"req_{uuid.uuid4().hex[:16]}",
        "action": action,
        "session_id": session_id,
        "confirmation_token": confirmation_token,
        "payload": payload or {},
    }


def test_01_windows_app_discovery_sources_and_dedup(tmp_path: Path) -> None:
    fake_exe = tmp_path / "DemoApp.exe"
    fake_exe.write_bytes(b"MZ")

    disc = WindowsAppDiscoverer(cache_ttl_sec=60.0)
    with (
        patch.object(
            disc,
            "_scan_start_menu_shortcuts",
            return_value=[{"display_name": "Demo App", "executable": str(fake_exe), "source": "start_menu"}],
        ),
        patch.object(
            disc,
            "_scan_registry_apps",
            return_value=[{"display_name": "Demo App", "executable": str(fake_exe), "source": "registry_app_paths"}],
        ),
        patch.object(
            disc,
            "_scan_start_apps_uwp",
            return_value=[{"display_name": "My UWP Tool", "aumid": "Demo.Tool_123!App", "source": "uwp_start_apps"}],
        ),
    ):
        catalog = disc.get_catalog(refresh=True)
        demo_matches = [a for a in catalog.values() if a.executable and a.executable.lower() == str(fake_exe.resolve()).lower()]
        assert len(demo_matches) == 1
        assert set(demo_matches[0].sources) == {"start_menu", "registry_app_paths"}
        assert demo_matches[0].available is True
        assert any(a.aumid == "Demo.Tool_123!App" for a in catalog.values())

    # Real Windows discovery check (builtins + installed Windows apps)
    if sys.platform == "win32":
        real_disc = WindowsAppDiscoverer(cache_ttl_sec=60.0)
        real_cat = real_disc.get_catalog(refresh=True)
        assert len(real_cat) >= 4
        assert "notepad" in real_cat


def test_02_unavailable_app_and_refresh_cache_invalidation(agent_instance: Remote296Agent, tmp_path: Path) -> None:
    missing_exe = tmp_path / "missing_tool.exe"
    disc = agent_instance.apps._discoverer
    with (
        patch.object(
            disc,
            "_scan_start_menu_shortcuts",
            return_value=[{"display_name": "Missing Tool", "executable": str(missing_exe), "source": "start_menu"}],
        ),
        patch.object(disc, "_scan_registry_apps", return_value=[]),
        patch.object(disc, "_scan_start_apps_uwp", return_value=[]),
    ):
        r1 = agent_instance.adapter.handle_request(_req("app.list", {"refresh": True, "include_unavailable": True}), strict_protocol=True)
        assert r1.ok, r1.error
        missing = [a for a in r1.data["apps"] if a["display_name"] == "Missing Tool"]
        assert missing and missing[0]["available"] is False and missing[0]["installed"] is False

        # Now executable appears on disk -> explicit refresh detects it
        missing_exe.write_bytes(b"MZ")
        ref = agent_instance.adapter.handle_request(_req("app.refresh"), strict_protocol=True)
        assert ref.ok and ref.data["refreshed"] is True
        r2 = agent_instance.adapter.handle_request(_req("app.search", {"query": "Missing Tool"}), strict_protocol=True)
        assert r2.ok and r2.data["apps"][0]["available"] is True


def test_03_app_icon_and_list_relay_size_budget(agent_instance: Remote296Agent) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows-only icon test")
    list_resp = agent_instance.adapter.handle_request(_req("app.list", {"limit": 60}), strict_protocol=True)
    assert list_resp.ok, list_resp.error
    import json

    raw_bytes = len(json.dumps(list_resp.to_dict(), separators=(",", ":")).encode("utf-8"))
    assert raw_bytes < agent_instance.config.render_max_message_bytes

    icon_resp = agent_instance.adapter.handle_request(_req("app.icon", {"app_id": "notepad", "size": 32}), strict_protocol=True)
    assert icon_resp.ok, icon_resp.error
    assert icon_resp.data["format"] == "PNG"
    decoded = base64.b64decode(icon_resp.data["image_base64"])
    assert decoded.startswith(b"\x89PNG")


def test_04_real_windows_app_launch_and_unknown_error(agent_instance: Remote296Agent) -> None:
    r_unk = agent_instance.adapter.handle_request(_req("app.launch", {"app_id": "does_not_exist_xyz"}), strict_protocol=True)
    assert not r_unk.ok
    assert r_unk.error["code"] == "ApplicationNotFoundError"

    if sys.platform != "win32":
        pytest.skip("Windows-only launch test")
    desktop_ok, _ = is_interactive_desktop_available()
    r = agent_instance.adapter.handle_request(
        _req("app.launch", {"app_id": "notepad", "wait_for_window_sec": 3.5 if desktop_ok else 0.2}),
        strict_protocol=True,
    )
    assert r.ok, r.error
    pid = int(r.data["pid"])
    pids = [int(p) for p in (r.data.get("pids") or [pid])]
    hwnd = r.data.get("hwnd")
    try:
        assert pid > 0
        if desktop_ok:
            assert hwnd is not None and r.data["window_detected"] is True
    finally:
        import psutil

        for p in pids:
            try:
                psutil.Process(p).terminate()
            except Exception:
                pass


def test_05_multi_window_and_app_close_confirmation_token(agent_instance: Remote296Agent) -> None:
    fake_windows = [
        {"hwnd": 1001, "pid": 500, "process_name": "notepad.exe", "title": "Doc 1 - Notepad", "minimized": False},
        {"hwnd": 1002, "pid": 501, "process_name": "notepad.exe", "title": "Doc 2 - Notepad", "minimized": False},
    ]
    with (
        patch.object(agent_instance.apps, "list_windows", return_value=fake_windows),
        patch("engines.application_manager.win32gui.IsWindow", return_value=True),
        patch("engines.application_manager.win32process.GetWindowThreadProcessId", return_value=(1, 501)),
        patch("engines.application_manager.win32gui.PostMessage") as mock_post,
    ):
        st = agent_instance.adapter.handle_request(_req("app.status", {"app_id": "notepad"}), strict_protocol=True)
        assert st.ok and len(st.data["windows"]) == 2

        no_tok = agent_instance.adapter.handle_request(_req("app.close", {"hwnd": 1002}), strict_protocol=True)
        assert not no_tok.ok and no_tok.error["code"] == "PermissionDeniedError"

        c_req = agent_instance.adapter.handle_request(
            _req("security.request_confirmation", {"action": "app.close", "target": "1001"}),
            strict_protocol=True,
        )
        assert c_req.ok
        tok = c_req.data["confirmation_token"]

        wrong = agent_instance.adapter.handle_request(
            _req("app.close", {"hwnd": 1002}, confirmation_token=tok),
            strict_protocol=True,
        )
        assert not wrong.ok and wrong.error["code"] == "PermissionDeniedError"

        c_req2 = agent_instance.adapter.handle_request(
            _req("security.request_confirmation", {"action": "app.close", "target": "1002"}),
            strict_protocol=True,
        )
        tok2 = c_req2.data["confirmation_token"]
        good = agent_instance.adapter.handle_request(
            _req("app.close", {"hwnd": 1002}, confirmation_token=tok2),
            strict_protocol=True,
        )
        assert good.ok and good.data["close_requested"] is True
        mock_post.assert_called_once()

        reused = agent_instance.adapter.handle_request(
            _req("app.close", {"hwnd": 1002}, confirmation_token=tok2),
            strict_protocol=True,
        )
        assert not reused.ok


def test_06_console_command_incremental_stdout_stderr(agent_instance: Remote296Agent, sample_project: tuple[str, Path]) -> None:
    proj_name, proj_dir = sample_project
    script = proj_dir / "cli_out.py"
    script.write_text(
        "import sys\n"
        "print('OUT_LINE_1', flush=True)\n"
        "print('ERR_LINE_1', file=sys.stderr, flush=True)\n"
        "print('OUT_LINE_2', flush=True)\n",
        encoding="utf-8",
    )
    run_resp = agent_instance.adapter.handle_request(
        _req("command.run", {"project_name": proj_name, "category": "python_script", "args": ["cli_out.py"]}),
        strict_protocol=True,
    )
    assert run_resp.ok, run_resp.error
    task_id = run_resp.data["task_id"]

    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        st = agent_instance.adapter.handle_request(_req("task.status", {"task_id": task_id}), strict_protocol=True)
        if st.data["status"] in ("completed", "failed"):
            break
        time.sleep(0.05)

    out_all = agent_instance.adapter.handle_request(_req("task.output", {"task_id": task_id, "since_seq": 0}), strict_protocol=True)
    assert out_all.ok and out_all.data["status"] == "completed" and out_all.data["exit_code"] == 0
    assert "OUT_LINE_1" in out_all.data["stdout_preview"]
    assert "ERR_LINE_1" in out_all.data["stderr_preview"]
    assert out_all.data["latest_seq"] >= 3

    out_delta = agent_instance.adapter.handle_request(
        _req("task.output", {"task_id": task_id, "since_seq": out_all.data["latest_seq"]}),
        strict_protocol=True,
    )
    assert out_delta.ok and out_delta.data["chunks"] == []


def test_07_task_send_input_interactive_stdin_and_eof(agent_instance: Remote296Agent, sample_project: tuple[str, Path]) -> None:
    proj_name, proj_dir = sample_project
    script = proj_dir / "interactive_echo.py"
    script.write_text(
        "import sys\n"
        "for line in sys.stdin:\n"
        "    print('GOT:' + line.strip(), flush=True)\n",
        encoding="utf-8",
    )
    run_resp = agent_instance.adapter.handle_request(
        _req(
            "command.run",
            {
                "project_name": proj_name,
                "category": "python_script",
                "args": ["interactive_echo.py"],
                "enable_stdin": True,
            },
        ),
        strict_protocol=True,
    )
    assert run_resp.ok, run_resp.error
    tid = run_resp.data["task_id"]

    s1 = agent_instance.adapter.handle_request(
        _req("task.send_input", {"task_id": tid, "input": "hello_nexus\n", "eof": True}),
        strict_protocol=True,
    )
    assert s1.ok and s1.data["delivered"] is True

    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        st = agent_instance.adapter.handle_request(_req("task.status", {"task_id": tid}), strict_protocol=True)
        if st.data["status"] == "completed":
            break
        time.sleep(0.05)

    out = agent_instance.adapter.handle_request(_req("task.output", {"task_id": tid}), strict_protocol=True)
    assert "GOT:hello_nexus" in out.data["stdout_preview"]


def test_08_real_win32_window_screenshot_capture(agent_instance: Remote296Agent) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows-only capture test")
    desktop_ok, _ = is_interactive_desktop_available()
    if not desktop_ok:
        pytest.skip("Interactive desktop required for Win32 PrintWindow test")

    launch = agent_instance.adapter.handle_request(
        _req("app.launch", {"app_id": "notepad", "wait_for_window_sec": 4.0}),
        strict_protocol=True,
    )
    assert launch.ok and launch.data.get("hwnd")
    hwnd = int(launch.data["hwnd"])
    pids = [int(p) for p in (launch.data.get("pids") or [launch.data["pid"]])]
    try:
        time.sleep(0.3)
        cap = agent_instance.adapter.handle_request(
            _req("app.capture_window", {"hwnd": hwnd, "max_width": 800, "max_height": 600, "quality": 80}),
            strict_protocol=True,
        )
        assert cap.ok, cap.error
        assert cap.data["hwnd"] == hwnd
        assert cap.data["window_status"] == "visible"
        raw = base64.b64decode(cap.data["image_base64"])
        img = Image.open(io.BytesIO(raw))
        assert img.width > 0 and img.height > 0
        assert img.width <= 800 and img.height <= 600
    finally:
        import psutil

        for p in pids:
            try:
                psutil.Process(p).terminate()
            except Exception:
                pass


def test_09_window_capture_minimized_closed_and_relay_chunking(tmp_path: Path) -> None:
    cfg = AgentConfig.from_env(base_dir=tmp_path)
    cfg.render_max_message_bytes = 6000
    ag = Remote296Agent(cfg)
    try:
        with patch("core.lifecycle.is_interactive_desktop_available", return_value=(True, "ok")):
            if sys.platform == "win32":
                with patch("win32gui.IsWindow", return_value=False):
                    miss = ag.adapter.handle_request(_req("app.capture_window", {"hwnd": 999999}), strict_protocol=True)
                    assert not miss.ok and miss.error["code"] == "LookupError"

                with (
                    patch("win32gui.IsWindow", return_value=True),
                    patch("win32gui.IsIconic", return_value=True),
                ):
                    min_err = ag.adapter.handle_request(_req("app.capture_window", {"hwnd": 12345}), strict_protocol=True)
                    assert not min_err.ok and min_err.error["code"] == "DesktopUnavailableError"

            # Simulated oversized window screenshot over Render -> chunked into screen.frame_chunk with hwnd
            img = Image.new("RGB", (320, 200), color=(40, 120, 200))
            with (
                patch.object(
                    ag.desktop_capture,
                    "_grab_window_image_win32",
                    return_value=(img, {"hwnd": 777, "pid": 42, "process_name": "app.exe", "title": "Win", "minimized": False, "window_status": "visible"}),
                ),
                patch("engines.desktop_capture.is_interactive_desktop_available", return_value=(True, "ok")),
                patch.object(ag.security, "is_session_valid", return_value=True),
            ):
                shared, salt, th = b"a" * 32, b"b" * 32, b"c" * 32
                pc_ch = SessionCryptoChannel("sess_wc", ag.security.pc_device_id, "apk_1", shared, salt, th, local_role="pc")
                apk_ch = SessionCryptoChannel("sess_wc", ag.security.pc_device_id, "apk_1", shared, salt, th, local_role="client")
                ag.security._session_channels["sess_wc"] = pc_ch
                ag.security._active_controller_session_id = "sess_wc"
                ag.relay._state = RelayState.SESSION_ACTIVE
                ag.relay._active_apk_id = "apk_1"
                ag.relay._active_relay_session_id = "sess_wc"

                enc_req = apk_ch.encrypt_message(
                    _req("app.capture_window", {"hwnd": 777, "format": "PNG"}, session_id="sess_wc")
                )
                # Verify PNG > 6000 triggers chunking or direct frame cleanly
                ag.relay._handle_encrypted_message("apk_1", enc_req, conn_gen=ag.relay.connection_generation)
                msgs = []
                while True:
                    try:
                        msgs.append(ag.relay._outbound_queue.get_nowait()["_plaintext"])
                    except Exception:
                        break
                assert msgs
                if any(m.get("event_type") == "screen.frame_chunk" for m in msgs):
                    chunks = [m for m in msgs if m.get("event_type") == "screen.frame_chunk"]
                    assert all(c["data"]["hwnd"] == 777 for c in chunks)
    finally:
        ag.stop("done")


def test_10_fullscreen_desktop_capture_and_relay_chunking(tmp_path: Path) -> None:
    cfg = AgentConfig.from_env(base_dir=tmp_path)
    cfg.render_max_message_bytes = 16384
    ag = Remote296Agent(cfg)
    try:
        desktop_ok, _ = is_interactive_desktop_available()
        if desktop_ok:
            cap = ag.adapter.handle_request(
                _req("desktop.capture", {"max_width": 640, "max_height": 360, "force": True}),
                strict_protocol=True,
            )
            if cap.ok:
                assert len(base64.b64decode(cap.data["image_base64"])) > 0
            else:
                # Headless / display-off Windows session correctly reports DesktopUnavailableError
                assert cap.error["code"] == "DesktopUnavailableError"

        raw_fake = b"X" * 20000
        b64_fake = base64.b64encode(raw_fake).decode("ascii")
        summary = ag.relay._enqueue_chunked_screen(
            session_id="sess_1",
            apk_id="apk_1",
            b64_data=b64_fake,
            meta={"frame_id": "frm_10", "sequence": 5, "width": 640, "height": 360, "format": "JPEG", "bytes": len(raw_fake)},
            priority=2,
            gen=ag.relay.connection_generation,
        )
        assert summary["chunked"] is True
        assert summary["sha256"] == hashlib.sha256(raw_fake).hexdigest()
        items = []
        while True:
            try:
                items.append(ag.relay._outbound_queue.get_nowait()["_plaintext"])
            except Exception:
                break
        assert len(items) == summary["total_chunks"]
        assert "".join(it["data"]["chunk_b64"] for it in items) == b64_fake
    finally:
        ag.stop("done")


def test_11_desktop_stream_sequence_skip_and_adaptive_backoff(agent_instance: Remote296Agent) -> None:
    stream = agent_instance.desktop_stream
    q = stream.register_subscriber("sub_1")
    try:
        bad = agent_instance.adapter.handle_request(_req("desktop.stream_start", {"fps": 200}), strict_protocol=True)
        assert not bad.ok

        st = agent_instance.adapter.handle_request(
            _req("desktop.stream_start", {"fps": 30, "quality": 80}),
            strict_protocol=True,
        )
        assert st.ok and st.data["streaming"] is True

        # Trigger adaptive backoff
        stream.report_backpressure(True)
        status_after = stream.get_status()
        assert status_after["effective_fps"] < 30.0
        assert status_after["effective_quality"] < 80
        assert q is not None
    finally:
        stream.unregister_subscriber("sub_1")
        stream.stop_stream()


def test_12_desktop_stream_and_input_wakeup_disconnect(agent_instance: Remote296Agent) -> None:
    woke = []
    q = agent_instance.desktop_stream.register_subscriber("sub_wake", on_frame=lambda: woke.append(True))
    agent_instance.desktop_stream._broadcast_frame({"frame_id": "f1", "sequence": 1, "frame_base64": "AAAA"})
    assert woke == [True]
    assert q.qsize() == 1

    with patch.object(agent_instance.desktop_stream, "stop_stream", wraps=agent_instance.desktop_stream.stop_stream) as spy_stop:
        agent_instance._on_remote_disconnect("client_disconnected")
        spy_stop.assert_called_once()


def test_13_real_windows_terminal_session_start(agent_instance: Remote296Agent) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows-only terminal test")
    res = agent_instance.adapter.handle_request(
        _req("terminal.session_start", {"shell": "cmd"}, session_id="sess_t13"),
        strict_protocol=True,
    )
    assert res.ok, res.error
    tid = res.data["terminal_id"]
    try:
        assert res.data["shell"] == "cmd"
        assert res.data["pid"] > 0
        assert res.data["status"] == "running"
    finally:
        agent_instance.adapter.handle_request(_req("terminal.close", {"terminal_id": tid}, session_id="sess_t13"), strict_protocol=True)


def test_14_terminal_input_output_and_cwd_tracking(agent_instance: Remote296Agent, tmp_path: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows-only terminal test")
    sub = tmp_path / "subdir_cwd"
    sub.mkdir()
    start = agent_instance.adapter.handle_request(
        _req("terminal.session_start", {"shell": "cmd", "cwd": str(tmp_path)}, session_id="sess_t14"),
        strict_protocol=True,
    )
    assert start.ok, start.error
    tid = start.data["terminal_id"]
    try:
        inp = agent_instance.adapter.handle_request(
            _req("terminal.input", {"terminal_id": tid, "input": f"cd \"{sub}\"\n"}, session_id="sess_t14"),
            strict_protocol=True,
        )
        assert inp.ok
        inp2 = agent_instance.adapter.handle_request(
            _req("terminal.input", {"terminal_id": tid, "input": "pwd\n"}, session_id="sess_t14"),
            strict_protocol=True,
        )
        assert inp2.ok
        deadline = time.monotonic() + 5.0
        combined = ""
        latest = 0
        cwd_seen = ""
        while time.monotonic() < deadline:
            out = agent_instance.adapter.handle_request(
                _req("terminal.output", {"terminal_id": tid, "since_seq": latest}, session_id="sess_t14"),
                strict_protocol=True,
            )
            assert out.ok
            latest = out.data["latest_seq"]
            cwd_seen = out.data["cwd"]
            combined += "".join(c["chunk"] for c in out.data["chunks"])
            if str(sub) in combined:
                break
            time.sleep(0.05)
        assert str(sub) in combined
        assert Path(cwd_seen).resolve() == sub.resolve()
    finally:
        agent_instance.adapter.handle_request(_req("terminal.close", {"terminal_id": tid}, session_id="sess_t14"), strict_protocol=True)


def test_15_terminal_stderr_nonzero_and_exit_state_event(agent_instance: Remote296Agent, tmp_path: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows-only terminal test")
    import queue as q_mod

    state_events: q_mod.Queue[dict[str, Any]] = q_mod.Queue()

    def _on_state(ev: Any) -> None:
        state_events.put(ev.payload)

    agent_instance.event_bus.subscribe("terminal.state_changed", _on_state)
    try:
        non_git = tmp_path / "not_a_repo"
        non_git.mkdir()
        start = agent_instance.adapter.handle_request(
            _req("terminal.session_start", {"shell": "cmd", "cwd": str(non_git)}, session_id="sess_t15"),
            strict_protocol=True,
        )
        assert start.ok
        tid = start.data["terminal_id"]
        r_git = agent_instance.adapter.handle_request(
            _req("terminal.input", {"terminal_id": tid, "input": "git status\n"}, session_id="sess_t15"),
            strict_protocol=True,
        )
        assert r_git.ok, r_git.error
        deadline = time.monotonic() + 6.0
        saw_stderr = False
        while time.monotonic() < deadline:
            out = agent_instance.adapter.handle_request(_req("terminal.output", {"terminal_id": tid}, session_id="sess_t15"), strict_protocol=True)
            if any(c["stream"] == "stderr" for c in out.data["chunks"]) and any("[exit_code=" in c["chunk"] for c in out.data["chunks"]):
                saw_stderr = True
                break
            time.sleep(0.05)
        assert saw_stderr

        agent_instance.adapter.handle_request(_req("terminal.close", {"terminal_id": tid}, session_id="sess_t15"), strict_protocol=True)
        close_ev = None
        while not state_events.empty():
            payload = state_events.get_nowait()
            if payload.get("terminal_id") == tid and payload.get("status") == "closed":
                close_ev = payload
        assert close_ev is not None
    finally:
        agent_instance.event_bus.unsubscribe("terminal.state_changed", _on_state)


def test_16_terminal_ctrl_c_interrupt_safety(agent_instance: Remote296Agent) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows-only terminal test")
    start = agent_instance.adapter.handle_request(
        _req("terminal.session_start", {"shell": "cmd"}, session_id="sess_t16"),
        strict_protocol=True,
    )
    assert start.ok
    tid = start.data["terminal_id"]
    try:
        agent_instance.adapter.handle_request(
            _req("terminal.input", {"terminal_id": tid, "input": f"\"{sys.executable}\" -c \"import time; time.sleep(30)\"\n"}, session_id="sess_t16"),
            strict_protocol=True,
        )
        time.sleep(0.4)
        intr = agent_instance.adapter.handle_request(
            _req("terminal.input", {"terminal_id": tid, "signal": "ctrl_c"}, session_id="sess_t16"),
            strict_protocol=True,
        )
        assert intr.ok and intr.data["signal"] == "ctrl_c"
    finally:
        agent_instance.adapter.handle_request(_req("terminal.close", {"terminal_id": tid}, session_id="sess_t16"), strict_protocol=True)


def test_17_terminal_close_and_post_close_rejection(agent_instance: Remote296Agent) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows-only terminal test")
    start = agent_instance.adapter.handle_request(
        _req("terminal.session_start", {"shell": "cmd"}, session_id="sess_t17"),
        strict_protocol=True,
    )
    tid = start.data["terminal_id"]
    closed = agent_instance.adapter.handle_request(_req("terminal.close", {"terminal_id": tid}, session_id="sess_t17"), strict_protocol=True)
    assert closed.ok and closed.data["closed"] is True

    after = agent_instance.adapter.handle_request(
        _req("terminal.input", {"terminal_id": tid, "input": "echo fail\n"}, session_id="sess_t17"),
        strict_protocol=True,
    )
    assert not after.ok and after.error["code"] == "TerminalError"


def test_18_remote_disconnect_cleans_streams_terminals_and_stdin(agent_instance: Remote296Agent, sample_project: tuple[str, Path]) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows-only disconnect cleanup test")
    proj_name, proj_dir = sample_project
    term = agent_instance.adapter.handle_request(_req("terminal.session_start", {"shell": "cmd"}, session_id="sess_dc"), strict_protocol=True)
    assert term.ok
    tid = term.data["terminal_id"]

    script = proj_dir / "wait_stdin.py"
    script.write_text("import sys\nsys.stdin.read()\n", encoding="utf-8")
    task = agent_instance.adapter.handle_request(
        _req("command.run", {"project_name": proj_name, "category": "python_script", "args": ["wait_stdin.py"], "enable_stdin": True}, session_id="sess_dc"),
        strict_protocol=True,
    )
    assert task.ok
    task_id = task.data["task_id"]

    agent_instance._on_remote_disconnect("session_lost")
    time.sleep(0.3)

    listed = agent_instance.adapter.handle_request(_req("terminal.list", {}, session_id="sess_dc"), strict_protocol=True)
    assert all(s["status"] != "running" for s in listed.data["sessions"] if s["terminal_id"] == tid)
    st = agent_instance.adapter.handle_request(_req("task.status", {"task_id": task_id}), strict_protocol=True)
    assert st.data["status"] in ("cancelled", "failed", "completed")


def test_19_protocol_v2_auth_dedup_scope_and_session_isolation(agent_instance: Remote296Agent) -> None:
    bad_action = agent_instance.adapter.handle_request(_req("system.arbitrary_exec", {}), strict_protocol=True)
    assert not bad_action.ok and bad_action.error["code"] == "PermissionDeniedError"

    r_ok = _req("agent.status")
    first = agent_instance.adapter.handle_request(r_ok, strict_protocol=True)
    dup = agent_instance.adapter.handle_request(r_ok, strict_protocol=True)
    assert first.ok and not dup.ok and dup.error["code"] == "DuplicateRequestError"

    if sys.platform == "win32":
        t = agent_instance.adapter.handle_request(_req("terminal.session_start", {"shell": "cmd"}, session_id="sess_owner"), strict_protocol=True)
        tid = t.data["terminal_id"]
        try:
            other = agent_instance.adapter.handle_request(
                _req("terminal.input", {"terminal_id": tid, "input": "echo hi\n"}, session_id="sess_other"),
                strict_protocol=True,
            )
            assert not other.ok and other.error["code"] == "PermissionDeniedError"
        finally:
            agent_instance.adapter.handle_request(_req("terminal.close", {"terminal_id": tid}, session_id="sess_owner"), strict_protocol=True)


def test_20_backward_compat_command_categories_and_dep_confirmation(agent_instance: Remote296Agent, sample_project: tuple[str, Path]) -> None:
    proj_name, _proj_dir = sample_project
    types_resp = agent_instance.adapter.handle_request(_req("command.list_types"), strict_protocol=True)
    assert types_resp.ok
    assert set(types_resp.data["categories"]) == set(CommandRunner.SUPPORTED_CATEGORIES)
    assert len(CommandRunner.SUPPORTED_CATEGORIES) == 10

    no_tok = agent_instance.adapter.handle_request(
        _req("command.run", {"project_name": proj_name, "category": "dependency_install", "args": ["requests"]}),
        strict_protocol=True,
    )
    assert not no_tok.ok and no_tok.error["code"] == "PermissionDeniedError"

    dir_resp = agent_instance.adapter.handle_request(
        _req("command.run", {"project_name": proj_name, "category": "dir", "args": ["."]}),
        strict_protocol=True,
    )
    assert dir_resp.ok
    deadline = time.monotonic() + 6.0
    while time.monotonic() < deadline:
        st = agent_instance.adapter.handle_request(_req("task.status", {"task_id": dir_resp.data["task_id"]}), strict_protocol=True)
        if st.data["status"] == "completed":
            break
        time.sleep(0.05)
    assert st.data["status"] == "completed"
