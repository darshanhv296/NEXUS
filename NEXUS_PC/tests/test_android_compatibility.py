"""Android <-> Windows PC Agent compatibility tests for NEXUS 296."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from PIL import Image

from agent import Remote296Agent
from config import AgentConfig
from core.security import classify_action_rate_category
from gateway.request_schema import AgentRequest
from server.relay_client import RenderRelayClient


def _make_config(tmp_path: Path) -> AgentConfig:
    tmp_path.mkdir(parents=True, exist_ok=True)
    return AgentConfig(
        base_dir=tmp_path,
        env="development",
        connection_mode="api",
        manual_password="StrongPassword!123",
        rotating_credential_mode="disabled",
        app_encryption_enabled=False,
        outer_encryption_enabled=False,
        enable_network_servers=False,
        render_enabled=False,
        session_idle_timeout_sec=300,
    )


def _req(action: str, payload: dict | None = None, session_id: str | None = None, req_id: str = "req-compat-1") -> AgentRequest:
    return AgentRequest(
        protocol="REMOTE296",
        version="2.0",
        request_id=req_id,
        action=action,
        payload=payload or {},
        session_id=session_id,
    )


def _create_active_session(ag: Remote296Agent, sid: str = "sess-hb-1", ttl_sec: int = 3600) -> str:
    now = datetime.now(timezone.utc)
    ag.db.upsert_paired_device("apk-1", "Pixel 8", "pub-1", "salt-1", "hmac-enc-1")
    ag.db.create_session(
        session_id=sid,
        device_id="apk-1",
        token_hash=ag.security._hash_token("tok-" + sid),
        expires_at=(now + timedelta(seconds=ttl_sec)).isoformat(),
    )
    with ag.security._lock:
        ag.security._active_controller_session_id = sid
        ag.security._last_activity_monotonic = 0.0
    from core.crypto_channel import SessionCryptoChannel

    ch = SessionCryptoChannel(
        sid,
        "pc_test",
        "apk-1",
        b"S" * 32,
        b"N" * 32,
        b"T" * 32,
        local_role="pc",
    )
    with ag.security._lock:
        ag.security._session_channels[sid] = ch
    return sid


def test_auth_heartbeat_refreshes_session_and_rejects_expired(tmp_path: Path) -> None:
    ag = Remote296Agent(_make_config(tmp_path / "hb"))
    try:
        sid = _create_active_session(ag)
        with ag.security._lock:
            ag.security._last_activity_monotonic = 0.0
        resp = ag.adapter.handle_request(_req("auth.heartbeat", {}, session_id=sid, req_id="req-hb-ok"), strict_protocol=True)
        assert resp.ok is True
        assert resp.request_id == "req-hb-ok"
        assert resp.data["session_id"] == sid
        assert resp.data["last_heartbeat_at"]
        assert ag.security.idle_seconds() < 5.0
        assert ag.check_idle_session() is False

        # Expired session must fail with AuthenticationError
        ag.db.close_session(sid, status="expired")
        resp_exp = ag.adapter.handle_request(_req("auth.heartbeat", {}, session_id=sid, req_id="req-hb-exp"), strict_protocol=True)
        assert resp_exp.ok is False
        assert resp_exp.request_id == "req-hb-exp"
        assert resp_exp.error["code"] == "AuthenticationError"
    finally:
        ag.stop("done")


def test_keyboard_expected_hwnd_unicode_and_shortcuts(tmp_path: Path) -> None:
    ag = Remote296Agent(_make_config(tmp_path / "kbd"))
    try:
        with (
            patch("engines.keyboard_engine.is_interactive_desktop_available", return_value=(True, "ok")),
            patch("engines.keyboard_engine.ensure_thread_input_desktop"),
            patch.object(ag.keyboard, "get_foreground_hwnd", return_value=12345),
            patch("engines.keyboard_engine.ctypes.windll.user32.SendInput", side_effect=lambda c, _a, _s: c) as mock_si,
            patch.object(ag.keyboard, "_send_vk", return_value=1) as mock_vk,
        ):
            r_type = ag.adapter.handle_request(
                _req("keyboard.type", {"text": "Hello NEXUS café", "interval_sec": 0.0, "expected_hwnd": 12345}, req_id="req-k1"),
                strict_protocol=True,
            )
            assert r_type.ok is True and r_type.request_id == "req-k1"
            assert r_type.data["accepted_events"] == len("Hello NEXUS café") * 2
            assert mock_si.called

            r_press = ag.adapter.handle_request(
                _req("keyboard.press", {"key": "backspace", "hold": False, "expected_hwnd": 12345}, req_id="req-k2"),
                strict_protocol=True,
            )
            assert r_press.ok is True and r_press.data["key"] == "backspace"

            r_sc = ag.adapter.handle_request(
                _req("keyboard.shortcut", {"keys": ["ctrl", "a"], "expected_hwnd": 12345}, req_id="req-k3"),
                strict_protocol=True,
            )
            assert r_sc.ok is True and r_sc.data["keys"] == ["ctrl", "a"]
            assert mock_vk.called

            # Wrong expected_hwnd must fail with FocusLostError
            r_bad = ag.adapter.handle_request(
                _req("keyboard.type", {"text": "blocked", "expected_hwnd": 99999}, req_id="req-k4"),
                strict_protocol=True,
            )
            assert r_bad.ok is False
            assert r_bad.request_id == "req-k4"
            assert r_bad.error["code"] == "FocusLostError"
    finally:
        ag.stop("done")


def test_mouse_window_relative_and_screen_coordinates(tmp_path: Path) -> None:
    ag = Remote296Agent(_make_config(tmp_path / "mouse"))
    try:
        with (
            patch("engines.mouse_engine.is_interactive_desktop_available", return_value=(True, "ok")),
            patch("engines.mouse_engine.ensure_thread_input_desktop"),
            patch.object(ag.mouse, "get_foreground_hwnd", return_value=7777),
            patch.object(ag.mouse, "get_virtual_screen_bounds", return_value=(0, 0, 1920, 1080)),
            patch("win32gui.GetWindowRect", return_value=(100, 200, 900, 800)),
            patch.object(ag.mouse, "move", return_value={"x": 150, "y": 260}) as mock_move,
            patch.object(ag.mouse, "_send_button_event") as mock_btn,
        ):
            r_win = ag.adapter.handle_request(
                _req(
                    "mouse.click",
                    {
                        "button": "left",
                        "expected_hwnd": 7777,
                        "window_x": 50,
                        "window_y": 60,
                        "coordinate_space": "window",
                    },
                    req_id="req-m1",
                ),
                strict_protocol=True,
            )
            assert r_win.ok is True and r_win.request_id == "req-m1"
            assert r_win.data["x"] == 150 and r_win.data["y"] == 260
            mock_move.assert_called_with(150, 260, expected_hwnd=7777)
            assert mock_btn.call_count == 2

            r_dbl = ag.adapter.handle_request(
                _req(
                    "mouse.double_click",
                    {
                        "button": "left",
                        "expected_hwnd": 7777,
                        "window_x": 50,
                        "window_y": 60,
                        "x": 150,
                        "y": 260,
                    },
                    req_id="req-m2",
                ),
                strict_protocol=True,
            )
            assert r_dbl.ok is True and r_dbl.data["clicks"] == 2

            # Desktop Mode click without expected_hwnd still works
            r_desk = ag.adapter.handle_request(
                _req("mouse.click", {"button": "left", "x": 300, "y": 400}, req_id="req-m3"),
                strict_protocol=True,
            )
            assert r_desk.ok is True
    finally:
        ag.stop("done")


def test_window_capture_and_chunk_metadata_preserved(tmp_path: Path) -> None:
    ag = Remote296Agent(_make_config(tmp_path / "cap"))
    try:
        img = Image.effect_noise((640, 480), 80.0).convert("RGB")
        meta = {
            "hwnd": 4242,
            "pid": 1001,
            "process_name": "notepad.exe",
            "title": "Untitled - Notepad",
            "minimized": False,
            "window_status": "visible",
            "window_left": 120,
            "window_top": 80,
            "window_width": 640,
            "window_height": 480,
        }
        with (
            patch("engines.desktop_capture.is_interactive_desktop_available", return_value=(True, "ok")),
            patch.object(ag.desktop_capture, "_grab_window_image_win32", return_value=(img, meta)),
        ):
            res = ag.desktop_capture.capture_window(hwnd=4242, image_format="PNG")
            assert res["hwnd"] == 4242
            assert res["window_left"] == 120
            assert res["window_top"] == 80
            assert res["window_width"] == 640
            assert res["window_height"] == 480

        # Verify RelayClient._enqueue_chunked_screen preserves window metadata on chunks
        rc = RenderRelayClient(ag.config, ag.audit, agent=ag)
        captured_enqueues: list[dict] = []
        with patch.object(rc, "_enqueue_session_encrypted", side_effect=lambda **kw: captured_enqueues.append(kw["plaintext_obj"]) or True):
            rc._enqueue_chunked_screen(
                session_id="s1",
                apk_id="a1",
                b64_data=base64.b64encode(b"X" * 1024).decode("ascii"),
                meta={
                    "frame_id": "frm_1",
                    "hwnd": 4242,
                    "stream_mode": "window",
                    "window_left": 120,
                    "window_top": 80,
                    "window_width": 640,
                    "window_height": 480,
                },
                priority=4,
                gen=1,
            )
        assert len(captured_enqueues) == 1
        chunk_data = captured_enqueues[0]["data"]
        assert chunk_data["hwnd"] == 4242
        assert chunk_data["window_left"] == 120
        assert chunk_data["window_top"] == 80
        assert chunk_data["window_width"] == 640
        assert chunk_data["window_height"] == 480
    finally:
        ag.stop("done")


def test_rate_limit_categories_and_backpressure_on_relay_error(tmp_path: Path) -> None:
    assert classify_action_rate_category("app.capture_window") == "stream"
    assert classify_action_rate_category("app.icon") == "stream"
    assert classify_action_rate_category("auth.heartbeat") == "heartbeat"
    assert classify_action_rate_category("keyboard.type") == "input"
    assert classify_action_rate_category("mouse.click") == "input"

    ag = Remote296Agent(_make_config(tmp_path / "rl"))
    try:
        rc = RenderRelayClient(ag.config, ag.audit, agent=ag)
        with patch.object(ag.desktop_stream, "report_backpressure") as mock_bp:
            import asyncio

            asyncio.run(rc._handle_relay_message({"type": "error", "code": "rate_limited", "message": "slow down"}, rc._conn_generation))
            mock_bp.assert_called_once_with(True)
    finally:
        ag.stop("done")


def test_keyboard_input_struct_size_and_sendinput_validation(tmp_path: Path) -> None:
    import ctypes
    import sys
    from engines.keyboard_engine import INPUT, KeyboardInjectionError
    from engines.mouse_engine import _INPUT as MOUSE_INPUT_STRUCT

    if sys.platform == "win32" and ctypes.sizeof(ctypes.c_void_p) == 8:
        assert ctypes.sizeof(INPUT) == 40
    assert ctypes.sizeof(INPUT) == ctypes.sizeof(MOUSE_INPUT_STRUCT)

    ag = Remote296Agent(_make_config(tmp_path / "sendinput_chk"))
    try:
        with (
            patch("engines.keyboard_engine.is_interactive_desktop_available", return_value=(True, "ok")),
            patch("engines.keyboard_engine.ensure_thread_input_desktop"),
            patch.object(ag.keyboard, "get_foreground_hwnd", return_value=5555),
        ):
            # 1. Complete success including BMP + non-BMP UTF-16 surrogate pair
            def _accept_all(count, arr, cbsize):
                assert cbsize == ctypes.sizeof(INPUT)
                return count

            with patch("engines.keyboard_engine.ctypes.windll.user32.SendInput", side_effect=_accept_all):
                r_ok = ag.adapter.handle_request(
                    _req("keyboard.type", {"text": "A🚀", "expected_hwnd": 5555}, req_id="req-si-ok"),
                    strict_protocol=True,
                )
                assert r_ok.ok is True
                # 'A' = 1 UTF-16 unit (2 events) + '🚀' = 2 UTF-16 units (4 events) => 6 events
                assert r_ok.data["expected_events"] == 6
                assert r_ok.data["accepted_events"] == 6

            # 2. Zero-event rejection -> structured KeyboardInjectionError (never ok=True)
            with (
                patch("engines.keyboard_engine.ctypes.windll.user32.SendInput", return_value=0),
                patch("engines.keyboard_engine.ctypes.windll.kernel32.GetLastError", return_value=5),
            ):
                r_zero = ag.adapter.handle_request(
                    _req("keyboard.type", {"text": "Hi", "expected_hwnd": 5555}, req_id="req-si-zero"),
                    strict_protocol=True,
                )
                assert r_zero.ok is False
                assert r_zero.error["code"] == "KeyboardInjectionError"
                assert "0 of 4" in r_zero.error["message"]

            # 3. Partial event acceptance -> structured KeyboardInjectionError
            with (
                patch("engines.keyboard_engine.ctypes.windll.user32.SendInput", return_value=1),
                patch("engines.keyboard_engine.ctypes.windll.kernel32.GetLastError", return_value=87),
            ):
                r_part = ag.adapter.handle_request(
                    _req("keyboard.type", {"text": "A", "expected_hwnd": 5555}, req_id="req-si-part"),
                    strict_protocol=True,
                )
                assert r_part.ok is False
                assert r_part.error["code"] == "KeyboardInjectionError"
                assert "1 of 2" in r_part.error["message"]
    finally:
        ag.stop("done")


def test_app_discovery_running_state_filtering_and_sorting(tmp_path: Path) -> None:
    from engines.app_discovery import BUILTIN_APP_SPECS, DiscoveredApp

    assert "ApplicationFrameHost.exe" not in BUILTIN_APP_SPECS["calculator"]["process_names"]

    ag = Remote296Agent(_make_config(tmp_path / "disc"))
    try:
        # Mock catalog with duplicate app_id edge case, builtin stopped app, background-only app, and running discovered app
        catalog = {
            "notepad": DiscoveredApp(
                app_id="notepad",
                display_name="Notepad",
                executable=r"C:\Windows\System32\notepad.exe",
                process_names=["notepad.exe"],
                source="builtin",
                available=True,
                installed=True,
            ),
            "edge": DiscoveredApp(
                app_id="edge",
                display_name="Microsoft Edge",
                executable=r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
                process_names=["msedge.exe"],
                source="builtin",
                available=True,
                installed=True,
            ),
            "slack": DiscoveredApp(
                app_id="slack",
                display_name="Slack",
                executable=r"C:\Apps\Slack\slack.exe",
                process_names=["slack.exe"],
                source="start_menu",
                available=True,
                installed=True,
            ),
        }
        # Edge has background PIDs ONLY (no visible window) -> MUST be running=False!
        # Slack has a minimized user-facing window -> MUST be running=True and sorted FIRST!
        fake_windows = [
            {"hwnd": 9001, "pid": 4444, "process_name": "slack.exe", "title": "Slack | general", "minimized": True},
        ]
        fake_proc_pids = {
            "msedge.exe": [1111, 2222],
            "slack.exe": [4444],
        }
        with (
            patch.object(ag.apps._discoverer, "get_catalog", return_value=catalog),
            patch.object(ag.apps, "_snapshot_runtime", return_value=(fake_windows, fake_proc_pids)),
            patch.object(ag.apps, "_resolve_app_executable", return_value=r"C:\Windows\System32\notepad.exe"),
        ):
            apps = ag.apps.list_apps()
            assert len(apps) == 3
            assert [a["app_id"] for a in apps] == ["slack", "edge", "notepad"]
            by_id = {a["app_id"]: a for a in apps}
            assert by_id["slack"]["running"] is True
            assert by_id["slack"]["hwnd"] == 9001
            assert by_id["edge"]["running"] is False
            assert by_id["edge"]["hwnd"] is None
            assert by_id["notepad"]["running"] is False
    finally:
        ag.stop("done")


def test_list_windows_filters_tool_owned_cloaked_system_and_tiny_windows(tmp_path: Path) -> None:
    import sys

    if sys.platform != "win32":
        return

    ag = Remote296Agent(_make_config(tmp_path / "winfilter"))
    try:
        # 1: valid visible, 2: valid minimized (0x0 rect but IsIconic=True), 3: tool window, 4: owned, 5: Default IME, 6: tiny 1x1
        fake_hwnds = [1, 2, 3, 4, 5, 6]
        titles = {1: "Notepad", 2: "Minimized App", 3: "ToolTip", 4: "Dialog", 5: "Default IME", 6: "TinyHelper"}
        iconic = {1: False, 2: True, 3: False, 4: False, 5: False, 6: False}
        owners = {1: 0, 2: 0, 3: 0, 4: 1, 5: 0, 6: 0}
        ex_styles = {1: 0, 2: 0, 3: 0x00000080, 4: 0, 5: 0, 6: 0}
        rects = {1: (0, 0, 800, 600), 2: (-32000, -32000, -31840, -31970), 3: (0, 0, 100, 100), 4: (0, 0, 200, 200), 5: (0, 0, 50, 50), 6: (0, 0, 1, 1)}

        def _enum_desk(_hdesk, cb, _extra):
            for h in fake_hwnds:
                cb(h, None)

        with (
            patch("engines.application_manager.ctypes.windll.user32.OpenInputDesktop", return_value=0),
            patch("engines.application_manager.win32gui.EnumDesktopWindows", side_effect=_enum_desk),
            patch("engines.application_manager.win32gui.IsWindowVisible", return_value=True),
            patch("engines.application_manager.win32gui.GetWindowText", side_effect=lambda h: titles[h]),
            patch("engines.application_manager.win32gui.GetWindow", side_effect=lambda h, _cmd: owners[h]),
            patch("engines.application_manager.win32gui.GetWindowLong", side_effect=lambda h, _idx: ex_styles[h]),
            patch("engines.application_manager.win32gui.IsIconic", side_effect=lambda h: iconic[h]),
            patch("engines.application_manager.win32gui.GetWindowRect", side_effect=lambda h: rects[h]),
            patch("engines.application_manager.win32process.GetWindowThreadProcessId", return_value=(1, 100)),
            patch("engines.application_manager.ctypes.windll.dwmapi.DwmGetWindowAttribute", return_value=0),
        ):
            wins = ag.apps.list_windows()
            assert [w["hwnd"] for w in wins] == [1, 2]
            assert wins[1]["minimized"] is True
    finally:
        ag.stop("done")


def test_keyboard_exact_event_sequences_concurrency_and_partial_recovery(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor
    import ctypes
    from engines.keyboard_engine import KEYEVENTF_KEYUP, KEYEVENTF_UNICODE

    ag = Remote296Agent(_make_config(tmp_path / "kbd_seq"))
    try:
        recorded_batches: list[list[tuple[int, int, int]]] = []

        def _capture_sendinput(count, arr, cbsize):
            batch = []
            for i in range(count):
                ki = arr[i].union.ki
                batch.append((int(ki.wVk), int(ki.wScan), int(ki.dwFlags)))
            recorded_batches.append(batch)
            return count

        from engines.keyboard_engine import VK_MAP

        def _decode_batches(batches: list[list[tuple[int, int, int]]]) -> str:
            flat = [ev for b in batches for ev in b]
            assert len(flat) % 2 == 0
            chars: list[str] = []
            units: list[int] = []

            def _flush() -> None:
                if units:
                    chars.append(b"".join(u.to_bytes(2, "little") for u in units).decode("utf-16-le"))
                    units.clear()

            for i in range(0, len(flat), 2):
                vk_d, scan_d, flags_d = flat[i]
                vk_u, scan_u, flags_u = flat[i + 1]
                assert (flags_d & KEYEVENTF_KEYUP) == 0
                assert (flags_u & KEYEVENTF_KEYUP) != 0
                assert vk_d == vk_u and scan_d == scan_u
                if flags_d & KEYEVENTF_UNICODE:
                    units.append(scan_d)
                else:
                    _flush()
                    assert vk_d == VK_MAP["space"]
                    chars.append(" ")
            _flush()
            return "".join(chars)

        with (
            patch("engines.keyboard_engine.is_interactive_desktop_available", return_value=(True, "ok")),
            patch("engines.keyboard_engine.ensure_thread_input_desktop"),
            patch.object(ag.keyboard, "get_foreground_hwnd", return_value=2468),
            patch("engines.keyboard_engine.ctypes.windll.user32.SendInput", side_effect=_capture_sendinput),
        ):
            samples = [
                "hello is this real or not",
                "iiiiii tttttt",
                "abababab",
                "Abc 123!@#.,;?",
                "café ✓ 🚀",
                "x" * 520,
            ]
            for idx, s in enumerate(samples):
                recorded_batches.clear()
                resp = ag.adapter.handle_request(
                    _req("keyboard.type", {"text": s, "expected_hwnd": 2468}, req_id=f"req-seq-{idx}"),
                    strict_protocol=True,
                )
                assert resp.ok is True
                assert len(recorded_batches) >= 1
                assert _decode_batches(recorded_batches) == s

            # Duplicate request_id must be rejected so retries never duplicate text
            dup_resp = ag.adapter.handle_request(
                _req("keyboard.type", {"text": "hello is this real or not", "expected_hwnd": 2468}, req_id="req-seq-0"),
                strict_protocol=True,
            )
            assert dup_resp.ok is False
            assert dup_resp.error["code"] == "DuplicateRequestError"

            # Concurrent text requests must serialize cleanly with zero interleaving
            recorded_batches.clear()
            inputs = [f"msg-{i}-hello" for i in range(8)]
            with ThreadPoolExecutor(max_workers=4) as pool:
                futs = [pool.submit(ag.keyboard.type_text, s, 0.0, 2468) for s in inputs]
                for f in futs:
                    res = f.result(timeout=5.0)
                    assert res["accepted_events"] == res["expected_events"]
            full_concurrent = _decode_batches(recorded_batches)
            assert len(full_concurrent) == sum(len(s) for s in inputs)
            for s in inputs:
                assert s in full_concurrent

            # Partial acceptance on odd count emits dangling key-up once and fails without retry
            partial_calls: list[int] = []

            def _partial_sendinput(count, arr, cbsize):
                partial_calls.append(count)
                return 3 if count > 3 else count

            with (
                patch("engines.keyboard_engine.ctypes.windll.user32.SendInput", side_effect=_partial_sendinput),
                patch("engines.keyboard_engine.ctypes.windll.kernel32.GetLastError", return_value=5),
            ):
                r_part = ag.adapter.handle_request(
                    _req("keyboard.type", {"text": "hello", "expected_hwnd": 2468}, req_id="req-part-odd"),
                    strict_protocol=True,
                )
                assert r_part.ok is False
                assert r_part.error["code"] == "KeyboardInjectionError"
                # First call submitted 10 events (returned 3); second call emitted 1 dangling key-up
                assert partial_calls == [10, 1]

        # Focus loss mid-sequence when interval_sec > 0 must abort with FocusLostError
        hwnd_seq = iter([2468, 2468, 9999])
        with (
            patch("engines.keyboard_engine.is_interactive_desktop_available", return_value=(True, "ok")),
            patch("engines.keyboard_engine.ensure_thread_input_desktop"),
            patch.object(ag.keyboard, "get_foreground_hwnd", side_effect=lambda: next(hwnd_seq, 9999)),
            patch("engines.keyboard_engine.ctypes.windll.user32.SendInput", side_effect=lambda c, _a, _s: c),
        ):
            r_focus = ag.adapter.handle_request(
                _req("keyboard.type", {"text": "ab", "interval_sec": 0.001, "expected_hwnd": 2468}, req_id="req-focus-mid"),
                strict_protocol=True,
            )
            assert r_focus.ok is False
            assert r_focus.error["code"] == "FocusLostError"
    finally:
        ag.stop("done")
