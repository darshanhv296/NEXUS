"""Phase 5 tests for high-FPS throughput, category rate limits, queue backpressure, and reliability."""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from agent import Remote296Agent
from config import AgentConfig
from core.priority_queue import (
    PRIORITY_CONTROL_RESPONSE,
    PRIORITY_EMERGENCY,
    PRIORITY_SCREEN_FRAME,
    PRIORITY_TELEMETRY,
    PRIORITY_TERMINAL_OUTPUT,
    PriorityOutboundQueue,
)
from core.security import AuthenticationError, RateLimitExceededError
from engines.desktop_capture import CaptureFrame


def test_60hz_mouse_movement_throughput_and_fast_dedup(tmp_path: Path) -> None:
    """LocalAdapter + MouseEngine must sustain >= 60 Hz relative moves while rejecting duplicate request_ids."""
    cfg = AgentConfig(base_dir=tmp_path, render_server_url="")
    ag = Remote296Agent(cfg)
    try:
        with (
            patch("engines.mouse_engine.is_interactive_desktop_available", return_value=(True, "available")),
            patch.object(ag.mouse, "_ensure_input_desktop", return_value=True),
            patch.object(ag.mouse, "get_virtual_screen_bounds", return_value=(0, 0, 1920, 1080)),
            patch.object(ag.mouse, "get_cursor_pos", return_value=(500, 500)),
            patch("engines.mouse_engine.ctypes.windll.user32.SetCursorPos", return_value=1),
        ):
            t0 = time.perf_counter()
            count = 120
            dup_id = f"req_dup_{uuid.uuid4().hex[:8]}"
            for i in range(count):
                req_id = dup_id if i == 0 else f"req_mv_{i}_{uuid.uuid4().hex[:6]}"
                resp = ag.adapter.handle_request(
                    {
                        "protocol": "REMOTE296",
                        "version": "2.0",
                        "request_id": req_id,
                        "action": "mouse.move_relative",
                        "payload": {"dx": 2, "dy": -1},
                    },
                    strict_protocol=True,
                )
                assert resp.ok, resp.error
            elapsed = time.perf_counter() - t0
            rate_hz = count / max(1e-6, elapsed)
            assert rate_hz >= 60.0, f"Expected >= 60 Hz, got {rate_hz:.1f} Hz"

            # Duplicate request_id must still be rejected in fast-path dedup
            dup_resp = ag.adapter.handle_request(
                {
                    "protocol": "REMOTE296",
                    "version": "2.0",
                    "request_id": dup_id,
                    "action": "mouse.move_relative",
                    "payload": {"dx": 2, "dy": -1},
                },
                strict_protocol=True,
            )
            assert not dup_resp.ok
            assert dup_resp.error["code"] == "DuplicateRequestError"
    finally:
        ag.stop("done")


def test_click_keyboard_scroll_reliability_under_60hz_load(tmp_path: Path) -> None:
    """Clicks, button press/release, keyboard, and scroll events must never be dropped under 60 Hz moves."""
    cfg = AgentConfig(base_dir=tmp_path, render_server_url="")
    ag = Remote296Agent(cfg)
    events: list[str] = []
    try:
        with (
            patch("engines.mouse_engine.is_interactive_desktop_available", return_value=(True, "available")),
            patch.object(ag.mouse, "_ensure_input_desktop", return_value=True),
            patch.object(ag.mouse, "get_virtual_screen_bounds", return_value=(0, 0, 1920, 1080)),
            patch.object(ag.mouse, "get_cursor_pos", return_value=(300, 300)),
            patch("engines.mouse_engine.ctypes.windll.user32.SetCursorPos", return_value=1),
            patch.object(ag.mouse, "_send_button_event", side_effect=lambda f: events.append(f"btn:{f}")),
            patch("engines.mouse_engine.ctypes.windll.user32.mouse_event", side_effect=lambda *a: events.append("scroll")),
            patch.object(ag.keyboard, "_send_vk", side_effect=lambda vk, name, key_up=False: events.append(f"key:{name}:{key_up}")),
        ):
            for i in range(60):
                r_mv = ag.adapter.handle_request(
                    {
                        "protocol": "REMOTE296",
                        "version": "2.0",
                        "request_id": f"mv_{i}",
                        "action": "mouse.move_relative",
                        "payload": {"dx": 1, "dy": 0},
                    },
                    strict_protocol=True,
                )
                assert r_mv.ok

            for action, payload in [
                ("mouse.click", {"button": "left"}),
                ("keyboard.press", {"key": "a"}),
                ("keyboard.release", {"key": "a"}),
                ("mouse.scroll", {"delta_y": 3, "delta_x": 0}),
            ]:
                r = ag.adapter.handle_request(
                    {
                        "protocol": "REMOTE296",
                        "version": "2.0",
                        "request_id": uuid.uuid4().hex,
                        "action": action,
                        "payload": payload,
                    },
                    strict_protocol=True,
                )
                assert r.ok, r.error

        assert events == ["btn:2", "btn:4", "key:a:False", "key:a:True", "key:a:True", "scroll"]
    finally:
        ag.stop("done")


def test_high_fps_desktop_stream_up_to_60_fps_and_wake_callback(tmp_path: Path) -> None:
    """DesktopStreamManager supports up to 60 FPS and fires wake callback immediately on new frames."""
    cfg = AgentConfig(base_dir=tmp_path, render_server_url="", stream_max_fps=60, stream_queue_maxsize=4)
    ag = Remote296Agent(cfg)
    wake_count = 0

    def on_wake() -> None:
        nonlocal wake_count
        wake_count += 1

    seq_counter = 0

    def fake_capture(**_kwargs: Any) -> CaptureFrame:
        nonlocal seq_counter
        seq_counter += 1
        return CaptureFrame(
            data=f"frame_{seq_counter}".encode("ascii"),
            width=1280,
            height=720,
            source_width=1920,
            source_height=1080,
            image_format="JPEG",
            timestamp=datetime.now(timezone.utc).isoformat(),
            cached=False,
            unchanged=False,
            digest=f"d_{seq_counter}",
            screen_id=0,
        )

    try:
        q = ag.desktop_stream.register_subscriber("test_sub", on_frame=on_wake)
        with patch.object(ag.desktop_capture, "capture_frame", side_effect=fake_capture):
            status = ag.desktop_stream.start_stream(fps=60)
            assert status["fps"] == 60
            time.sleep(0.35)
            ag.desktop_stream.stop_stream()

        # In 0.35s at 60 FPS (mocked fast capture), we expect ~15-22 frames produced and bounded queue <= 4
        assert wake_count >= 12, f"Expected >= 12 frames in 0.35s at 60 FPS, got {wake_count}"
        assert q.qsize() <= 4
    finally:
        ag.desktop_stream.unregister_subscriber("test_sub")
        ag.stop("done")


def test_queue_saturation_recovery_and_file_transfer_isolation() -> None:
    """PriorityOutboundQueue bounds memory, recovers after drain, and isolates file transfers from screen drops."""
    pq = PriorityOutboundQueue(maxsize=16, max_screen_frames=2)

    # Fill with 2 file-transfer items + 14 telemetry items
    pq.put_nowait({"kind": "file", "idx": 1}, priority=PRIORITY_TERMINAL_OUTPUT)
    pq.put_nowait({"kind": "file", "idx": 2}, priority=PRIORITY_TERMINAL_OUTPUT)
    for i in range(14):
        pq.put_nowait({"kind": "telemetry", "idx": i}, priority=PRIORITY_TELEMETRY)

    # Emergency / control messages evict lowest-priority telemetry rather than failing
    assert pq.put_nowait({"kind": "control"}, priority=PRIORITY_CONTROL_RESPONSE) is True
    assert pq.put_nowait({"kind": "emergency"}, priority=PRIORITY_EMERGENCY) is True
    assert pq.qsize() == 16

    # Screen frames under full queue are dropped gracefully without raising
    assert pq.put_nowait({"_screen_frame_id": "frm_drop"}, priority=PRIORITY_SCREEN_FRAME) is False

    drained = []
    while True:
        try:
            drained.append(pq.get_nowait())
        except Exception:
            break
    assert [d["kind"] for d in drained[:4]] == ["emergency", "control", "file", "file"]
    assert pq.qsize() == 0
    assert pq.put_nowait({"_screen_frame_id": "frm_recover"}, priority=PRIORITY_SCREEN_FRAME) is True


def test_category_rate_limits_separate_input_from_control_and_auth_errors(tmp_path: Path) -> None:
    """Input category allows 60 Hz+ bursts while control remains bounded and distinct from AuthenticationError."""
    cfg = AgentConfig(
        base_dir=tmp_path,
        render_server_url="",
        rate_limit_max_requests=10,
        rate_limit_control_max_requests=10,
        rate_limit_input_max_requests=600,
        rate_limit_category_window_sec=10,
    )
    ag = Remote296Agent(cfg)
    try:
        sid = "sess_cat_test"
        # 100 rapid input checks must succeed without hitting control's 10-req limit
        for _ in range(100):
            assert ag.security.check_session_rate_limit(sid, action="mouse.move_relative") == "input"

        # Control category enforces its own 10-request budget and raises RateLimitExceededError (not AuthenticationError)
        for _ in range(10):
            assert ag.security.check_session_rate_limit(sid, action="command.run") == "control"

        with pytest.raises(RateLimitExceededError) as exc_info:
            ag.security.check_session_rate_limit(sid, action="command.run")
        assert not isinstance(exc_info.value, AuthenticationError)

        # Input and file_transfer budgets remain unaffected by control saturation
        assert ag.security.check_session_rate_limit(sid, action="mouse.click") == "input"
        assert ag.security.check_session_rate_limit(sid, action="file.transfer_chunk") == "file_transfer"
    finally:
        ag.stop("done")
