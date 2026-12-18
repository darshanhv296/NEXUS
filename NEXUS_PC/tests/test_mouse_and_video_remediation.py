"""Regression tests for mouse coordinate accuracy, SendInput, and low-latency H.264 streaming."""

from __future__ import annotations

import ctypes
import queue
import shutil
import sys
import uuid
from unittest.mock import patch

import pytest

from agent import Remote296Agent
from core.priority_queue import (
    PRIORITY_CONTROL_RESPONSE,
    PRIORITY_SCREEN_FRAME,
    PRIORITY_TERMINAL_OUTPUT,
    PriorityOutboundQueue,
)
from engines.mouse_engine import MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MouseValidationError, _INPUT
from engines.video_streamer import ANNEXB_START_3, ANNEXB_START_4, VideoStreamManager, nalu_type, split_annexb_nalus


def test_mouse_source_frame_scaling_and_negative_monitor_origin(agent_instance: Remote296Agent) -> None:
    monitors = [
        {"screen_id": 0, "left": 0, "top": 0, "width": 1920, "height": 1080, "primary": True},
        {"screen_id": 1, "left": -2560, "top": 0, "width": 2560, "height": 1440, "primary": False},
    ]
    with (
        patch.object(agent_instance.mouse, "get_monitors", return_value=monitors),
        patch.object(agent_instance.mouse, "get_virtual_screen_bounds", return_value=(-2560, 0, 4480, 1440)),
        patch.object(agent_instance.mouse, "_send_button_event"),
        patch("engines.mouse_engine.ctypes.windll.user32.SetCursorPos", return_value=1),
    ):
        # Center of 1280x720 fallback frame -> center of 1920x1080 primary monitor
        r0 = agent_instance.adapter.handle_request(
            {
                "request_id": uuid.uuid4().hex,
                "operation": "mouse.click",
                "payload": {"x": 640, "y": 360, "source_width": 1280, "source_height": 720, "screen_id": 0},
            }
        )
        assert r0.ok, r0.error
        assert r0.data["x"] == 960
        assert r0.data["y"] == 540

        # Bottom-right of 1280x720 on secondary monitor with negative left origin
        r1 = agent_instance.adapter.handle_request(
            {
                "request_id": uuid.uuid4().hex,
                "operation": "mouse.click",
                "payload": {"x": 1279, "y": 719, "source_width": 1280, "source_height": 720, "screen_id": 1},
            }
        )
        assert r1.ok, r1.error
        assert r1.data["x"] == -1
        assert r1.data["y"] == 1439

        # Out-of-bounds source frame coordinate rejected
        r_bad = agent_instance.adapter.handle_request(
            {
                "request_id": uuid.uuid4().hex,
                "operation": "mouse.click",
                "payload": {"x": 1280, "y": 100, "source_width": 1280, "source_height": 720, "screen_id": 0},
            }
        )
        assert not r_bad.ok
        assert r_bad.error["code"] == "MouseValidationError"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows SendInput test")
def test_mouse_send_button_event_uses_sendinput_and_checks_return(agent_instance: Remote296Agent) -> None:
    calls: list[int] = []

    def fake_send_input(n_inputs: int, p_inputs: object, cb_size: int) -> int:
        calls.append(cb_size)
        assert n_inputs == 1
        assert cb_size == ctypes.sizeof(_INPUT)
        return 1

    with patch("engines.mouse_engine.ctypes.windll.user32.SendInput", side_effect=fake_send_input):
        agent_instance.mouse._send_button_event(MOUSEEVENTF_LEFTDOWN)
        agent_instance.mouse._send_button_event(MOUSEEVENTF_LEFTUP)
    assert len(calls) == 2

    with (
        patch("engines.mouse_engine.ctypes.windll.user32.SendInput", return_value=0),
        patch("engines.mouse_engine.ctypes.windll.kernel32.GetLastError", return_value=5),
    ):
        with pytest.raises(RuntimeError, match="SendInput mouse button event failed"):
            agent_instance.mouse._send_button_event(MOUSEEVENTF_LEFTDOWN)


def test_split_annexb_nalus_handles_3_and_4_byte_start_codes() -> None:
    sps = ANNEXB_START_4 + b"\x67\x42\xc0\x1e"
    pps = ANNEXB_START_3 + b"\x68\xce\x3c\x80"
    idr = ANNEXB_START_4 + b"\x65\x88\x84\x21"
    tail = ANNEXB_START_3 + b"\x41\x9a\x22"
    nalus, rem = split_annexb_nalus(sps + pps + idr + tail)
    assert [nalu_type(n) for n in nalus] == [7, 8, 5]
    assert all(n.startswith(ANNEXB_START_4) for n in nalus)
    assert rem == tail


def test_ffmpeg_cmd_low_latency_flags_and_encoder_cache(agent_instance: Remote296Agent) -> None:
    cmd = agent_instance.video_stream._build_ffmpeg_cmd(
        ffmpeg_exe="ffmpeg",
        encoder="libx264",
        stream_mode="desktop",
        width=1280,
        height=720,
        fps=30,
        bitrate_kbps=1500,
    )
    assert "-probesize" in cmd and "32" in cmd
    assert "-analyzeduration" in cmd and "0" in cmd
    assert "-pix_fmt" in cmd and "bgr0" in cmd
    assert "-tune" in cmd and "zerolatency" in cmd
    assert "-flush_packets" in cmd and "1" in cmd

    if shutil.which("ffmpeg"):
        with patch("engines.video_streamer.subprocess.run", wraps=__import__("subprocess").run) as mock_run:
            e1 = VideoStreamManager.select_encoder()
            e2 = VideoStreamManager.select_encoder()
            assert e1 == e2
            assert mock_run.call_count <= 1


def test_priority_queue_preempts_pframes_for_mouse_and_keeps_keyframes() -> None:
    pq = PriorityOutboundQueue(maxsize=32, max_screen_frames=2)
    # Fill 4 stale P-frames -> oldest 2 evicted cleanly
    for i in range(4):
        assert pq.put_nowait({"_screen_frame_id": f"p{i}", "seq": i}, priority=PRIORITY_SCREEN_FRAME)
    assert pq.stats()["dropped_screen_frames"] == 2

    # Keyframe (PRIORITY_TERMINAL_OUTPUT) and mouse click (PRIORITY_CONTROL_RESPONSE)
    assert pq.put_nowait({"kind": "keyframe"}, priority=PRIORITY_TERMINAL_OUTPUT)
    assert pq.put_nowait({"kind": "mouse_click"}, priority=PRIORITY_CONTROL_RESPONSE)

    first = pq.get_nowait()
    second = pq.get_nowait()
    assert first["kind"] == "mouse_click"
    assert second["kind"] == "keyframe"
