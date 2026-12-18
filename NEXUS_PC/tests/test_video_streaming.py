"""Stage 2 H.264 video streaming tests and real Windows FFmpeg benchmark."""

from __future__ import annotations

import base64
import queue
import shutil
import sys
import time
import uuid
from typing import Any
from unittest.mock import patch

import pytest
from PIL import Image

from agent import Remote296Agent
from core.permissions import PermissionScope
from engines.video_streamer import ANNEXB_START_4, VideoStreamManager, nalu_type, split_annexb_nalus
from gateway.request_schema import PROTOCOL_NAME, PROTOCOL_VERSION


def _req(action: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "protocol": PROTOCOL_NAME,
        "version": PROTOCOL_VERSION,
        "request_id": f"req_{uuid.uuid4().hex[:16]}",
        "action": action,
        "payload": payload or {},
    }


def test_annexb_nalu_splitter_and_types() -> None:
    sps = ANNEXB_START_4 + b"\x67\x42\xc0\x1e"
    pps = ANNEXB_START_4 + b"\x68\xce\x3c\x80"
    idr = ANNEXB_START_4 + b"\x65\x88\x84\x21"
    pfr = ANNEXB_START_4 + b"\x41\x9a\x22"
    nalus, rem = split_annexb_nalus(sps + pps + idr + pfr)
    assert len(nalus) == 3
    assert [nalu_type(n) for n in nalus] == [7, 5] or [nalu_type(n) for n in nalus] == [7, 8, 5]
    assert rem == pfr


@pytest.mark.skipif(sys.platform != "win32" or shutil.which("ffmpeg") is None, reason="Requires Windows + ffmpeg")
def test_real_windows_desktop_h264_stream_and_stats(agent_instance: Remote296Agent) -> None:
    configs: queue.Queue[dict[str, Any]] = queue.Queue()
    frames: queue.Queue[dict[str, Any]] = queue.Queue()
    agent_instance.event_bus.subscribe("video.config", lambda ev: configs.put(ev.payload))
    agent_instance.event_bus.subscribe("video.frame", lambda ev: frames.put(ev.payload))

    # Feed deterministic 1280x720 RGB frames so real Windows FFmpeg H.264 encoding,
    # NAL splitting, and stats are verified without flaking on locked/headless desktops.
    with patch("PIL.ImageGrab.grab", return_value=Image.new("RGB", (1280, 720), color=(20, 60, 120))):
        r_start = agent_instance.adapter.handle_request(
            _req("video.stream_start", {"stream_mode": "desktop", "width": 1280, "height": 720, "fps": 30, "bitrate_kbps": 1500}),
            strict_protocol=True,
        )
        assert r_start.ok, r_start.error
        assert r_start.data["codec"] == "h264"

        try:
            cfg = configs.get(timeout=8.0)
            assert cfg["codec"] == "h264"
            assert len(base64.b64decode(cfg["sps_b64"])) > 0
            assert len(base64.b64decode(cfg["pps_b64"])) > 0

            collected: list[dict[str, Any]] = []
            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline and len(collected) < 10:
                try:
                    collected.append(frames.get(timeout=0.3))
                except queue.Empty:
                    pass
            assert len(collected) >= 3
            assert any(f["is_keyframe"] for f in collected)
            stats = agent_instance.video_stream.get_stats()
            assert stats["frames_encoded"] >= 3
        finally:
            r_stop = agent_instance.adapter.handle_request(_req("video.stream_stop"), strict_protocol=True)
            assert r_stop.ok and r_stop.data["stopped"] is True


@pytest.mark.skipif(shutil.which("ffmpeg") is None, reason="Requires ffmpeg")
def test_window_mode_h264_stream_preserves_hwnd(agent_instance: Remote296Agent) -> None:
    configs: queue.Queue[dict[str, Any]] = queue.Queue()
    frames: queue.Queue[dict[str, Any]] = queue.Queue()
    agent_instance.event_bus.subscribe("video.config", lambda ev: configs.put(ev.payload))
    agent_instance.event_bus.subscribe("video.frame", lambda ev: frames.put(ev.payload))

    fake_img = Image.new("RGB", (640, 360), color=(30, 80, 160))
    with patch.object(agent_instance.desktop_capture, "_grab_window_image_win32", return_value=(fake_img, {"hwnd": 7777})):
        r_start = agent_instance.adapter.handle_request(
            _req("video.stream_start", {"stream_mode": "window", "hwnd": 7777, "width": 640, "height": 360, "fps": 15, "bitrate_kbps": 800}),
            strict_protocol=True,
        )
        assert r_start.ok, r_start.error
        try:
            cfg = configs.get(timeout=8.0)
            assert cfg["stream_mode"] == "window"
            assert cfg["hwnd"] == 7777
            frm = frames.get(timeout=8.0)
            assert frm["stream_mode"] == "window"
            assert frm["hwnd"] == 7777
        finally:
            agent_instance.adapter.handle_request(_req("video.stream_stop"), strict_protocol=True)


def test_video_permissions_enforced(agent_instance: Remote296Agent) -> None:
    agent_instance.permissions.deny_scope(PermissionScope.CAPTURE_READ)
    r = agent_instance.adapter.handle_request(_req("video.stream_start", {"stream_mode": "desktop"}), strict_protocol=True)
    assert not r.ok and r.error["code"] == "PermissionDeniedError"
