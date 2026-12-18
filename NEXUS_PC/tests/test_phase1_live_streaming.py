"""Phase 1 regression tests for real-time latest-frame-first H.264 live streaming."""

from __future__ import annotations

import base64
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from PIL import Image

from config import AgentConfig
from core.event_bus import EventBus
from core.priority_queue import PRIORITY_SCREEN_FRAME
from engines.desktop_capture import DesktopCaptureEngine
from engines.video_streamer import (
    ANNEXB_START_4,
    VideoStreamManager,
    _LatestRawFrameSlot,
    _RawFrameSlotItem,
)


def test_latest_raw_frame_slot_replaces_stale_frames() -> None:
    slot = _LatestRawFrameSlot()
    stop_ev = threading.Event()

    r1 = slot.put_latest(_RawFrameSlotItem(b"frame1", 1.0, 1.01))
    r2 = slot.put_latest(_RawFrameSlotItem(b"frame2", 2.0, 2.01))
    r3 = slot.put_latest(_RawFrameSlotItem(b"frame3", 3.0, 3.01))

    assert r1 is False
    assert r2 is True
    assert r3 is True
    assert slot.replaced_count == 2
    assert slot.depth() == 1

    popped = slot.pop_wait(stop_ev, timeout=0.1)
    assert popped is not None
    assert popped.frame_bytes == b"frame3"
    assert slot.depth() == 0

    slot.close()
    assert slot.pop_wait(stop_ev, timeout=0.1) is None


def test_start_stream_enforces_strict_30fps_cap(tmp_path: Path) -> None:
    cfg = AgentConfig(base_dir=tmp_path)
    bus = EventBus()
    cap = DesktopCaptureEngine(cfg)
    mgr = VideoStreamManager(cfg, cap, bus)

    class FakeProc:
        def __init__(self) -> None:
            import io

            self.stdin = io.BytesIO()
            self.stdout = io.BytesIO(b"")
            self.stderr = io.BytesIO(b"")
            self.pid = 424242
            self.returncode = None

        def poll(self):
            return None

        def terminate(self):
            self.returncode = 0

        def kill(self):
            self.returncode = -9

        def wait(self, timeout=None):
            return 0

    with (
        patch("engines.video_streamer.shutil.which", return_value="ffmpeg"),
        patch("engines.video_streamer.VideoStreamManager.select_encoder", return_value="libx264"),
        patch("engines.video_streamer.subprocess.Popen", return_value=FakeProc()),
        patch("engines.video_streamer.IsolatedJob.assign_process", return_value=None),
        patch("engines.video_streamer.VideoStreamManager._capture_loop", return_value=None),
        patch("engines.video_streamer.VideoStreamManager._encode_writer_loop", return_value=None),
        patch("engines.video_streamer.VideoStreamManager._read_h264_loop", return_value=None),
        patch("engines.video_streamer.VideoStreamManager._drain_stderr_loop", return_value=None),
    ):
        info = mgr.start_stream(profile="high_quality", fps=60)
        assert info["fps"] == 30
        assert mgr.get_stats()["target_fps"] == 30
        mgr.stop_stream(reason="test_done")
        assert mgr._capture_thread is None
        assert mgr._feeder_thread is None
        assert mgr._reader_thread is None
        assert mgr._stderr_thread is None
        assert mgr._raw_slot is None


def test_pipelined_capture_replaces_pending_frame_under_slow_encoder(tmp_path: Path) -> None:
    """Capture thread must keep running and replace obsolete pending raw frames when encoder stalls."""
    cfg = AgentConfig(base_dir=tmp_path)
    bus = EventBus()
    cap = DesktopCaptureEngine(cfg)
    mgr = VideoStreamManager(cfg, cap, bus)

    writes: list[bytes] = []

    class SlowStdin:
        def write(self, data: bytes) -> int:
            writes.append(data[:4])
            time.sleep(0.08)
            return len(data)

        def flush(self) -> None:
            pass

        def close(self) -> None:
            pass

    class FakeProc:
        def __init__(self) -> None:
            import io

            self.stdin = SlowStdin()
            self.stdout = io.BytesIO(b"")
            self.stderr = io.BytesIO(b"")
            self.pid = 515151
            self.returncode = None

        def poll(self):
            return None

        def terminate(self):
            self.returncode = 0

        def kill(self):
            self.returncode = -9

        def wait(self, timeout=None):
            return 0

    fake_img = Image.new("RGB", (320, 240), (10, 20, 30))

    with (
        patch("engines.video_streamer.shutil.which", return_value="ffmpeg"),
        patch("engines.video_streamer.VideoStreamManager.select_encoder", return_value="libx264"),
        patch("engines.video_streamer.subprocess.Popen", return_value=FakeProc()),
        patch("engines.video_streamer.IsolatedJob.assign_process", return_value=None),
        patch("engines.video_streamer.is_interactive_desktop_available", return_value=(True, "available")),
        patch("engines.video_streamer.VideoStreamManager._read_h264_loop", return_value=None),
        patch("engines.video_streamer.VideoStreamManager._drain_stderr_loop", return_value=None),
        patch("PIL.ImageGrab.grab", return_value=fake_img),
    ):
        mgr.start_stream(width=320, height=240, fps=30)
        time.sleep(0.35)
        stats = mgr.get_stats()
        mgr.stop_stream(reason="test_done")

    assert stats["frames_captured"] > len(writes)
    assert stats["replaced_raw_frames"] >= 1
    assert stats["pending_raw_frames"] in (0, 1)


def test_drop_triggers_idr_recovery_and_records_latency(tmp_path: Path) -> None:
    cfg = AgentConfig(base_dir=tmp_path)
    bus = EventBus()
    bus.start()
    cap = DesktopCaptureEngine(cfg)
    mgr = VideoStreamManager(cfg, cap, bus)

    events: list[tuple[str, dict]] = []
    ev_seen = threading.Event()

    def _on_ev(ev) -> None:
        events.append((ev.topic, ev.payload))
        ev_seen.set()

    bus.subscribe("video.frame", _on_ev)

    try:
        with mgr._lock:
            mgr._running = True
            mgr._stats.stream_id = "vid_test"
            mgr._stats.started_mono = time.monotonic()
            mgr._sps = ANNEXB_START_4 + b"\x67\x42\xc0\x1f"
            mgr._pps = ANNEXB_START_4 + b"\x68\xce\x3c\x80"

        mgr.report_drop(reason="outbound_evicted", trigger_recovery=True)
        time.sleep(0.025)
        mgr._emit_nalu("vid_test", ANNEXB_START_4 + b"\x65\x88\x84\x21")
        assert ev_seen.wait(timeout=1.0)

        stats = mgr.get_stats()
        assert stats["dropped_frames"] == 1
        assert stats["dropped_frames_by_reason"]["outbound_evicted"] == 1
        assert stats["idr_recovery_count"] == 1
        assert stats["last_idr_recovery_ms"] >= 5.0
        assert any(t == "video.frame" and p["is_keyframe"] for t, p in events)
    finally:
        bus.stop()
