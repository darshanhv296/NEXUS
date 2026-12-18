"""Continuous H.264/AVC video capture & encoding engine for NEXUS 296."""

from __future__ import annotations

import base64
import ctypes
import logging
import os
import shutil
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from collections import deque
from typing import Any, Callable

from config import AgentConfig
from core.event_bus import EventBus
from core.lifecycle import ensure_thread_input_desktop, is_interactive_desktop_available
from core.process_isolation import IsolatedJob
from engines.desktop_capture import DesktopCaptureEngine, DesktopUnavailableError


VIDEO_PROFILES: dict[str, dict[str, int]] = {
    "low_bandwidth": {"width": 960, "height": 540, "fps": 20, "bitrate_kbps": 600},
    "balanced": {"width": 1280, "height": 720, "fps": 24, "bitrate_kbps": 1000},
    "high_quality": {"width": 1920, "height": 1080, "fps": 30, "bitrate_kbps": 2200},
}


ANNEXB_START_4 = b"\x00\x00\x00\x01"
ANNEXB_START_3 = b"\x00\x00\x01"


def split_annexb_nalus(buf: bytes) -> tuple[list[bytes], bytes]:
    """Split a byte buffer into complete Annex-B NAL units (with 4-byte start codes) and trailing remainder."""
    starts: list[tuple[int, int]] = []
    pos = 0
    while True:
        idx = buf.find(ANNEXB_START_3, pos)
        if idx < 0:
            break
        if idx > 0 and buf[idx - 1] == 0:
            s = idx - 1
            sc_len = 4
        else:
            s = idx
            sc_len = 3
        if not starts or s >= starts[-1][0] + starts[-1][1]:
            starts.append((s, sc_len))
        pos = idx + 3
    if len(starts) < 2:
        return [], buf
    nalus: list[bytes] = []
    for i in range(len(starts) - 1):
        s, sc_len = starts[i]
        e, _ = starts[i + 1]
        body = buf[s + sc_len : e]
        if body:
            nalus.append(ANNEXB_START_4 + body)
    last_s, _ = starts[-1]
    return nalus, buf[last_s:]


def nalu_type(nalu_with_start_code: bytes) -> int:
    sc_len = 4 if nalu_with_start_code.startswith(ANNEXB_START_4) else (3 if nalu_with_start_code.startswith(ANNEXB_START_3) else 0)
    if len(nalu_with_start_code) <= sc_len:
        return 0
    return nalu_with_start_code[sc_len] & 0x1F


@dataclass
class VideoStreamStats:
    stream_id: str = ""
    stream_mode: str = "desktop"
    profile: str = "balanced"
    hwnd: int | None = None
    screen_id: int = 0
    encoder: str = ""
    width: int = 1280
    height: int = 720
    fps: int = 30
    target_bitrate_kbps: int = 1500
    frames_captured: int = 0
    replaced_raw_frames: int = 0
    frames_encoded: int = 0
    keyframes_encoded: int = 0
    bytes_encoded: int = 0
    dropped_frames: int = 0
    dropped_frames_by_reason: dict[str, int] = field(default_factory=dict)
    encode_time_ms_total: float = 0.0
    capture_time_ms_total: float = 0.0
    queue_wait_ms_total: float = 0.0
    frame_age_ms_samples: deque[float] = field(default_factory=lambda: deque(maxlen=300))
    idr_recovery_count: int = 0
    idr_recovery_ms_total: float = 0.0
    last_idr_recovery_ms: float = 0.0
    adaptive_step_downs: int = 0
    last_error: str = ""
    started_mono: float = field(default_factory=time.monotonic)


@dataclass
class _RawFrameSlotItem:
    frame_bytes: bytes
    capture_start_mono: float
    capture_end_mono: float


class _LatestRawFrameSlot:
    """Single-slot latest-frame-first buffer; newer raw frames replace obsolete pending ones."""

    def __init__(self) -> None:
        self._cond = threading.Condition()
        self._item: _RawFrameSlotItem | None = None
        self._closed = False
        self.replaced_count = 0

    def put_latest(self, item: _RawFrameSlotItem) -> bool:
        """Store the newest raw frame, replacing any unconsumed pending frame. Returns True if replaced."""
        with self._cond:
            if self._closed:
                return False
            replaced = self._item is not None
            if replaced:
                self.replaced_count += 1
            self._item = item
            self._cond.notify()
            return replaced

    def pop_wait(self, stop_event: threading.Event, timeout: float = 0.1) -> _RawFrameSlotItem | None:
        """Wait for and consume the latest raw frame, returning None on timeout or close/stop."""
        with self._cond:
            if self._item is None and not self._closed and not stop_event.is_set():
                self._cond.wait(timeout=timeout)
            if self._closed or stop_event.is_set():
                return None
            item = self._item
            self._item = None
            return item

    def depth(self) -> int:
        with self._cond:
            return 1 if self._item is not None else 0

    def close(self) -> None:
        with self._cond:
            self._closed = True
            self._item = None
            self._cond.notify_all()


_ENCODER_CACHE: dict[str, str] = {}
_WIN32_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if sys.platform == "win32" else 0


class _BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", ctypes.c_uint32),
        ("biWidth", ctypes.c_int32),
        ("biHeight", ctypes.c_int32),
        ("biPlanes", ctypes.c_uint16),
        ("biBitCount", ctypes.c_uint16),
        ("biCompression", ctypes.c_uint32),
        ("biSizeImage", ctypes.c_uint32),
        ("biXPelsPerMeter", ctypes.c_int32),
        ("biYPelsPerMeter", ctypes.c_int32),
        ("biClrUsed", ctypes.c_uint32),
        ("biClrImportant", ctypes.c_uint32),
    ]


class _BITMAPINFO(ctypes.Structure):
    _fields_ = [
        ("bmiHeader", _BITMAPINFOHEADER),
        ("bmiColors", ctypes.c_uint32 * 3),
    ]


class _Win32FastDesktopGrabber:
    """Zero-PIL Win32 GDI StretchBlt + DIBSection grabber outputting bgr0 frames."""

    def __init__(self, src_x: int, src_y: int, src_w: int, src_h: int, dst_w: int, dst_h: int) -> None:
        self._src_x = int(src_x)
        self._src_y = int(src_y)
        self._src_w = max(1, int(src_w))
        self._src_h = max(1, int(src_h))
        self._dst_w = int(dst_w)
        self._dst_h = int(dst_h)
        self._frame_bytes = self._dst_w * self._dst_h * 4

        user32 = ctypes.windll.user32
        gdi32 = ctypes.windll.gdi32
        try:
            user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
        except Exception:
            pass

        self._hwnd = 0
        self._src_dc = user32.GetDC(0)
        if not self._src_dc:
            raise OSError("GetDC(0) failed")
        self._mem_dc = gdi32.CreateCompatibleDC(self._src_dc)
        if not self._mem_dc:
            user32.ReleaseDC(self._hwnd, self._src_dc)
            self._src_dc = 0
            raise OSError("CreateCompatibleDC failed")

        bmi = _BITMAPINFO()
        bmi.bmiHeader.biSize = ctypes.sizeof(_BITMAPINFOHEADER)
        bmi.bmiHeader.biWidth = self._dst_w
        bmi.bmiHeader.biHeight = -self._dst_h  # top-down DIB (no vertical flip)
        bmi.bmiHeader.biPlanes = 1
        bmi.bmiHeader.biBitCount = 32
        bmi.bmiHeader.biCompression = 0  # BI_RGB (BGRX / bgr0)

        self._bits_ptr = ctypes.c_void_p()
        self._hbmp = gdi32.CreateDIBSection(
            self._mem_dc, ctypes.byref(bmi), 0, ctypes.byref(self._bits_ptr), None, 0
        )
        if not self._hbmp or not self._bits_ptr:
            gdi32.DeleteDC(self._mem_dc)
            user32.ReleaseDC(self._hwnd, self._src_dc)
            self._mem_dc = 0
            self._src_dc = 0
            raise OSError("CreateDIBSection failed")

        self._old_bmp = gdi32.SelectObject(self._mem_dc, self._hbmp)
        gdi32.SetStretchBltMode(self._mem_dc, 3)  # COLORONCOLOR
        self._buf_view = memoryview((ctypes.c_ubyte * self._frame_bytes).from_address(int(self._bits_ptr.value)))

    def grab_bgr0(self) -> memoryview:
        gdi32 = ctypes.windll.gdi32
        if self._src_w == self._dst_w and self._src_h == self._dst_h:
            ok = gdi32.BitBlt(
                self._mem_dc,
                0,
                0,
                self._dst_w,
                self._dst_h,
                self._src_dc,
                self._src_x,
                self._src_y,
                0x00CC0020,  # SRCCOPY
            )
        else:
            ok = gdi32.StretchBlt(
                self._mem_dc,
                0,
                0,
                self._dst_w,
                self._dst_h,
                self._src_dc,
                self._src_x,
                self._src_y,
                self._src_w,
                self._src_h,
                0x00CC0020,  # SRCCOPY
            )
        if not ok:
            raise OSError("Win32 GDI BitBlt/StretchBlt failed")
        self._draw_cursor()
        return self._buf_view

    def _draw_cursor(self) -> None:
        try:
            class _POINT(ctypes.Structure):
                _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

            class _CURSORINFO(ctypes.Structure):
                _fields_ = [
                    ("cbSize", ctypes.c_uint32),
                    ("flags", ctypes.c_uint32),
                    ("hCursor", ctypes.c_void_p),
                    ("ptScreenPos", _POINT),
                ]

            ci = _CURSORINFO(cbSize=ctypes.sizeof(_CURSORINFO))
            user32 = ctypes.windll.user32
            if not user32.GetCursorInfo(ctypes.byref(ci)) or not (ci.flags & 1) or not ci.hCursor:
                return
            cx = int(((ci.ptScreenPos.x - self._src_x) * self._dst_w) / self._src_w)
            cy = int(((ci.ptScreenPos.y - self._src_y) * self._dst_h) / self._src_h)
            if 0 <= cx < self._dst_w and 0 <= cy < self._dst_h:
                user32.DrawIconEx(self._mem_dc, cx, cy, ci.hCursor, 0, 0, 0, None, 0x0003)
        except Exception:
            pass

    def close(self) -> None:
        gdi32 = ctypes.windll.gdi32
        user32 = ctypes.windll.user32
        if hasattr(self, "_buf_view") and self._buf_view is not None:
            try:
                self._buf_view.release()
            except Exception:
                pass
            self._buf_view = None
        if self._mem_dc:
            if self._old_bmp:
                try:
                    gdi32.SelectObject(self._mem_dc, self._old_bmp)
                except Exception:
                    pass
                self._old_bmp = 0
            if self._hbmp:
                try:
                    gdi32.DeleteObject(self._hbmp)
                except Exception:
                    pass
                self._hbmp = 0
            try:
                gdi32.DeleteDC(self._mem_dc)
            except Exception:
                pass
            self._mem_dc = 0
        if self._src_dc:
            try:
                user32.ReleaseDC(self._hwnd, self._src_dc)
            except Exception:
                pass
            self._src_dc = 0


class _Win32FastWindowGrabber:
    """Zero-PIL Win32 PrintWindow + StretchBlt + DIBSection grabber for Live App window streaming."""

    def __init__(self, hwnd: int, dst_w: int, dst_h: int) -> None:
        self._hwnd = int(hwnd)
        self._dst_w = int(dst_w)
        self._dst_h = int(dst_h)
        self._frame_bytes = self._dst_w * self._dst_h * 4

        user32 = ctypes.windll.user32
        gdi32 = ctypes.windll.gdi32
        try:
            user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
        except Exception:
            pass

        self._screen_dc = user32.GetDC(0)
        if not self._screen_dc:
            raise OSError("GetDC(0) failed")
        self._dst_dc = gdi32.CreateCompatibleDC(self._screen_dc)
        self._src_dc = gdi32.CreateCompatibleDC(self._screen_dc)
        if not self._dst_dc or not self._src_dc:
            self.close()
            raise OSError("CreateCompatibleDC failed")

        bmi = _BITMAPINFO()
        bmi.bmiHeader.biSize = ctypes.sizeof(_BITMAPINFOHEADER)
        bmi.bmiHeader.biWidth = self._dst_w
        bmi.bmiHeader.biHeight = -self._dst_h
        bmi.bmiHeader.biPlanes = 1
        bmi.bmiHeader.biBitCount = 32
        bmi.bmiHeader.biCompression = 0

        self._bits_ptr = ctypes.c_void_p()
        self._dst_bmp = gdi32.CreateDIBSection(
            self._dst_dc, ctypes.byref(bmi), 0, ctypes.byref(self._bits_ptr), None, 0
        )
        if not self._dst_bmp or not self._bits_ptr:
            self.close()
            raise OSError("CreateDIBSection failed")

        self._old_dst_bmp = gdi32.SelectObject(self._dst_dc, self._dst_bmp)
        gdi32.SetStretchBltMode(self._dst_dc, 3)  # COLORONCOLOR
        self._buf_view = memoryview((ctypes.c_ubyte * self._frame_bytes).from_address(int(self._bits_ptr.value)))

        self._src_w = 0
        self._src_h = 0
        self._src_bmp = 0
        self._old_src_bmp = 0

    def _ensure_src_bitmap(self, w: int, h: int) -> None:
        if self._src_bmp and self._src_w == w and self._src_h == h:
            return
        gdi32 = ctypes.windll.gdi32
        if self._src_bmp:
            if self._old_src_bmp:
                gdi32.SelectObject(self._src_dc, self._old_src_bmp)
                self._old_src_bmp = 0
            gdi32.DeleteObject(self._src_bmp)
            self._src_bmp = 0
        bmp = gdi32.CreateCompatibleBitmap(self._screen_dc, w, h)
        if not bmp:
            raise OSError("CreateCompatibleBitmap failed")
        self._src_bmp = bmp
        self._old_src_bmp = gdi32.SelectObject(self._src_dc, self._src_bmp)
        self._src_w = w
        self._src_h = h

    def grab_bgr0(self) -> memoryview:
        class _RECT(ctypes.Structure):
            _fields_ = [
                ("left", ctypes.c_long),
                ("top", ctypes.c_long),
                ("right", ctypes.c_long),
                ("bottom", ctypes.c_long),
            ]

        user32 = ctypes.windll.user32
        gdi32 = ctypes.windll.gdi32
        if not user32.IsWindow(self._hwnd):
            raise DesktopUnavailableError(f"Window {self._hwnd} is no longer available.")
        if user32.IsIconic(self._hwnd):
            raise DesktopUnavailableError(f"Window {self._hwnd} is minimized.")

        rect = _RECT()
        if not user32.GetWindowRect(self._hwnd, ctypes.byref(rect)):
            raise OSError("GetWindowRect failed")
        win_w = max(1, int(rect.right - rect.left))
        win_h = max(1, int(rect.bottom - rect.top))
        self._ensure_src_bitmap(win_w, win_h)

        # PW_RENDERFULLCONTENT (2) captures DWM/hardware-accelerated windows cleanly
        ok = user32.PrintWindow(self._hwnd, self._src_dc, 2)
        if not ok:
            ok = user32.PrintWindow(self._hwnd, self._src_dc, 0)
        if not ok:
            raise OSError("PrintWindow failed")

        if win_w == self._dst_w and win_h == self._dst_h:
            blt_ok = gdi32.BitBlt(self._dst_dc, 0, 0, self._dst_w, self._dst_h, self._src_dc, 0, 0, 0x00CC0020)
        else:
            blt_ok = gdi32.StretchBlt(
                self._dst_dc, 0, 0, self._dst_w, self._dst_h, self._src_dc, 0, 0, win_w, win_h, 0x00CC0020
            )
        if not blt_ok:
            raise OSError("Win32 GDI BitBlt/StretchBlt failed for window")
        return self._buf_view

    def close(self) -> None:
        gdi32 = ctypes.windll.gdi32
        user32 = ctypes.windll.user32
        if hasattr(self, "_buf_view") and self._buf_view is not None:
            try:
                self._buf_view.release()
            except Exception:
                pass
            self._buf_view = None
        if getattr(self, "_src_dc", 0):
            if getattr(self, "_old_src_bmp", 0):
                try:
                    gdi32.SelectObject(self._src_dc, self._old_src_bmp)
                except Exception:
                    pass
                self._old_src_bmp = 0
            if getattr(self, "_src_bmp", 0):
                try:
                    gdi32.DeleteObject(self._src_bmp)
                except Exception:
                    pass
                self._src_bmp = 0
            try:
                gdi32.DeleteDC(self._src_dc)
            except Exception:
                pass
            self._src_dc = 0
        if getattr(self, "_dst_dc", 0):
            if getattr(self, "_old_dst_bmp", 0):
                try:
                    gdi32.SelectObject(self._dst_dc, self._old_dst_bmp)
                except Exception:
                    pass
                self._old_dst_bmp = 0
            if getattr(self, "_dst_bmp", 0):
                try:
                    gdi32.DeleteObject(self._dst_bmp)
                except Exception:
                    pass
                self._dst_bmp = 0
            try:
                gdi32.DeleteDC(self._dst_dc)
            except Exception:
                pass
            self._dst_dc = 0
        if getattr(self, "_screen_dc", 0):
            try:
                user32.ReleaseDC(0, self._screen_dc)
            except Exception:
                pass
            self._screen_dc = 0


class VideoStreamManager:
    """Manages continuous H.264/AVC video streaming via FFmpeg (no silent JPEG fallback)."""

    def __init__(
        self,
        config: AgentConfig,
        desktop_capture: DesktopCaptureEngine,
        event_bus: EventBus,
    ) -> None:
        self._config = config
        self._capture = desktop_capture
        self._event_bus = event_bus
        self._logger = logging.getLogger("remote296.video")
        self._lock = threading.RLock()
        self._running = False
        self._stop_event = threading.Event()
        self._proc: subprocess.Popen[bytes] | None = None
        self._job: IsolatedJob | None = None
        self._reader_thread: threading.Thread | None = None
        self._capture_thread: threading.Thread | None = None
        self._feeder_thread: threading.Thread | None = None
        self._stderr_thread: threading.Thread | None = None
        self._stderr_tail: deque[str] = deque(maxlen=50)
        self._raw_slot: _LatestRawFrameSlot | None = None
        self._in_flight_timings: deque[tuple[float, float, float]] = deque(maxlen=64)
        self._stats = VideoStreamStats()
        self._sps: bytes | None = None
        self._pps: bytes | None = None
        self._last_emitted_sps_pps: tuple[bytes, bytes] | None = None
        self._seq = 0
        self._keyframe_requested = False
        self._keyframe_requested_mono: float = 0.0
        self._keyframe_restart_event = threading.Event()
        self._last_keyframe_restart_mono: float = 0.0
        self._last_feed_mono: float = 0.0
        self._last_adaptive_mono: float = 0.0
        self._backpressure_fn: Callable[[], int] | None = None
        self._ffmpeg_cmd: list[str] = []

    def set_backpressure_fn(self, fn: Callable[[], int] | None) -> None:
        """Register a callable returning current outbound video frame queue depth."""
        self._backpressure_fn = fn

    @staticmethod
    def select_encoder(ffmpeg_exe: str | None = None) -> str:
        exe = ffmpeg_exe or shutil.which("ffmpeg")
        if not exe:
            raise RuntimeError("ffmpeg executable not found on PATH.")
        cached = _ENCODER_CACHE.get(exe)
        if cached:
            return cached
        selected = "libx264"
        try:
            out = subprocess.run(
                [exe, "-hide_banner", "-encoders"],
                capture_output=True,
                text=True,
                timeout=5,
                shell=False,
                creationflags=_WIN32_NO_WINDOW,
            ).stdout
            if "libx264" in out:
                selected = "libx264"
            elif "h264_mf" in out:
                selected = "h264_mf"
        except Exception:
            pass
        _ENCODER_CACHE[exe] = selected
        return selected

    def _build_ffmpeg_cmd(
        self,
        *,
        ffmpeg_exe: str,
        encoder: str,
        stream_mode: str,
        width: int,
        height: int,
        fps: int,
        bitrate_kbps: int,
        pix_fmt: str = "bgr0",
    ) -> list[str]:
        cmd = [
            ffmpeg_exe,
            "-hide_banner",
            "-loglevel",
            "error",
            "-probesize",
            "32",
            "-analyzeduration",
            "0",
            "-fflags",
            "nobuffer",
            "-flags",
            "low_delay",
            "-f",
            "rawvideo",
            "-pix_fmt",
            pix_fmt,
            "-s",
            f"{width}x{height}",
            "-r",
            str(fps),
            "-i",
            "pipe:0",
            "-vf",
            "format=yuv420p",
        ]
        if encoder == "h264_mf":
            cmd.extend(
                [
                    "-c:v",
                    "h264_mf",
                    "-rate_control",
                    "cbr",
                    "-b:v",
                    f"{bitrate_kbps}k",
                    "-g",
                    str(max(15, fps)),
                ]
            )
        else:
            gop = max(30, fps * 3)
            cmd.extend(
                [
                    "-c:v",
                    "libx264",
                    "-preset",
                    "ultrafast",
                    "-tune",
                    "zerolatency",
                    "-profile:v",
                    "baseline",
                    "-level",
                    "3.1",
                    "-slices",
                    "1",
                    "-x264-params",
                    f"repeat-headers=1:sliced-threads=0:threads=1:keyint={gop}:min-keyint={gop}",
                    "-b:v",
                    f"{bitrate_kbps}k",
                    "-maxrate",
                    f"{int(bitrate_kbps * 1.25)}k",
                    "-bufsize",
                    f"{bitrate_kbps}k",
                ]
            )
        cmd.extend(["-flush_packets", "1", "-f", "h264", "pipe:1"])
        return cmd

    def start_stream(
        self,
        *,
        stream_mode: str = "desktop",
        hwnd: int | None = None,
        screen_id: int = 0,
        profile: str | None = None,
        width: int | None = None,
        height: int | None = None,
        fps: int | None = None,
        bitrate_kbps: int | None = None,
        encoder_override: str | None = None,
    ) -> dict[str, Any]:
        mode = "window" if (stream_mode == "window" or hwnd is not None) else "desktop"
        if mode == "window" and (hwnd is None or isinstance(hwnd, bool) or int(hwnd) <= 0):
            raise ValueError("Window video stream requires a valid positive hwnd.")
        sid_int = int(screen_id)
        if sid_int < 0:
            raise ValueError("screen_id must be a non-negative integer.")

        prof_key = (profile or "balanced").strip().lower()
        if prof_key not in VIDEO_PROFILES:
            prof_key = "balanced"
        prof_defaults = VIDEO_PROFILES[prof_key]

        w = max(320, min(1920, int(width if width is not None else prof_defaults["width"]) & ~1))
        h = max(240, min(1080, int(height if height is not None else prof_defaults["height"]) & ~1))
        target_fps = max(5, min(30, int(fps if fps is not None else prof_defaults["fps"])))
        br = max(250, min(8000, int(bitrate_kbps if bitrate_kbps is not None else prof_defaults["bitrate_kbps"])))

        ffmpeg_exe = shutil.which("ffmpeg")
        if not ffmpeg_exe:
            raise RuntimeError("H.264 encoder unavailable: ffmpeg executable not found on PATH.")

        self.stop_stream(reason="restarting")

        encoder = encoder_override or self.select_encoder(ffmpeg_exe)
        stream_id = f"vid_{uuid.uuid4().hex[:12]}"
        cmd = self._build_ffmpeg_cmd(
            ffmpeg_exe=ffmpeg_exe,
            encoder=encoder,
            stream_mode=mode,
            width=w,
            height=h,
            fps=target_fps,
            bitrate_kbps=br,
        )

        self._stop_event.clear()
        self._keyframe_restart_event.clear()
        raw_slot = _LatestRawFrameSlot()
        with self._lock:
            self._sps = None
            self._pps = None
            self._last_emitted_sps_pps = None
            self._seq = 0
            self._keyframe_requested = False
            self._keyframe_requested_mono = 0.0
            self._last_keyframe_restart_mono = 0.0
            self._last_feed_mono = 0.0
            self._last_adaptive_mono = time.monotonic()
            self._in_flight_timings.clear()
            self._raw_slot = raw_slot
            self._ffmpeg_cmd = list(cmd)
            self._stderr_tail.clear()
            self._stats = VideoStreamStats(
                stream_id=stream_id,
                stream_mode=mode,
                profile=prof_key,
                hwnd=int(hwnd) if hwnd is not None else None,
                screen_id=sid_int,
                encoder=encoder,
                width=w,
                height=h,
                fps=target_fps,
                target_bitrate_kbps=br,
            )

            job = IsolatedJob(allow_child_processes=True, max_memory_mb=1024)
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    bufsize=0,
                    shell=False,
                    creationflags=_WIN32_NO_WINDOW,
                )
            except Exception as exc:
                raw_slot.close()
                self._raw_slot = None
                job.close()
                raise RuntimeError(f"Failed launching FFmpeg H.264 encoder ({encoder}): {exc}") from exc
            job.assign_process(proc)
            self._proc = proc
            self._job = job
            self._running = True

            self._stderr_thread = threading.Thread(
                target=self._drain_stderr_loop,
                args=(stream_id, proc),
                name=f"VideoStderr-{stream_id}",
                daemon=True,
            )
            self._stderr_thread.start()
            self._reader_thread = threading.Thread(
                target=self._read_h264_loop,
                args=(stream_id, proc),
                name=f"VideoReader-{stream_id}",
                daemon=True,
            )
            self._reader_thread.start()
            self._feeder_thread = threading.Thread(
                target=self._encode_writer_loop,
                args=(stream_id, mode, hwnd, proc, raw_slot),
                name=f"VideoEncoder-{stream_id}",
                daemon=True,
            )
            self._feeder_thread.start()
            self._capture_thread = threading.Thread(
                target=self._capture_loop,
                args=(stream_id, mode, hwnd, sid_int, w, h, target_fps, raw_slot),
                name=f"VideoCapture-{stream_id}",
                daemon=True,
            )
            self._capture_thread.start()

        # Verify FFmpeg did not immediately abort on bad arguments/missing codec
        time.sleep(0.05)
        if proc.poll() is not None and proc.returncode != 0:
            err_detail = " | ".join(list(self._stderr_tail)[-5:])
            self.stop_stream(reason="encoder_startup_failed")
            raise RuntimeError(f"FFmpeg H.264 encoder exited immediately ({proc.returncode}): {err_detail}")

        return {
            "streaming": True,
            "stream_id": stream_id,
            "stream_mode": mode,
            "profile": prof_key,
            "hwnd": hwnd,
            "screen_id": sid_int,
            "codec": "h264",
            "encoder": encoder,
            "width": w,
            "height": h,
            "fps": target_fps,
            "bitrate_kbps": br,
        }

    def _drain_stderr_loop(self, stream_id: str, proc: subprocess.Popen[bytes]) -> None:
        pipe = proc.stderr
        if pipe is None:
            return
        try:
            for raw_line in iter(pipe.readline, b""):
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", errors="replace").strip()
                if line:
                    with self._lock:
                        self._stderr_tail.append(line)
                        self._stats.last_error = line
                    self._logger.debug("FFmpeg[%s] stderr: %s", stream_id, line)
        except Exception:
            pass
        finally:
            try:
                pipe.close()
            except Exception:
                pass

    def request_keyframe(self, *, automatic: bool = False) -> dict[str, Any]:
        now = time.monotonic()
        cooldown = 2.5 if automatic else 0.5
        with self._lock:
            running = self._running
            sid = self._stats.stream_id
            if not running:
                return {"accepted": False, "stream_id": sid, "idr_restart": False}
            self._keyframe_requested = True
            if self._keyframe_requested_mono <= 0.0:
                self._keyframe_requested_mono = now
            if (now - self._last_keyframe_restart_mono) >= cooldown:
                self._last_keyframe_restart_mono = now
                self._keyframe_restart_event.set()
                return {"accepted": True, "stream_id": sid, "idr_restart": True}
        return {"accepted": True, "stream_id": sid, "idr_restart": False}

    def _restart_ffmpeg_for_keyframe(self, stream_id: str) -> subprocess.Popen[bytes] | None:
        """Restart the FFmpeg encoder subprocess to emit a fresh SPS/PPS + genuine IDR frame."""
        with self._lock:
            if not self._running or self._stats.stream_id != stream_id or self._stop_event.is_set():
                return None
            cmd = list(self._ffmpeg_cmd)
            old_proc = self._proc
            old_job = self._job
            old_reader = self._reader_thread
            old_stderr = self._stderr_thread
            self._proc = None
            self._job = None
            self._reader_thread = None
            self._stderr_thread = None
            self._last_emitted_sps_pps = None

        if old_proc is not None:
            for stream in (old_proc.stdin, old_proc.stdout, old_proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass
            try:
                old_proc.terminate()
                old_proc.wait(timeout=0.3)
            except Exception:
                try:
                    old_proc.kill()
                    old_proc.wait(timeout=0.3)
                except Exception:
                    pass
        if old_job is not None:
            old_job.terminate(exit_code=0)
            old_job.close()
        cur = threading.current_thread()
        for th in (old_reader, old_stderr):
            if th is not None and th is not cur and th.is_alive():
                th.join(timeout=0.3)

        with self._lock:
            if not self._running or self._stats.stream_id != stream_id or self._stop_event.is_set():
                return None
            job = IsolatedJob(allow_child_processes=True, max_memory_mb=1024)
            try:
                new_proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    bufsize=0,
                    shell=False,
                    creationflags=_WIN32_NO_WINDOW,
                )
            except Exception as exc:
                job.close()
                self._stats.last_error = f"FFmpeg keyframe restart failed: {exc}"
                return None
            job.assign_process(new_proc)
            self._proc = new_proc
            self._job = job
            self._in_flight_timings.clear()
            self._stderr_thread = threading.Thread(
                target=self._drain_stderr_loop,
                args=(stream_id, new_proc),
                name=f"VideoStderr-{stream_id}",
                daemon=True,
            )
            self._stderr_thread.start()
            self._reader_thread = threading.Thread(
                target=self._read_h264_loop,
                args=(stream_id, new_proc),
                name=f"VideoReader-{stream_id}",
                daemon=True,
            )
            self._reader_thread.start()
            return new_proc

    def report_drop(self, reason: str = "outbound_drop", trigger_recovery: bool = False) -> None:
        with self._lock:
            self._stats.dropped_frames += 1
            r = str(reason or "outbound_drop")
            self._stats.dropped_frames_by_reason[r] = self._stats.dropped_frames_by_reason.get(r, 0) + 1
        if trigger_recovery:
            self.request_keyframe(automatic=True)

    def get_stats(self) -> dict[str, Any]:
        with self._lock:
            elapsed = max(0.001, time.monotonic() - self._stats.started_mono)
            frames = self._stats.frames_encoded
            captured = self._stats.frames_captured
            samples = sorted(self._stats.frame_age_ms_samples)
            if samples:
                p50_age = samples[len(samples) // 2]
                p95_age = samples[min(len(samples) - 1, int(len(samples) * 0.95))]
            else:
                p50_age = 0.0
                p95_age = 0.0
            pending_raw = self._raw_slot.depth() if self._raw_slot is not None else 0
            rec_count = self._stats.idr_recovery_count
            return {
                "streaming": self._running,
                "stream_id": self._stats.stream_id,
                "stream_mode": self._stats.stream_mode,
                "profile": self._stats.profile,
                "hwnd": self._stats.hwnd,
                "screen_id": self._stats.screen_id,
                "codec": "h264",
                "encoder": self._stats.encoder,
                "width": self._stats.width,
                "height": self._stats.height,
                "target_fps": self._stats.fps,
                "actual_fps": round(frames / elapsed, 2),
                "capture_fps": round(captured / elapsed, 2),
                "encode_fps": round(frames / elapsed, 2),
                "target_bitrate_kbps": self._stats.target_bitrate_kbps,
                "bitrate_kbps": round((self._stats.bytes_encoded * 8.0) / (elapsed * 1000.0), 1),
                "avg_capture_ms": round(self._stats.capture_time_ms_total / max(1, captured), 2),
                "avg_encode_ms": round(self._stats.encode_time_ms_total / max(1, frames), 2),
                "avg_queue_wait_ms": round(self._stats.queue_wait_ms_total / max(1, frames), 2),
                "frame_age_p50_ms": round(p50_age, 2),
                "frame_age_p95_ms": round(p95_age, 2),
                "frames_captured": captured,
                "replaced_raw_frames": self._stats.replaced_raw_frames,
                "pending_raw_frames": pending_raw,
                "frames_encoded": frames,
                "keyframes_encoded": self._stats.keyframes_encoded,
                "bytes_encoded": self._stats.bytes_encoded,
                "dropped_frames": self._stats.dropped_frames,
                "dropped_frames_by_reason": dict(self._stats.dropped_frames_by_reason),
                "idr_recovery_count": rec_count,
                "avg_idr_recovery_ms": round(self._stats.idr_recovery_ms_total / max(1, rec_count), 2),
                "last_idr_recovery_ms": round(self._stats.last_idr_recovery_ms, 2),
                "adaptive_step_downs": self._stats.adaptive_step_downs,
                "last_error": self._stats.last_error,
            }

    def _emit_nalu(self, stream_id: str, nalu: bytes) -> None:
        ntype = nalu_type(nalu)
        now_ms = int(time.monotonic() * 1000)
        with self._lock:
            if not self._running or self._stats.stream_id != stream_id:
                return
            if ntype == 7:
                self._sps = nalu
            elif ntype == 8:
                self._pps = nalu
            if ntype in (7, 8) and self._sps and self._pps:
                cur_pair = (self._sps, self._pps)
                if cur_pair != self._last_emitted_sps_pps:
                    self._last_emitted_sps_pps = cur_pair
                    self._event_bus.publish(
                        "video.config",
                        {
                            "stream_id": stream_id,
                            "stream_mode": self._stats.stream_mode,
                            "hwnd": self._stats.hwnd,
                            "codec": "h264",
                            "encoder": self._stats.encoder,
                            "width": self._stats.width,
                            "height": self._stats.height,
                            "fps": self._stats.fps,
                            "sps_b64": base64.b64encode(self._sps).decode("ascii"),
                            "pps_b64": base64.b64encode(self._pps).decode("ascii"),
                            "timestamp_mono_ms": now_ms,
                        },
                    )
                return
            if ntype not in (1, 5):
                return

            is_kf = ntype == 5
            payload_bytes = nalu
            now_mono = time.monotonic()
            if is_kf and self._sps and self._pps:
                payload_bytes = self._sps + self._pps + nalu
                self._stats.keyframes_encoded += 1
                self._keyframe_requested = False
                if self._keyframe_requested_mono > 0.0:
                    rec_ms = max(0.0, (now_mono - self._keyframe_requested_mono) * 1000.0)
                    self._stats.idr_recovery_count += 1
                    self._stats.idr_recovery_ms_total += rec_ms
                    self._stats.last_idr_recovery_ms = rec_ms
                    self._keyframe_requested_mono = 0.0

            self._seq += 1
            seq_val = self._seq
            self._stats.frames_encoded += 1
            self._stats.bytes_encoded += len(payload_bytes)
            if self._in_flight_timings:
                cap_start_mono, _cap_end_mono, enc_start_mono = self._in_flight_timings.popleft()
                enc_ms = max(0.0, (now_mono - enc_start_mono) * 1000.0)
                frame_age_ms = max(0.0, (now_mono - cap_start_mono) * 1000.0)
                cap_start_ms = int(cap_start_mono * 1000)
            else:
                enc_ms = max(0.0, (now_mono - self._last_feed_mono) * 1000.0) if self._last_feed_mono > 0.0 else 0.0
                frame_age_ms = enc_ms
                cap_start_ms = now_ms
            self._stats.encode_time_ms_total += enc_ms
            self._stats.frame_age_ms_samples.append(frame_age_ms)
            pts_us = int((now_mono - self._stats.started_mono) * 1_000_000)
            frame_id = f"vfrm_{seq_val:08d}"
            ev_payload = {
                "stream_id": stream_id,
                "stream_mode": self._stats.stream_mode,
                "hwnd": self._stats.hwnd,
                "frame_id": frame_id,
                "sequence": seq_val,
                "pts_us": pts_us,
                "capture_start_mono_ms": cap_start_ms,
                "encode_done_mono_ms": now_ms,
                "frame_age_ms": round(frame_age_ms, 2),
                "is_keyframe": is_kf,
                "codec": "h264",
                "width": self._stats.width,
                "height": self._stats.height,
                "bytes": len(payload_bytes),
                "nal_b64": base64.b64encode(payload_bytes).decode("ascii"),
            }
        self._event_bus.publish("video.frame", ev_payload)

    def _read_h264_loop(self, stream_id: str, proc: subprocess.Popen[bytes]) -> None:
        buf = b""
        assert proc.stdout is not None
        fd = proc.stdout.fileno()
        try:
            while not self._stop_event.is_set():
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                buf += chunk
                nalus, buf = split_annexb_nalus(buf)
                for nalu in nalus:
                    self._emit_nalu(stream_id, nalu)
        except Exception as exc:
            self._logger.debug("Video reader loop ended: %s", exc)
        finally:
            if buf:
                self._emit_nalu(stream_id, buf)

    def _maybe_adapt_bitrate(self, stream_id: str, proc: subprocess.Popen[bytes]) -> subprocess.Popen[bytes] | None:
        """Step down bitrate on sustained backpressure with cooldown so encoding keeps up in real time."""
        now = time.monotonic()
        with self._lock:
            if (now - self._last_adaptive_mono) < 5.0:
                return proc
            cur_br = self._stats.target_bitrate_kbps
            new_br = max(350, int(cur_br * 0.65))
            if new_br >= cur_br - 50:
                return proc
            self._last_adaptive_mono = now
            self._stats.target_bitrate_kbps = new_br
            self._stats.adaptive_step_downs += 1
            ffmpeg_exe = shutil.which("ffmpeg")
            if not ffmpeg_exe:
                return proc
            self._ffmpeg_cmd = self._build_ffmpeg_cmd(
                ffmpeg_exe=ffmpeg_exe,
                encoder=self._stats.encoder or "libx264",
                stream_mode=self._stats.stream_mode,
                width=self._stats.width,
                height=self._stats.height,
                fps=self._stats.fps,
                bitrate_kbps=new_br,
            )
        self._logger.info("Adaptive bitrate step-down for %s: %d -> %d kbps", stream_id, cur_br, new_br)
        return self._restart_ffmpeg_for_keyframe(stream_id)

    def _capture_loop(
        self,
        stream_id: str,
        mode: str,
        hwnd: int | None,
        screen_id: int,
        width: int,
        height: int,
        fps: int,
        raw_slot: _LatestRawFrameSlot,
    ) -> None:
        from PIL import Image, ImageGrab

        ensure_thread_input_desktop()
        interval = 1.0 / float(max(1, min(30, fps)))
        consecutive_errors = 0
        mon_bbox: tuple[int, int, int, int] | None = None
        origin_x, origin_y = 0, 0
        src_w, src_h = width, height
        if mode != "window":
            try:
                monitors = self._capture.get_display_info()["monitors"]
                if screen_id < len(monitors):
                    mon = monitors[screen_id]
                    origin_x, origin_y = int(mon["left"]), int(mon["top"])
                    src_w, src_h = int(mon["width"]), int(mon["height"])
                    if screen_id > 0:
                        mon_bbox = (origin_x, origin_y, origin_x + src_w, origin_y + src_h)
            except Exception:
                mon_bbox = None

        fast_grabber: _Win32FastDesktopGrabber | _Win32FastWindowGrabber | None = None
        use_fast_gdi = (
            mode == "desktop"
            and sys.platform == "win32"
            and getattr(ImageGrab.grab, "__module__", "") == "PIL.ImageGrab"
        )
        use_fast_win_gdi = (
            mode == "window"
            and hwnd is not None
            and sys.platform == "win32"
            and getattr(self._capture._grab_window_image_win32, "__module__", "") == "engines.desktop_capture"
        )
        if use_fast_gdi:
            try:
                fast_grabber = _Win32FastDesktopGrabber(
                    src_x=origin_x,
                    src_y=origin_y,
                    src_w=src_w,
                    src_h=src_h,
                    dst_w=width,
                    dst_h=height,
                )
            except Exception as exc:
                self._logger.debug("Fast GDI grabber unavailable, falling back to ImageGrab: %s", exc)
                fast_grabber = None
        elif use_fast_win_gdi and hwnd is not None:
            try:
                fast_grabber = _Win32FastWindowGrabber(hwnd=int(hwnd), dst_w=width, dst_h=height)
            except Exception as exc:
                self._logger.debug("Fast Win32 window grabber unavailable, falling back to PIL: %s", exc)
                fast_grabber = None

        unavailable_active = False
        unavailable_backoff = 0.25
        next_tick = time.monotonic()
        try:
            while not self._stop_event.is_set():
                t0 = time.monotonic()
                try:
                    raw_bgr0: bytes | None = None
                    if fast_grabber is not None:
                        if mode == "desktop":
                            ok, _ = is_interactive_desktop_available()
                            if not ok:
                                raise DesktopUnavailableError("Interactive desktop unavailable during H.264 feed.")
                        raw_bgr0 = bytes(fast_grabber.grab_bgr0())
                    else:
                        if mode == "window" and hwnd is not None:
                            img, _meta = self._capture._grab_window_image_win32(int(hwnd), restore_if_minimized=False)
                        else:
                            ok, _ = is_interactive_desktop_available()
                            if not ok:
                                raise DesktopUnavailableError("Interactive desktop unavailable during H.264 feed.")
                            if mon_bbox is not None:
                                img = ImageGrab.grab(bbox=mon_bbox, all_screens=True)
                            else:
                                img = ImageGrab.grab(all_screens=False)
                        if img is not None:
                            if mode == "desktop":
                                self._capture._composite_cursor(img, origin_x=origin_x, origin_y=origin_y)
                            if img.mode != "RGB":
                                img = img.convert("RGB")
                            if img.size != (width, height):
                                img = img.resize((width, height), Image.Resampling.BILINEAR)
                            raw_bgr0 = img.tobytes("raw", "BGRX")

                    if raw_bgr0 is not None:
                        t_end = time.monotonic()
                        consecutive_errors = 0
                        if unavailable_active:
                            unavailable_active = False
                            unavailable_backoff = 0.25
                            self._event_bus.publish(
                                "desktop.changed",
                                {"desktop_available": True, "hwnd": hwnd, "stream_id": stream_id, "reason": "recovered"},
                            )
                        cap_ms = (t_end - t0) * 1000.0
                        replaced = raw_slot.put_latest(
                            _RawFrameSlotItem(
                                frame_bytes=raw_bgr0,
                                capture_start_mono=t0,
                                capture_end_mono=t_end,
                            )
                        )
                        with self._lock:
                            self._stats.frames_captured += 1
                            self._stats.capture_time_ms_total += cap_ms
                            if replaced:
                                self._stats.replaced_raw_frames += 1
                except DesktopUnavailableError as exc:
                    if not unavailable_active:
                        unavailable_active = True
                        self._logger.warning("Video capture paused (%s): %s", mode, exc)
                        with self._lock:
                            self._stats.last_error = str(exc)
                        self._event_bus.publish(
                            "desktop.changed",
                            {"desktop_available": False, "hwnd": hwnd, "stream_id": stream_id, "reason": str(exc)},
                        )
                    self._stop_event.wait(timeout=unavailable_backoff)
                    unavailable_backoff = min(1.0, unavailable_backoff * 1.5)
                    next_tick = time.monotonic()
                    continue
                except (LookupError, OSError) as exc:
                    self._logger.warning("Video capture stopped (%s): %s", mode, exc)
                    with self._lock:
                        self._stats.last_error = str(exc)
                        if self._stats.stream_id == stream_id:
                            self._running = False
                    self._event_bus.publish(
                        "desktop.changed",
                        {"desktop_available": False, "hwnd": hwnd, "stream_id": stream_id, "reason": str(exc)},
                    )
                    break
                except Exception as exc:
                    consecutive_errors += 1
                    if consecutive_errors >= 15:
                        self._logger.warning("Video capture error (%s): %s", mode, exc)
                        with self._lock:
                            self._stats.last_error = str(exc)
                            if self._stats.stream_id == stream_id:
                                self._running = False
                        break

                next_tick += interval
                now = time.monotonic()
                if now > next_tick + interval:
                    # Never burst catch-up frames after a capture stall
                    next_tick = now
                elif next_tick > now:
                    self._stop_event.wait(timeout=next_tick - now)
        finally:
            if fast_grabber is not None:
                fast_grabber.close()
            raw_slot.close()

    def _encode_writer_loop(
        self,
        stream_id: str,
        mode: str,
        hwnd: int | None,
        proc: subprocess.Popen[bytes],
        raw_slot: _LatestRawFrameSlot,
    ) -> None:
        assert proc.stdin is not None
        backpressure_streak_start: float | None = None
        try:
            while not self._stop_event.is_set():
                if self._keyframe_restart_event.is_set():
                    self._keyframe_restart_event.clear()
                    restarted = self._restart_ffmpeg_for_keyframe(stream_id)
                    if restarted is None:
                        break
                    proc = restarted
                    assert proc.stdin is not None

                if proc.poll() is not None:
                    break

                if self._backpressure_fn is not None:
                    try:
                        q_depth = self._backpressure_fn()
                        if q_depth >= 3:
                            now_bp = time.monotonic()
                            if backpressure_streak_start is None:
                                backpressure_streak_start = now_bp
                            elif (now_bp - backpressure_streak_start) >= 2.5:
                                adapted = self._maybe_adapt_bitrate(stream_id, proc)
                                if adapted is None:
                                    break
                                proc = adapted
                                assert proc.stdin is not None
                                backpressure_streak_start = None
                            self._stop_event.wait(timeout=0.012)
                            continue
                        backpressure_streak_start = None
                    except Exception:
                        pass

                item = raw_slot.pop_wait(self._stop_event, timeout=0.05)
                if item is None:
                    continue

                enc_start = time.monotonic()
                q_wait_ms = max(0.0, (enc_start - item.capture_end_mono) * 1000.0)
                with self._lock:
                    self._last_feed_mono = enc_start
                    self._stats.queue_wait_ms_total += q_wait_ms
                    self._in_flight_timings.append((item.capture_start_mono, item.capture_end_mono, enc_start))
                try:
                    proc.stdin.write(item.frame_bytes)
                    proc.stdin.flush()
                except (BrokenPipeError, ValueError, OSError) as exc:
                    self._logger.warning("Video encoder pipe closed (%s): %s", mode, exc)
                    with self._lock:
                        self._stats.last_error = str(exc)
                        if self._stats.stream_id == stream_id:
                            self._running = False
                    self._event_bus.publish(
                        "desktop.changed",
                        {"desktop_available": False, "hwnd": hwnd, "stream_id": stream_id, "reason": str(exc)},
                    )
                    break
                finally:
                    del item
        finally:
            raw_slot.close()

    def stop_stream(self, reason: str = "stopped") -> dict[str, Any]:
        self._stop_event.set()
        with self._lock:
            was_running = self._running
            sid = self._stats.stream_id
            self._running = False
            proc = self._proc
            job = self._job
            raw_slot = self._raw_slot
            reader_t = self._reader_thread
            capture_t = self._capture_thread
            feeder_t = self._feeder_thread
            stderr_t = self._stderr_thread
            self._proc = None
            self._job = None
            self._raw_slot = None
            self._reader_thread = None
            self._capture_thread = None
            self._feeder_thread = None
            self._stderr_thread = None
        if raw_slot is not None:
            raw_slot.close()
        if proc is not None:
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass
            try:
                proc.terminate()
                proc.wait(timeout=0.5)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=0.5)
                except Exception:
                    pass
        if job is not None:
            job.terminate(exit_code=0)
            job.close()
        cur = threading.current_thread()
        for th in (capture_t, feeder_t, reader_t, stderr_t):
            if th is not None and th is not cur and th.is_alive():
                th.join(timeout=0.5)
        return {"stopped": was_running, "stream_id": sid, "reason": reason}
