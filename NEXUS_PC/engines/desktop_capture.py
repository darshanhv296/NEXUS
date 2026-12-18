"""Windows desktop capture engine for NEXUS."""

from __future__ import annotations

import base64
import ctypes
import hashlib
import io
import logging
import queue
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw, ImageGrab

from config import AgentConfig
from core.event_bus import EventBus
from core.lifecycle import ensure_thread_input_desktop, is_interactive_desktop_available


def _ensure_dpi_aware() -> None:
    if sys.platform != "win32":
        return
    try:
        # DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
        ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


@dataclass(frozen=True)
class CaptureFrame:
    """Represents a single captured desktop frame."""

    data: bytes
    width: int
    height: int
    source_width: int
    source_height: int
    image_format: str
    timestamp: str
    cached: bool = False
    unchanged: bool = False
    digest: str = ""
    screen_id: int = 0


class DesktopUnavailableError(RuntimeError):
    """Raised when the interactive desktop or target window surface is unavailable."""


class DesktopCaptureEngine:
    """Captures the interactive Windows desktop or a single HWND with rate-limiting and diff detection."""

    def __init__(self, config: AgentConfig) -> None:
        self._config = config
        self._lock = threading.RLock()
        self._logger = logging.getLogger("remote296.desktop_capture")
        self._last_capture_ts: float = 0.0
        self._last_frame: CaptureFrame | None = None
        self._last_raw_digest: str = ""
        self._last_params_key: tuple[int, int, int, str, int] | None = None
        self._window_digests: dict[int, tuple[tuple[int, int, int, str], str, bytes, int, int, int, int]] = {}
        self._encode_buf = io.BytesIO()
        _ensure_dpi_aware()

    def _validate_capture_params(
        self,
        max_width: int | None,
        max_height: int | None,
        quality: int | None,
        image_format: str,
    ) -> tuple[int, int, int, str]:
        fmt = image_format.upper()
        if fmt not in ("JPEG", "PNG"):
            raise ValueError(f"Unsupported image format: {image_format}")
        target_w = int(max_width or self._config.capture_max_width)
        target_h = int(max_height or self._config.capture_max_height)
        jpeg_quality = int(quality if quality is not None else self._config.capture_jpeg_quality)
        if target_w <= 0 or target_h <= 0:
            raise ValueError("max_width and max_height must be positive integers.")
        if not (1 <= jpeg_quality <= 95):
            raise ValueError("quality must be between 1 and 95.")
        return target_w, target_h, jpeg_quality, fmt

    def _compute_digest_and_encode(
        self,
        img: Image.Image,
        target_w: int,
        target_h: int,
        jpeg_quality: int,
        fmt: str,
        prev_digest: str | None = None,
    ) -> tuple[bytes | None, str, int, int, int, int]:
        src_w, src_h = img.size
        if fmt == "JPEG" and img.mode != "RGB":
            img = img.convert("RGB")
        if src_w > target_w or src_h > target_h:
            img.thumbnail((target_w, target_h), Image.Resampling.BILINEAR)
        out_w, out_h = img.size

        thumb = img.resize((min(64, max(1, out_w)), min(36, max(1, out_h))), Image.Resampling.NEAREST)
        raw_digest = hashlib.blake2b(thumb.tobytes(), digest_size=16).hexdigest()
        if prev_digest is not None and raw_digest == prev_digest:
            return None, raw_digest, out_w, out_h, src_w, src_h

        self._encode_buf.seek(0)
        self._encode_buf.truncate(0)
        if fmt == "JPEG":
            img.save(self._encode_buf, format="JPEG", quality=jpeg_quality, optimize=False)
        else:
            img.save(self._encode_buf, format="PNG", compress_level=3)
        return self._encode_buf.getvalue(), raw_digest, out_w, out_h, src_w, src_h

    def capture_frame(
        self,
        max_width: int | None = None,
        max_height: int | None = None,
        quality: int | None = None,
        image_format: str = "JPEG",
        force: bool = False,
        screen_id: int = 0,
        include_cursor: bool = True,
    ) -> CaptureFrame:
        """Capture the current interactive desktop as compressed image bytes.

        Respects `capture_min_interval_sec` unless `force=True`, reuses the encoding buffer,
        uses fast BILINEAR resampling for low latency, and detects unchanged frames.
        """
        desktop_ok, reason = is_interactive_desktop_available()
        if not desktop_ok:
            raise DesktopUnavailableError(f"Interactive desktop unavailable: {reason}")

        target_w, target_h, jpeg_quality, fmt = self._validate_capture_params(
            max_width, max_height, quality, image_format
        )
        sid = int(screen_id)
        if sid < 0:
            raise ValueError("screen_id must be a non-negative integer.")

        params_key = (target_w, target_h, jpeg_quality, fmt, sid)

        with self._lock:
            now = time.monotonic()
            if (
                not force
                and self._last_frame is not None
                and (now - self._last_capture_ts) < self._config.capture_min_interval_sec
                and self._last_params_key == params_key
            ):
                return CaptureFrame(
                    data=self._last_frame.data,
                    width=self._last_frame.width,
                    height=self._last_frame.height,
                    source_width=self._last_frame.source_width,
                    source_height=self._last_frame.source_height,
                    image_format=self._last_frame.image_format,
                    timestamp=self._last_frame.timestamp,
                    cached=True,
                    unchanged=True,
                    digest=self._last_frame.digest,
                    screen_id=sid,
                )

            def _grab_once() -> tuple[Image.Image, int, int]:
                if sid == 0:
                    return ImageGrab.grab(all_screens=False), 0, 0
                monitors = self.get_display_info()["monitors"]
                if sid >= len(monitors):
                    raise ValueError(f"Invalid screen_id {sid}; available: 0..{len(monitors) - 1}.")
                mon = monitors[sid]
                bbox = (mon["left"], mon["top"], mon["left"] + mon["width"], mon["top"] + mon["height"])
                return ImageGrab.grab(bbox=bbox, all_screens=True), int(mon["left"]), int(mon["top"])

            ensure_thread_input_desktop()
            last_grab_exc: OSError | None = None
            img: Image.Image | None = None
            origin_x = 0
            origin_y = 0
            for attempt in range(2):
                try:
                    img, origin_x, origin_y = _grab_once()
                    break
                except OSError as exc:
                    last_grab_exc = exc
                    if attempt == 0 and ensure_thread_input_desktop():
                        continue
                    raise DesktopUnavailableError(f"Screen capture failed (desktop may be locked): {exc}") from exc
            if img is None:
                raise DesktopUnavailableError(
                    f"Screen capture failed (desktop may be locked): {last_grab_exc}"
                ) from last_grab_exc

            if include_cursor:
                self._composite_cursor(img, origin_x=origin_x, origin_y=origin_y)

            prev_digest = (
                self._last_raw_digest
                if (self._last_frame is not None and self._last_params_key == params_key)
                else None
            )
            encoded, raw_digest, out_w, out_h, src_w, src_h = self._compute_digest_and_encode(
                img, target_w, target_h, jpeg_quality, fmt, prev_digest=prev_digest
            )
            if encoded is None and self._last_frame is not None:
                self._last_capture_ts = now
                return CaptureFrame(
                    data=self._last_frame.data,
                    width=self._last_frame.width,
                    height=self._last_frame.height,
                    source_width=self._last_frame.source_width,
                    source_height=self._last_frame.source_height,
                    image_format=self._last_frame.image_format,
                    timestamp=datetime.now(timezone.utc).isoformat(),
                    cached=True,
                    unchanged=True,
                    digest=raw_digest,
                    screen_id=sid,
                )

            frame = CaptureFrame(
                data=encoded or b"",
                width=out_w,
                height=out_h,
                source_width=src_w,
                source_height=src_h,
                image_format=fmt,
                timestamp=datetime.now(timezone.utc).isoformat(),
                cached=False,
                unchanged=False,
                digest=raw_digest,
                screen_id=sid,
            )
            self._last_capture_ts = now
            self._last_raw_digest = raw_digest
            self._last_params_key = params_key
            self._last_frame = frame
            return frame

    @staticmethod
    def _composite_cursor(img: Image.Image, origin_x: int = 0, origin_y: int = 0) -> None:
        """Overlay the live Windows mouse cursor onto a captured desktop image."""
        if sys.platform != "win32":
            return
        try:
            import win32con
            import win32gui
            import win32ui

            cx: int | None = None
            cy: int | None = None
            hcursor = None
            flags = 0
            try:
                flags, hcursor, pos = win32gui.GetCursorInfo()
                if pos and len(pos) == 2:
                    cx, cy = int(pos[0]), int(pos[1])
            except Exception:
                pass

            if cx is None or cy is None or (flags == 0 and hcursor is None):
                try:
                    px, py = win32gui.GetCursorPos()
                    cx, cy = int(px), int(py)
                except Exception:
                    return

            rx = cx - origin_x
            ry = cy - origin_y
            if not (0 <= rx < img.width and 0 <= ry < img.height):
                return

            if hcursor and (flags & 1):
                hotspot_x, hotspot_y = 0, 0
                try:
                    icon_info = win32gui.GetIconInfo(hcursor)
                    # GetIconInfo returns (fIcon, xHotspot, yHotspot, hbmMask, hbmColor)
                    if icon_info and len(icon_info) >= 5:
                        hotspot_x = int(icon_info[1] or 0)
                        hotspot_y = int(icon_info[2] or 0)
                        for hbm in (icon_info[3], icon_info[4]):
                            if hbm:
                                try:
                                    win32gui.DeleteObject(hbm)
                                except Exception:
                                    pass
                except Exception:
                    pass

                draw_x = rx - hotspot_x
                draw_y = ry - hotspot_y
                size = 32
                patch_box = (
                    max(0, draw_x),
                    max(0, draw_y),
                    min(img.width, draw_x + size),
                    min(img.height, draw_y + size),
                )
                if patch_box[2] > patch_box[0] and patch_box[3] > patch_box[1]:
                    screen_dc = win32gui.GetDC(0)
                    mfc_dc = win32ui.CreateDCFromHandle(screen_dc)
                    mem_dc = mfc_dc.CreateCompatibleDC()
                    bmp = win32ui.CreateBitmap()
                    bmp.CreateCompatibleBitmap(mfc_dc, size, size)
                    mem_dc.SelectObject(bmp)
                    try:
                        # Fill with a chroma key or copy background patch?
                        # Copying the actual image patch into the DIB isn't needed if we paint
                        # onto a dark/light contrast or use a simple black background + mask,
                        # OR draw directly on top of a black+white dual pass to recover alpha.
                        mem_dc.FillSolidRect((0, 0, size, size), 0x000000)
                        win32gui.DrawIconEx(
                            mem_dc.GetSafeHdc(),
                            0,
                            0,
                            hcursor,
                            size,
                            size,
                            0,
                            0,
                            win32con.DI_NORMAL,
                        )
                        bmp_bits = bmp.GetBitmapBits(True)
                        cur_black = Image.frombuffer("RGBA", (size, size), bmp_bits, "raw", "BGRA", 0, 1)

                        mem_dc.FillSolidRect((0, 0, size, size), 0xFFFFFF)
                        win32gui.DrawIconEx(
                            mem_dc.GetSafeHdc(),
                            0,
                            0,
                            hcursor,
                            size,
                            size,
                            0,
                            0,
                            win32con.DI_NORMAL,
                        )
                        bmp_bits_w = bmp.GetBitmapBits(True)
                        cur_white = Image.frombuffer("RGBA", (size, size), bmp_bits_w, "raw", "BGRA", 0, 1)

                        # Recover per-pixel alpha from black vs white background difference:
                        # pixel_on_black = fg * a, pixel_on_white = fg * a + 255 * (1 - a)
                        b_bytes = cur_black.tobytes()
                        w_bytes = cur_white.tobytes()
                        rgba_out = bytearray(len(b_bytes))
                        has_visible = False
                        for i in range(0, len(b_bytes), 4):
                            br, bg, bb = b_bytes[i], b_bytes[i + 1], b_bytes[i + 2]
                            wr, wg, wb = w_bytes[i], w_bytes[i + 1], w_bytes[i + 2]
                            diff = ((wr - br) + (wg - bg) + (wb - bb)) // 3
                            alpha = max(0, min(255, 255 - diff))
                            if alpha > 0:
                                has_visible = True
                            rgba_out[i] = br
                            rgba_out[i + 1] = bg
                            rgba_out[i + 2] = bb
                            rgba_out[i + 3] = alpha
                        if has_visible:
                            cur_img = Image.frombytes("RGBA", (size, size), bytes(rgba_out))
                            img_rgba = img.convert("RGBA")
                            img_rgba.alpha_composite(cur_img, dest=(draw_x, draw_y))
                            img.paste(img_rgba.convert(img.mode))
                            return
                    finally:
                        try:
                            win32gui.DeleteObject(bmp.GetHandle())
                        except Exception:
                            pass
                        try:
                            mem_dc.DeleteDC()
                        except Exception:
                            pass
                        try:
                            mfc_dc.DeleteDC()
                        except Exception:
                            pass
                        try:
                            win32gui.ReleaseDC(0, screen_dc)
                        except Exception:
                            pass

            # Clean high-contrast fallback pointer arrow when OS cursor icon is unavailable
            draw = ImageDraw.Draw(img)
            arrow = [
                (rx, ry),
                (rx, ry + 18),
                (rx + 4, ry + 14),
                (rx + 8, ry + 21),
                (rx + 11, ry + 19),
                (rx + 7, ry + 12),
                (rx + 13, ry + 12),
            ]
            draw.polygon(arrow, fill=(255, 255, 255), outline=(0, 0, 0))
        except Exception:
            pass

    @staticmethod
    def _grab_window_image_win32(hwnd: int, restore_if_minimized: bool = False) -> tuple[Image.Image, dict[str, Any]]:
        """Capture strictly the target HWND surface using Win32 PrintWindow / window DC BitBlt."""
        if sys.platform != "win32":
            raise RuntimeError("Window screenshot capture is only supported on Windows.")

        import psutil
        import win32con
        import win32gui
        import win32process
        import win32ui

        if not win32gui.IsWindow(hwnd):
            ensure_thread_input_desktop()
        if not win32gui.IsWindow(hwnd):
            raise LookupError(f"Window handle {hwnd} does not exist.")

        minimized = bool(win32gui.IsIconic(hwnd))
        if minimized and restore_if_minimized:
            win32gui.ShowWindow(hwnd, win32con.SW_RESTORE)
            time.sleep(0.15)
            minimized = bool(win32gui.IsIconic(hwnd))

        if minimized:
            raise DesktopUnavailableError(f"Window handle {hwnd} is minimized and cannot be captured.")
        if not win32gui.IsWindowVisible(hwnd):
            raise DesktopUnavailableError(f"Window handle {hwnd} is hidden or not visible.")

        title = win32gui.GetWindowText(hwnd) or ""
        _, pid = win32process.GetWindowThreadProcessId(hwnd)
        proc_name = "unknown"
        try:
            proc_name = psutil.Process(pid).name() or "unknown"
        except Exception:
            pass

        # Use full window rect for PrintWindow alignment, fallback cleanly
        left, top, right, bottom = win32gui.GetWindowRect(hwnd)
        w = int(right - left)
        h = int(bottom - top)
        if w <= 0 or h <= 0:
            raise DesktopUnavailableError(f"Window handle {hwnd} has zero dimensions ({w}x{h}).")

        hwnd_dc = None
        mfc_dc = None
        save_dc = None
        bmp = None
        try:
            hwnd_dc = win32gui.GetWindowDC(hwnd)
            mfc_dc = win32ui.CreateDCFromHandle(hwnd_dc)
            save_dc = mfc_dc.CreateCompatibleDC()
            bmp = win32ui.CreateBitmap()
            bmp.CreateCompatibleBitmap(mfc_dc, w, h)
            save_dc.SelectObject(bmp)

            user32 = ctypes.windll.user32
            # PW_RENDERFULLCONTENT (2) captures DirectComposition / Chromium / UWP / WinUI windows cleanly
            ok = bool(user32.PrintWindow(hwnd, save_dc.GetSafeHdc(), 2))
            if not ok:
                ok = bool(user32.PrintWindow(hwnd, save_dc.GetSafeHdc(), 0))
            if not ok:
                raise DesktopUnavailableError(
                    f"Window handle {hwnd} cannot be captured in isolation (PrintWindow failed)."
                )

            bmp_info = bmp.GetInfo()
            bw = int(bmp_info["bmWidth"])
            bh = int(bmp_info["bmHeight"])
            raw_bits = bmp.GetBitmapBits(True)
            img = Image.frombuffer("RGB", (bw, bh), raw_bits, "raw", "BGRX", 0, 1)
            meta = {
                "hwnd": hwnd,
                "pid": pid,
                "process_name": proc_name,
                "title": title,
                "minimized": False,
                "window_status": "visible",
                "window_left": int(left),
                "window_top": int(top),
                "window_width": w,
                "window_height": h,
            }
            return img, meta
        finally:
            if bmp is not None:
                try:
                    win32gui.DeleteObject(bmp.GetHandle())
                except Exception:
                    pass
            if save_dc is not None:
                try:
                    save_dc.DeleteDC()
                except Exception:
                    pass
            if mfc_dc is not None:
                try:
                    mfc_dc.DeleteDC()
                except Exception:
                    pass
            if hwnd_dc is not None:
                try:
                    win32gui.ReleaseDC(hwnd, hwnd_dc)
                except Exception:
                    pass

    def capture_window(
        self,
        hwnd: int,
        max_width: int | None = None,
        max_height: int | None = None,
        quality: int | None = None,
        image_format: str = "JPEG",
        restore_if_minimized: bool = False,
        include_base64: bool = True,
    ) -> dict[str, Any]:
        """Capture strictly the requested window handle (HWND) and return encoded frame metadata."""
        if isinstance(hwnd, bool) or not isinstance(hwnd, int) or hwnd <= 0:
            raise ValueError("hwnd must be a positive integer.")
        desktop_ok, reason = is_interactive_desktop_available()
        if not desktop_ok:
            raise DesktopUnavailableError(f"Interactive desktop unavailable: {reason}")

        target_w, target_h, jpeg_quality, fmt = self._validate_capture_params(
            max_width, max_height, quality, image_format
        )
        img, meta = self._grab_window_image_win32(hwnd, restore_if_minimized=restore_if_minimized)

        params_key = (target_w, target_h, jpeg_quality, fmt)
        with self._lock:
            cached_entry = self._window_digests.get(hwnd)
            prev_digest = cached_entry[1] if (cached_entry and cached_entry[0] == params_key) else None
            encoded, raw_digest, out_w, out_h, src_w, src_h = self._compute_digest_and_encode(
                img, target_w, target_h, jpeg_quality, fmt, prev_digest=prev_digest
            )
            if encoded is None and cached_entry is not None:
                data_bytes = cached_entry[2]
                out_w, out_h, src_w, src_h = cached_entry[3], cached_entry[4], cached_entry[5], cached_entry[6]
                unchanged = True
            else:
                data_bytes = encoded or b""
                unchanged = False
                if len(self._window_digests) > 64:
                    self._window_digests.clear()
                self._window_digests[hwnd] = (params_key, raw_digest, data_bytes, out_w, out_h, src_w, src_h)

        result: dict[str, Any] = {
            **meta,
            "width": out_w,
            "height": out_h,
            "source_width": src_w,
            "source_height": src_h,
            "format": fmt,
            "bytes": len(data_bytes),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "cached": unchanged,
            "unchanged": unchanged,
            "digest": raw_digest,
        }
        if include_base64:
            result["image_base64"] = base64.b64encode(data_bytes).decode("ascii")
        else:
            result["_raw_bytes"] = data_bytes
        return result

    def capture_to_file(
        self,
        filename: str | None = None,
        max_width: int | None = None,
        max_height: int | None = None,
        quality: int | None = None,
        image_format: str = "JPEG",
    ) -> dict[str, Any]:
        """Capture a screenshot and save it to the local captures directory for V1 verification."""
        self._config.ensure_directories()
        frame = self.capture_frame(
            max_width=max_width,
            max_height=max_height,
            quality=quality,
            image_format=image_format,
            force=True,
        )
        ext = "jpg" if frame.image_format == "JPEG" else "png"
        safe_name = Path(filename).name if filename else f"capture_{int(time.time() * 1000)}.{ext}"
        dest = (self._config.captures_dir / safe_name).resolve()
        if not dest.is_relative_to(self._config.captures_dir.resolve()):
            raise ValueError("Invalid capture filename.")
        dest.write_bytes(frame.data)
        self._logger.info("Saved desktop capture to %s (%dx%d, %d bytes)", dest, frame.width, frame.height, len(frame.data))
        return {
            "path": str(dest),
            "width": frame.width,
            "height": frame.height,
            "source_width": frame.source_width,
            "source_height": frame.source_height,
            "format": frame.image_format,
            "bytes": len(frame.data),
            "timestamp": frame.timestamp,
        }

    def get_display_info(self) -> dict[str, Any]:
        """Return current screen resolution and interactive desktop availability."""
        desktop_ok, reason = is_interactive_desktop_available()
        if sys.platform == "win32":
            if desktop_ok:
                ensure_thread_input_desktop()
            user32 = ctypes.windll.user32
            width = int(user32.GetSystemMetrics(0))
            height = int(user32.GetSystemMetrics(1))
            virtual_w = int(user32.GetSystemMetrics(78))
            virtual_h = int(user32.GetSystemMetrics(79))
        else:
            width, height, virtual_w, virtual_h = 1920, 1080, 1920, 1080
        monitors: list[dict[str, Any]] = [
            {"screen_id": 0, "left": 0, "top": 0, "width": width, "height": height, "primary": True}
        ]
        if sys.platform == "win32":
            try:
                import win32api

                raw_mons = win32api.EnumDisplayMonitors(None, None)
                parsed: list[dict[str, Any]] = []
                for _hmon, _hdc, rect in raw_mons:
                    left, top, right, bottom = rect
                    mw, mh = int(right - left), int(bottom - top)
                    if mw > 0 and mh > 0:
                        parsed.append(
                            {"left": int(left), "top": int(top), "width": mw, "height": mh, "primary": (left == 0 and top == 0)}
                        )
                if parsed:
                    parsed.sort(key=lambda m: (not m["primary"], m["left"], m["top"]))
                    for idx, m in enumerate(parsed):
                        m["screen_id"] = idx
                    monitors = parsed
            except Exception:
                pass
        return {
            "width": width,
            "height": height,
            "virtual_width": virtual_w,
            "virtual_height": virtual_h,
            "monitors": monitors,
            "desktop_available": desktop_ok,
            "desktop_state": reason,
        }


class _StreamSlot:
    """State for an independent desktop or per-window stream producer."""

    def __init__(self, slot_name: str, default_fps: int, default_quality: int) -> None:
        self.slot_name = slot_name
        self.stop_event = threading.Event()
        self.worker: threading.Thread | None = None
        self.streaming = False
        self.fps = default_fps
        self.effective_fps = float(default_fps)
        self.max_width = 1280
        self.max_height = 720
        self.effective_scale = 1.0
        self.quality = default_quality
        self.effective_quality = default_quality
        self.image_format = "JPEG"
        self.binary = False
        self.screen_id = 0
        self.target_hwnd: int | None = None
        self.last_resolution: tuple[int, int] | None = None
        self.generation = 0
        self.frames_emitted = 0


class DesktopStreamManager:
    """Bandwidth-conscious live desktop and independent window frame producer with bounded queues."""

    def __init__(
        self,
        config: AgentConfig,
        capture_engine: DesktopCaptureEngine,
        event_bus: EventBus,
    ) -> None:
        self._config = config
        self._capture = capture_engine
        self._event_bus = event_bus
        self._logger = logging.getLogger("remote296.desktop_stream")
        self._lock = threading.RLock()
        self._subscribers: dict[str, queue.Queue[dict[str, Any]]] = {}
        self._wake_callbacks: dict[str, Callable[[], None]] = {}
        self._desktop_slot = _StreamSlot("desktop", config.stream_default_fps, config.capture_jpeg_quality)
        self._window_slot = _StreamSlot("window", config.stream_default_fps, config.capture_jpeg_quality)
        self._seq = 0
        self._last_pressure_ts: float = 0.0
        self._uncongested_ticks: int = 0

    @property
    def _streaming(self) -> bool:
        return self._desktop_slot.streaming or self._window_slot.streaming

    @property
    def _target_hwnd(self) -> int | None:
        if self._window_slot.streaming:
            return self._window_slot.target_hwnd
        return None

    def register_subscriber(
        self,
        subscriber_id: str,
        on_frame: Callable[[], None] | None = None,
    ) -> queue.Queue[dict[str, Any]]:
        """Register a WebSocket/consumer queue (bounded to prevent memory leaks)."""
        with self._lock:
            q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=self._config.stream_queue_maxsize)
            self._subscribers[subscriber_id] = q
            if on_frame is not None:
                self._wake_callbacks[subscriber_id] = on_frame
            return q

    def unregister_subscriber(self, subscriber_id: str) -> None:
        with self._lock:
            self._subscribers.pop(subscriber_id, None)
            self._wake_callbacks.pop(subscriber_id, None)
            if not self._subscribers and self._streaming:
                self._logger.info("No active stream subscribers remaining; stopping capture loops.")
                self._stop_all_locked()

    def report_backpressure(self, congested: bool) -> None:
        """Dynamically adjust effective stream FPS, resolution scale, and JPEG quality under pressure."""
        with self._lock:
            now = time.monotonic()
            slots = (self._desktop_slot, self._window_slot)
            if congested:
                self._last_pressure_ts = now
                self._uncongested_ticks = 0
                for slot in slots:
                    slot.effective_fps = max(4.0, slot.effective_fps * 0.7)
                    slot.effective_quality = max(45, slot.effective_quality - 10)
                    slot.effective_scale = max(0.5, round(slot.effective_scale * 0.85, 2))
            else:
                self._uncongested_ticks += 1
                if (now - self._last_pressure_ts) >= 2.0 and self._uncongested_ticks >= 10:
                    self._uncongested_ticks = 0
                    for slot in slots:
                        slot.effective_fps = min(float(slot.fps), slot.effective_fps + 2.0)
                        slot.effective_quality = min(slot.quality, slot.effective_quality + 5)
                        slot.effective_scale = min(1.0, round(slot.effective_scale + 0.1, 2))

    def start_stream(
        self,
        fps: int | None = None,
        max_width: int | None = None,
        max_height: int | None = None,
        quality: int | None = None,
        image_format: str = "JPEG",
        binary: bool = False,
        screen_id: int = 0,
        hwnd: int | None = None,
    ) -> dict[str, Any]:
        target_fps = int(fps if fps is not None else self._config.stream_default_fps)
        if not (1 <= target_fps <= self._config.stream_max_fps):
            raise ValueError(f"fps must be between 1 and {self._config.stream_max_fps}.")
        fmt = image_format.upper()
        if fmt not in ("JPEG", "PNG"):
            raise ValueError(f"Unsupported image format: {image_format}")
        if hwnd is not None and (isinstance(hwnd, bool) or not isinstance(hwnd, int) or hwnd <= 0):
            raise ValueError("hwnd must be a positive integer.")

        with self._lock:
            slot = self._window_slot if hwnd is not None else self._desktop_slot
            slot.fps = target_fps
            slot.effective_fps = float(target_fps)
            slot.max_width = int(max_width or 1280)
            slot.max_height = int(max_height or 720)
            slot.effective_scale = 1.0
            slot.quality = int(quality if quality is not None else self._config.capture_jpeg_quality)
            slot.effective_quality = slot.quality
            slot.image_format = fmt
            slot.binary = bool(binary)
            slot.screen_id = int(screen_id)
            slot.target_hwnd = hwnd
            slot.last_resolution = None
            slot.frames_emitted = 0
            slot.generation += 1
            gen = slot.generation
            self._uncongested_ticks = 0
            if not (slot.streaming and slot.worker and slot.worker.is_alive()):
                slot.stop_event.clear()
                slot.streaming = True
                worker_name = "WindowStreamWorker" if hwnd is not None else "DesktopStreamWorker"
                slot.worker = threading.Thread(
                    target=self._run_loop,
                    args=(slot, gen),
                    name=worker_name,
                    daemon=True,
                )
                slot.worker.start()
            return self.get_status(hwnd=hwnd)

    def stop_stream(self, hwnd: int | None = None, stop_all: bool = False) -> dict[str, Any]:
        with self._lock:
            if stop_all:
                self._stop_all_locked()
            elif hwnd is not None:
                if self._window_slot.streaming and self._window_slot.target_hwnd == hwnd:
                    self._stop_slot_locked(self._window_slot)
            else:
                if self._desktop_slot.streaming:
                    self._stop_slot_locked(self._desktop_slot)
                elif self._window_slot.streaming:
                    # Legacy callers that called stop_stream() without hwnd when only window stream was active
                    self._stop_slot_locked(self._window_slot)
            return self.get_status(hwnd=hwnd)

    def _stop_slot_locked(self, slot: _StreamSlot) -> None:
        slot.streaming = False
        slot.target_hwnd = None
        slot.stop_event.set()

    def _stop_all_locked(self) -> None:
        self._stop_slot_locked(self._desktop_slot)
        self._stop_slot_locked(self._window_slot)

    def get_status(self, hwnd: int | None = None) -> dict[str, Any]:
        with self._lock:
            slot = self._window_slot if (hwnd is not None or (not self._desktop_slot.streaming and self._window_slot.streaming)) else self._desktop_slot
            eff_w = max(320, int(slot.max_width * slot.effective_scale))
            eff_h = max(240, int(slot.max_height * slot.effective_scale))
            return {
                "streaming": self._streaming,
                "desktop_streaming": self._desktop_slot.streaming,
                "window_streaming": self._window_slot.streaming,
                "fps": slot.fps,
                "effective_fps": round(slot.effective_fps, 2),
                "max_width": slot.max_width,
                "max_height": slot.max_height,
                "effective_max_width": eff_w,
                "effective_max_height": eff_h,
                "effective_scale": slot.effective_scale,
                "quality": slot.quality,
                "effective_quality": slot.effective_quality,
                "format": slot.image_format,
                "binary": slot.binary,
                "screen_id": slot.screen_id,
                "hwnd": self._window_slot.target_hwnd if hwnd is not None else slot.target_hwnd,
                "window_hwnd": self._window_slot.target_hwnd,
                "stream_mode": "window" if slot is self._window_slot else "desktop",
                "sequence": self._seq,
                "subscribers": len(self._subscribers),
            }

    def _run_loop(self, slot: _StreamSlot, expected_generation: int) -> None:
        ensure_thread_input_desktop()
        while not slot.stop_event.is_set():
            with self._lock:
                if not slot.streaming or slot.generation != expected_generation:
                    break
                has_subs = len(self._subscribers) > 0
                fps = max(1.0, slot.effective_fps)
                max_w = max(320, int(slot.max_width * slot.effective_scale))
                max_h = max(240, int(slot.max_height * slot.effective_scale))
                quality = slot.effective_quality
                fmt = slot.image_format
                binary_mode = slot.binary
                screen_id = slot.screen_id
                target_hwnd = slot.target_hwnd

            interval = 1.0 / max(1.0, fps)
            if not has_subs:
                # Avoid capturing unnecessarily when no client is listening
                slot.stop_event.wait(timeout=0.25)
                continue

            t0 = time.monotonic()
            try:
                if target_hwnd is not None:
                    win_res = self._capture.capture_window(
                        hwnd=target_hwnd,
                        max_width=max_w,
                        max_height=max_h,
                        quality=quality,
                        image_format=fmt,
                        include_base64=not binary_mode,
                    )
                    unchanged = bool(win_res.get("unchanged"))
                    data_bytes = win_res.get("_raw_bytes") if binary_mode else None
                    b64_data = win_res.get("image_base64")
                    out_w = int(win_res["width"])
                    out_h = int(win_res["height"])
                    src_w = int(win_res["source_width"])
                    src_h = int(win_res["source_height"])
                    byte_len = int(win_res["bytes"])
                    ts = str(win_res["timestamp"])
                    img_fmt = str(win_res["format"])
                    win_left = win_res.get("window_left")
                    win_top = win_res.get("window_top")
                    win_width = win_res.get("window_width")
                    win_height = win_res.get("window_height")
                else:
                    frame = self._capture.capture_frame(
                        max_width=max_w,
                        max_height=max_h,
                        quality=quality,
                        image_format=fmt,
                        force=True,
                        screen_id=screen_id,
                    )
                    unchanged = frame.unchanged
                    data_bytes = frame.data if binary_mode else None
                    b64_data = None if binary_mode else base64.b64encode(frame.data).decode("ascii")
                    out_w = frame.width
                    out_h = frame.height
                    src_w = frame.source_width
                    src_h = frame.source_height
                    byte_len = len(frame.data)
                    ts = frame.timestamp
                    img_fmt = frame.image_format
                    win_left = None
                    win_top = None
                    win_width = None
                    win_height = None

                with self._lock:
                    if not slot.streaming or slot.generation != expected_generation:
                        break
                    is_first = slot.frames_emitted == 0
                    if unchanged and not is_first:
                        elapsed = time.monotonic() - t0
                        remaining = interval - elapsed
                        if remaining > 0:
                            slot.stop_event.wait(timeout=remaining)
                        continue
                    self._seq += 1
                    slot.frames_emitted += 1
                    seq = self._seq
                    res = (src_w, src_h)
                    res_changed = slot.last_resolution is not None and slot.last_resolution != res
                    slot.last_resolution = res

                if res_changed:
                    self._event_bus.publish(
                        "desktop.changed",
                        {
                            "desktop_available": True,
                            "width": src_w,
                            "height": src_h,
                            "hwnd": target_hwnd,
                        },
                    )

                if byte_len <= 0:
                    continue
                msg: dict[str, Any] = {
                    "frame_id": f"frm_{seq:08d}",
                    "screen_id": screen_id,
                    "hwnd": target_hwnd,
                    "stream_mode": "window" if target_hwnd is not None else "desktop",
                    "sequence": seq,
                    "timestamp": ts,
                    "width": out_w,
                    "height": out_h,
                    "source_width": src_w,
                    "source_height": src_h,
                    "format": img_fmt,
                    "bytes": byte_len,
                }
                if target_hwnd is not None:
                    if win_left is not None:
                        msg["window_left"] = win_left
                    if win_top is not None:
                        msg["window_top"] = win_top
                    if win_width is not None:
                        msg["window_width"] = win_width
                    if win_height is not None:
                        msg["window_height"] = win_height
                if binary_mode and data_bytes is not None:
                    msg["_raw_bytes"] = data_bytes
                elif b64_data:
                    msg["frame_base64"] = b64_data
                self._broadcast_frame(msg)
                self.report_backpressure(False)
            except LookupError as exc:
                self._event_bus.publish(
                    "desktop.changed",
                    {"desktop_available": False, "hwnd": target_hwnd, "reason": str(exc)},
                )
                with self._lock:
                    self._stop_slot_locked(slot)
                break
            except DesktopUnavailableError as exc:
                self._event_bus.publish("desktop.changed", {"desktop_available": False, "hwnd": target_hwnd, "reason": str(exc)})
                slot.stop_event.wait(timeout=1.0)
            except Exception as exc:
                self._logger.warning("Desktop stream capture error: %s", exc)
                slot.stop_event.wait(timeout=0.5)

            elapsed = time.monotonic() - t0
            remaining = interval - elapsed
            if remaining > 0:
                slot.stop_event.wait(timeout=remaining)

    def _broadcast_frame(self, frame_msg: dict[str, Any]) -> None:
        with self._lock:
            subs = list(self._subscribers.values())
            callbacks = list(self._wake_callbacks.values())
        for q in subs:
            if q.full():
                try:
                    q.get_nowait()  # Drop oldest frame to keep queue bounded
                except queue.Empty:
                    pass
            try:
                q.put_nowait(frame_msg)
            except queue.Full:
                pass
        for cb in callbacks:
            try:
                cb()
            except Exception:
                pass
