"""Controlled Windows mouse input engine for NEXUS."""

from __future__ import annotations

import ctypes
import logging
import math
import sys
import threading
import time
from typing import Any

from core.lifecycle import ensure_thread_input_desktop, is_interactive_desktop_available
from core.permissions import FocusLostError, PermissionManager


SM_CXSCREEN = 0
SM_CYSCREEN = 1
SM_XVIRTUALSCREEN = 76
SM_YVIRTUALSCREEN = 77
SM_CXVIRTUALSCREEN = 78
SM_CYVIRTUALSCREEN = 79

MOUSEEVENTF_MOVE = 0x0001
MOUSEEVENTF_LEFTDOWN = 0x0002
MOUSEEVENTF_LEFTUP = 0x0004
MOUSEEVENTF_RIGHTDOWN = 0x0008
MOUSEEVENTF_RIGHTUP = 0x0010
MOUSEEVENTF_MIDDLEDOWN = 0x0020
MOUSEEVENTF_MIDDLEUP = 0x0040
MOUSEEVENTF_WHEEL = 0x0800
MOUSEEVENTF_HWHEEL = 0x1000
MOUSEEVENTF_VIRTUALDESK = 0x4000
MOUSEEVENTF_ABSOLUTE = 0x8000
INPUT_MOUSE = 0
DESKTOP_INPUT_ACCESS = 0x01FF
WHEEL_DELTA = 120


class _MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", ctypes.c_long),
        ("dy", ctypes.c_long),
        ("mouseData", ctypes.c_ulong),
        ("dwFlags", ctypes.c_ulong),
        ("time", ctypes.c_ulong),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [("mi", _MOUSEINPUT)]


class _INPUT(ctypes.Structure):
    _fields_ = [("type", ctypes.c_ulong), ("union", _INPUT_UNION)]

BUTTON_FLAGS = {
    "left": (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP),
    "right": (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP),
    "middle": (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP),
}


class MouseValidationError(ValueError):
    """Raised when mouse input coordinates or parameters are invalid."""


def _ensure_dpi_aware() -> None:
    """Ensure the process is Per-Monitor DPI Aware v2 so Win32 metrics use physical pixels."""
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


class MouseEngine:
    """Validates and executes controlled Windows mouse operations."""

    def __init__(self, permissions: PermissionManager) -> None:
        _ensure_dpi_aware()
        self._permissions = permissions
        self._logger = logging.getLogger("remote296.mouse")
        self._lock = threading.RLock()
        self._held_buttons: set[str] = set()
        self._last_pos: tuple[int, int] = (0, 0)
        self._thread_desktop_state = threading.local()
        self._permissions.register_emergency_stop_hook(self.release_all)

    @staticmethod
    def get_foreground_hwnd() -> int | None:
        """Return the current foreground window handle (HWND), or None if unavailable."""
        if sys.platform != "win32":
            return None
        hwnd = int(ctypes.windll.user32.GetForegroundWindow())
        return hwnd if hwnd != 0 else None

    @staticmethod
    def _ensure_input_desktop() -> bool:
        """Bind the calling worker thread to the active Windows input desktop if accessible."""
        return ensure_thread_input_desktop()

    def _send_input_move_abs(self, vx: int, vy: int) -> bool:
        if sys.platform != "win32":
            return True
        vl, vt, vw, vh = self.get_virtual_screen_bounds()
        ax = max(0, min(65535, round(((vx - vl) * 65535) / max(1, vw - 1))))
        ay = max(0, min(65535, round(((vy - vt) * 65535) / max(1, vh - 1))))
        inp = _INPUT(
            type=INPUT_MOUSE,
            union=_INPUT_UNION(
                mi=_MOUSEINPUT(
                    dx=int(ax),
                    dy=int(ay),
                    mouseData=0,
                    dwFlags=MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                    time=0,
                    dwExtraInfo=0,
                )
            ),
        )
        sent = int(ctypes.windll.user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp)))
        return sent == 1

    def _send_input_move_rel(self, dx: int, dy: int) -> bool:
        if sys.platform != "win32":
            return True
        inp = _INPUT(
            type=INPUT_MOUSE,
            union=_INPUT_UNION(
                mi=_MOUSEINPUT(
                    dx=int(dx),
                    dy=int(dy),
                    mouseData=0,
                    dwFlags=MOUSEEVENTF_MOVE,
                    time=0,
                    dwExtraInfo=0,
                )
            ),
        )
        sent = int(ctypes.windll.user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp)))
        return sent == 1

    @staticmethod
    def _send_button_event(flag: int) -> None:
        if sys.platform != "win32":
            return
        inp = _INPUT(
            type=INPUT_MOUSE,
            union=_INPUT_UNION(
                mi=_MOUSEINPUT(
                    dx=0,
                    dy=0,
                    mouseData=0,
                    dwFlags=int(flag),
                    time=0,
                    dwExtraInfo=0,
                )
            ),
        )
        sent = int(ctypes.windll.user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp)))
        if sent != 1:
            err = int(ctypes.windll.kernel32.GetLastError())
            raise RuntimeError(f"SendInput mouse button event failed (flag={flag:#x}, win32_error={err})")

    def release_all(self) -> list[str]:
        """Release all tracked held mouse buttons (safe to call during emergency stop)."""
        with self._lock:
            buttons = list(self._held_buttons)
            self._held_buttons.clear()
        released: list[str] = []
        for btn in buttons:
            _, up_flag = BUTTON_FLAGS[btn]
            try:
                self._send_button_event(up_flag)
                released.append(btn)
            except Exception as exc:
                self._logger.warning("Failed releasing mouse button %s: %s", btn, exc)
        return released

    def get_screen_size(self) -> tuple[int, int]:
        """Return current primary screen width and height in pixels."""
        if sys.platform != "win32":
            return (1920, 1080)
        user32 = ctypes.windll.user32
        width = int(user32.GetSystemMetrics(SM_CXSCREEN))
        height = int(user32.GetSystemMetrics(SM_CYSCREEN))
        return (width, height)

    def get_virtual_screen_bounds(self) -> tuple[int, int, int, int]:
        """Return (left, top, width, height) of the virtual desktop (supports negative coords)."""
        pw, ph = self.get_screen_size()
        if sys.platform != "win32":
            return (0, 0, pw, ph)
        user32 = ctypes.windll.user32
        vx = int(user32.GetSystemMetrics(SM_XVIRTUALSCREEN))
        vy = int(user32.GetSystemMetrics(SM_YVIRTUALSCREEN))
        vw = int(user32.GetSystemMetrics(SM_CXVIRTUALSCREEN))
        vh = int(user32.GetSystemMetrics(SM_CYVIRTUALSCREEN))
        if vw <= 0 or vh <= 0:
            return (0, 0, pw, ph)
        return (vx, vy, vw, vh)

    def get_monitors(self) -> list[dict[str, Any]]:
        """Return monitor descriptors with screen_id=0 as primary display."""
        pw, ph = self.get_screen_size()
        if sys.platform == "win32":
            try:
                import win32api

                raw_mons = win32api.EnumDisplayMonitors(None, None)
                monitors: list[dict[str, Any]] = []
                for _hmon, _hdc, rect in raw_mons:
                    left, top, right, bottom = rect
                    w = int(right - left)
                    h = int(bottom - top)
                    if w > 0 and h > 0:
                        monitors.append(
                            {
                                "left": int(left),
                                "top": int(top),
                                "width": w,
                                "height": h,
                                "primary": (left == 0 and top == 0),
                            }
                        )
                if monitors:
                    monitors.sort(key=lambda m: (not m["primary"], m["left"], m["top"]))
                    for idx, mon in enumerate(monitors):
                        mon["screen_id"] = idx
                    return monitors
            except Exception as exc:
                self._logger.debug("EnumDisplayMonitors fallback: %s", exc)

        return [{"screen_id": 0, "left": 0, "top": 0, "width": pw, "height": ph, "primary": True}]

    def validate_coordinates(self, x: Any, y: Any) -> tuple[int, int]:
        """Validate that (x, y) are integers within the current virtual screen bounds."""
        if isinstance(x, bool) or isinstance(y, bool) or not isinstance(x, int) or not isinstance(y, int):
            raise MouseValidationError("Coordinates x and y must be integers.")
        vx, vy, vw, vh = self.get_virtual_screen_bounds()
        if not (vx <= x < vx + vw) or not (vy <= y < vy + vh):
            raise MouseValidationError(
                f"Coordinates ({x}, {y}) out of virtual screen bounds ({vx},{vy} {vw}x{vh})."
            )
        return x, y

    def resolve_coordinates(
        self,
        x: Any = None,
        y: Any = None,
        norm_x: Any = None,
        norm_y: Any = None,
        screen_id: Any = 0,
        source_width: Any = None,
        source_height: Any = None,
    ) -> tuple[int, int]:
        """Resolve either pixel (x, y) or normalized (norm_x, norm_y, screen_id) to desktop pixels.

        If `source_width` and `source_height` are provided with pixel `(x, y)`, `(x, y)` is
        proportionally mapped from `[0, source_width-1] x [0, source_height-1]` into the
        target `screen_id` monitor's physical pixel bounds.
        """
        has_pixel = x is not None or y is not None
        has_norm = norm_x is not None or norm_y is not None
        if has_pixel and has_norm:
            raise MouseValidationError("Provide either pixel (x, y) or normalized (norm_x, norm_y), not both.")
        if not has_pixel and not has_norm:
            raise MouseValidationError("Coordinates (x, y) or (norm_x, norm_y) are required.")

        if has_pixel:
            if source_width is not None or source_height is not None:
                if (
                    isinstance(source_width, bool)
                    or isinstance(source_height, bool)
                    or not isinstance(source_width, int)
                    or not isinstance(source_height, int)
                    or source_width <= 0
                    or source_height <= 0
                ):
                    raise MouseValidationError("source_width and source_height must be positive integers.")
                if isinstance(x, bool) or isinstance(y, bool) or not isinstance(x, int) or not isinstance(y, int):
                    raise MouseValidationError("Coordinates x and y must be integers.")
                if not (0 <= x < source_width) or not (0 <= y < source_height):
                    raise MouseValidationError(
                        f"Coordinates ({x}, {y}) out of source frame bounds ({source_width}x{source_height})."
                    )
                if isinstance(screen_id, bool) or not isinstance(screen_id, int):
                    raise MouseValidationError("screen_id must be an integer.")
                monitors = self.get_monitors()
                if not (0 <= screen_id < len(monitors)):
                    raise MouseValidationError(f"Invalid screen_id {screen_id}; available: 0..{len(monitors) - 1}.")
                mon = monitors[screen_id]
                fx = x / max(1, source_width - 1)
                fy = y / max(1, source_height - 1)
                px = mon["left"] + min(mon["width"] - 1, round(fx * max(0, mon["width"] - 1)))
                py = mon["top"] + min(mon["height"] - 1, round(fy * max(0, mon["height"] - 1)))
                return self.validate_coordinates(px, py)
            return self.validate_coordinates(x, y)

        if (
            isinstance(norm_x, bool)
            or isinstance(norm_y, bool)
            or not isinstance(norm_x, (int, float))
            or not isinstance(norm_y, (int, float))
        ):
            raise MouseValidationError("norm_x and norm_y must be numbers between 0.0 and 1.0.")
        fx = float(norm_x)
        fy = float(norm_y)
        if not (math.isfinite(fx) and math.isfinite(fy)) or not (0.0 <= fx <= 1.0) or not (0.0 <= fy <= 1.0):
            raise MouseValidationError("norm_x and norm_y must be finite numbers in [0.0, 1.0].")

        if isinstance(screen_id, bool) or not isinstance(screen_id, int):
            raise MouseValidationError("screen_id must be an integer.")
        monitors = self.get_monitors()
        if not (0 <= screen_id < len(monitors)):
            raise MouseValidationError(f"Invalid screen_id {screen_id}; available: 0..{len(monitors) - 1}.")

        mon = monitors[screen_id]
        px = mon["left"] + min(mon["width"] - 1, round(fx * max(0, mon["width"] - 1)))
        py = mon["top"] + min(mon["height"] - 1, round(fy * max(0, mon["height"] - 1)))
        return self.validate_coordinates(px, py)

    @staticmethod
    def validate_button(button: Any) -> str:
        if not isinstance(button, str) or button.lower() not in BUTTON_FLAGS:
            raise MouseValidationError(f"Unsupported mouse button: {button!r}. Expected left, right, or middle.")
        return button.lower()

    def _precheck(self, expected_hwnd: int | None = None, fast_path: bool = False) -> None:
        self._permissions.assert_input_allowed()
        ok, reason = is_interactive_desktop_available()
        if not ok:
            self._thread_desktop_state.bound_ts = 0.0
            raise RuntimeError(f"Interactive desktop unavailable: {reason}")
        now = time.monotonic()
        last_bound = getattr(self._thread_desktop_state, "bound_ts", 0.0)
        if not fast_path or (now - last_bound) >= 0.5:
            if self._ensure_input_desktop():
                self._thread_desktop_state.bound_ts = now
            else:
                self._thread_desktop_state.bound_ts = 0.0
        if expected_hwnd is not None:
            if isinstance(expected_hwnd, bool) or not isinstance(expected_hwnd, int) or expected_hwnd <= 0:
                raise MouseValidationError("expected_hwnd must be a positive integer window handle.")
            current_hwnd = self.get_foreground_hwnd()
            if current_hwnd != expected_hwnd:
                raise FocusLostError(
                    f"Foreground window mismatch: expected hwnd={expected_hwnd}, got hwnd={current_hwnd}."
                )

    def get_cursor_pos(self) -> tuple[int, int]:
        """Return current cursor position (x, y) in virtual desktop coordinates."""
        if sys.platform == "win32":
            class _POINT(ctypes.Structure):
                _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

            pt = _POINT()
            if ctypes.windll.user32.GetCursorPos(ctypes.byref(pt)):
                with self._lock:
                    self._last_pos = (int(pt.x), int(pt.y))
                return (int(pt.x), int(pt.y))
        with self._lock:
            return self._last_pos

    def move(
        self,
        x: int | None = None,
        y: int | None = None,
        expected_hwnd: int | None = None,
        norm_x: float | None = None,
        norm_y: float | None = None,
        screen_id: int = 0,
        dx: int | None = None,
        dy: int | None = None,
        source_width: int | None = None,
        source_height: int | None = None,
    ) -> dict[str, Any]:
        if dx is not None or dy is not None:
            if any(v is not None for v in (x, y, norm_x, norm_y)):
                raise MouseValidationError("Provide absolute, normalized, or relative (dx, dy) coordinates, not mixed.")
            return self.move_relative(dx=0 if dx is None else dx, dy=0 if dy is None else dy, expected_hwnd=expected_hwnd)
        self._precheck(expected_hwnd, fast_path=(expected_hwnd is None))
        vx, vy = self.resolve_coordinates(
            x=x,
            y=y,
            norm_x=norm_x,
            norm_y=norm_y,
            screen_id=screen_id,
            source_width=source_width,
            source_height=source_height,
        )
        if sys.platform == "win32":
            if not ctypes.windll.user32.SetCursorPos(vx, vy):
                self._thread_desktop_state.bound_ts = 0.0
                self._ensure_input_desktop()
                if not ctypes.windll.user32.SetCursorPos(vx, vy):
                    err = int(ctypes.windll.kernel32.GetLastError())
                    if not self._send_input_move_abs(vx, vy):
                        send_err = int(ctypes.windll.kernel32.GetLastError())
                        raise RuntimeError(
                            f"SetCursorPos failed for ({vx}, {vy}) (win32_error={err}); "
                            f"SendInput fallback failed (win32_error={send_err})"
                        )
        with self._lock:
            self._last_pos = (vx, vy)
        return {"x": vx, "y": vy}

    def move_relative(
        self,
        dx: int,
        dy: int,
        expected_hwnd: int | None = None,
    ) -> dict[str, Any]:
        """Move pointer relative to current cursor position, clamped to virtual desktop bounds."""
        self._precheck(expected_hwnd, fast_path=(expected_hwnd is None))
        if isinstance(dx, bool) or isinstance(dy, bool) or not isinstance(dx, int) or not isinstance(dy, int):
            raise MouseValidationError("Relative deltas dx and dy must be integers.")
        if abs(dx) > 10000 or abs(dy) > 10000:
            raise MouseValidationError("Relative deltas dx and dy magnitude must not exceed 10000.")
        cx, cy = self.get_cursor_pos()
        vx, vy, vw, vh = self.get_virtual_screen_bounds()
        nx = max(vx, min(vx + vw - 1, cx + dx))
        ny = max(vy, min(vy + vh - 1, cy + dy))
        if sys.platform == "win32":
            if not ctypes.windll.user32.SetCursorPos(nx, ny):
                self._thread_desktop_state.bound_ts = 0.0
                self._ensure_input_desktop()
                if not ctypes.windll.user32.SetCursorPos(nx, ny):
                    err = int(ctypes.windll.kernel32.GetLastError())
                    if not self._send_input_move_rel(dx, dy):
                        send_err = int(ctypes.windll.kernel32.GetLastError())
                        raise RuntimeError(
                            f"SetCursorPos failed for ({nx}, {ny}) (win32_error={err}); "
                            f"SendInput fallback failed (win32_error={send_err})"
                        )
                    nx, ny = self.get_cursor_pos()
        with self._lock:
            self._last_pos = (nx, ny)
        return {"x": nx, "y": ny, "dx": dx, "dy": dy}

    def press(
        self,
        button: str = "left",
        x: int | None = None,
        y: int | None = None,
        expected_hwnd: int | None = None,
        norm_x: float | None = None,
        norm_y: float | None = None,
        screen_id: int = 0,
    ) -> dict[str, Any]:
        self._precheck(expected_hwnd)
        btn = self.validate_button(button)
        if x is not None or y is not None or norm_x is not None or norm_y is not None:
            res = self.move(x=x, y=y, expected_hwnd=expected_hwnd, norm_x=norm_x, norm_y=norm_y, screen_id=screen_id)
            x, y = res["x"], res["y"]
        down_flag, _ = BUTTON_FLAGS[btn]
        with self._lock:
            self._held_buttons.add(btn)
        self._send_button_event(down_flag)
        return {"button": btn, "action": "press", "x": x, "y": y}

    def release(
        self,
        button: str = "left",
        x: int | None = None,
        y: int | None = None,
        expected_hwnd: int | None = None,
        norm_x: float | None = None,
        norm_y: float | None = None,
        screen_id: int = 0,
    ) -> dict[str, Any]:
        self._precheck(expected_hwnd)
        btn = self.validate_button(button)
        if x is not None or y is not None or norm_x is not None or norm_y is not None:
            res = self.move(x=x, y=y, expected_hwnd=expected_hwnd, norm_x=norm_x, norm_y=norm_y, screen_id=screen_id)
            x, y = res["x"], res["y"]
        _, up_flag = BUTTON_FLAGS[btn]
        with self._lock:
            self._held_buttons.discard(btn)
        self._send_button_event(up_flag)
        return {"button": btn, "action": "release", "x": x, "y": y}

    def resolve_window_coordinates(
        self,
        expected_hwnd: int,
        window_x: int,
        window_y: int,
    ) -> tuple[int, int]:
        """Resolve window-relative (window_x, window_y) into virtual desktop screen coordinates."""
        if isinstance(window_x, bool) or isinstance(window_y, bool) or not isinstance(window_x, int) or not isinstance(window_y, int):
            raise MouseValidationError("window_x and window_y must be integers.")
        if sys.platform != "win32":
            return window_x, window_y
        import win32gui

        left, top, right, bottom = win32gui.GetWindowRect(expected_hwnd)
        max_x = max(left, right - 1)
        max_y = max(top, bottom - 1)
        vx = max(left, min(max_x, int(left) + window_x))
        vy = max(top, min(max_y, int(top) + window_y))
        return vx, vy

    def click(
        self,
        x: int | None = None,
        y: int | None = None,
        button: str = "left",
        expected_hwnd: int | None = None,
        norm_x: float | None = None,
        norm_y: float | None = None,
        screen_id: int = 0,
        window_x: int | None = None,
        window_y: int | None = None,
        coordinate_space: str | None = None,
        source_width: int | None = None,
        source_height: int | None = None,
    ) -> dict[str, Any]:
        self._precheck(expected_hwnd)
        btn = self.validate_button(button)
        use_window_coords = (
            coordinate_space == "window"
            or (x is None and y is None and norm_x is None and norm_y is None and window_x is not None and window_y is not None)
        )
        if use_window_coords:
            if expected_hwnd is None:
                raise MouseValidationError("expected_hwnd is required when using window-relative coordinates.")
            if window_x is None or window_y is None:
                raise MouseValidationError("window_x and window_y are required for coordinate_space='window'.")
            vx, vy = self.resolve_window_coordinates(expected_hwnd, window_x, window_y)
            self.move(vx, vy, expected_hwnd=expected_hwnd)
        elif x is not None or y is not None or norm_x is not None or norm_y is not None:
            vx, vy = self.resolve_coordinates(
                x=x,
                y=y,
                norm_x=norm_x,
                norm_y=norm_y,
                screen_id=screen_id,
                source_width=source_width,
                source_height=source_height,
            )
            self.move(vx, vy, expected_hwnd=expected_hwnd)
        else:
            vx, vy = self.get_cursor_pos()
        down_flag, up_flag = BUTTON_FLAGS[btn]
        with self._lock:
            self._held_buttons.add(btn)
        try:
            self._send_button_event(down_flag)
        finally:
            try:
                self._send_button_event(up_flag)
            finally:
                with self._lock:
                    self._held_buttons.discard(btn)
        return {"x": vx, "y": vy, "button": btn, "clicks": 1}

    def double_click(
        self,
        x: int | None = None,
        y: int | None = None,
        button: str = "left",
        expected_hwnd: int | None = None,
        norm_x: float | None = None,
        norm_y: float | None = None,
        screen_id: int = 0,
        window_x: int | None = None,
        window_y: int | None = None,
        coordinate_space: str | None = None,
        source_width: int | None = None,
        source_height: int | None = None,
    ) -> dict[str, Any]:
        self._precheck(expected_hwnd)
        btn = self.validate_button(button)
        use_window_coords = (
            coordinate_space == "window"
            or (x is None and y is None and norm_x is None and norm_y is None and window_x is not None and window_y is not None)
        )
        if use_window_coords:
            if expected_hwnd is None:
                raise MouseValidationError("expected_hwnd is required when using window-relative coordinates.")
            if window_x is None or window_y is None:
                raise MouseValidationError("window_x and window_y are required for coordinate_space='window'.")
            vx, vy = self.resolve_window_coordinates(expected_hwnd, window_x, window_y)
            self.click(vx, vy, btn, expected_hwnd=expected_hwnd)
            time.sleep(0.05)
            self.click(vx, vy, btn, expected_hwnd=expected_hwnd)
        elif x is not None or y is not None or norm_x is not None or norm_y is not None:
            vx, vy = self.resolve_coordinates(
                x=x,
                y=y,
                norm_x=norm_x,
                norm_y=norm_y,
                screen_id=screen_id,
                source_width=source_width,
                source_height=source_height,
            )
            self.click(vx, vy, btn, expected_hwnd=expected_hwnd)
            time.sleep(0.05)
            self.click(vx, vy, btn, expected_hwnd=expected_hwnd)
        else:
            self.click(button=btn, expected_hwnd=expected_hwnd)
            time.sleep(0.05)
            self.click(button=btn, expected_hwnd=expected_hwnd)
            vx, vy = self.get_cursor_pos()
        return {"x": vx, "y": vy, "button": btn, "clicks": 2}

    def scroll(
        self,
        delta_y: int = 0,
        delta_x: int = 0,
        expected_hwnd: int | None = None,
    ) -> dict[str, Any]:
        self._precheck(expected_hwnd)
        if isinstance(delta_y, bool) or isinstance(delta_x, bool) or not isinstance(delta_y, int) or not isinstance(delta_x, int):
            raise MouseValidationError("delta_x and delta_y must be integers.")
        if abs(delta_y) > 50 or abs(delta_x) > 50:
            raise MouseValidationError("Scroll delta magnitude must not exceed 50 notches per request.")
        if sys.platform == "win32":
            user32 = ctypes.windll.user32
            if delta_y != 0:
                user32.mouse_event(MOUSEEVENTF_WHEEL, 0, 0, delta_y * WHEEL_DELTA, 0)
            if delta_x != 0:
                user32.mouse_event(MOUSEEVENTF_HWHEEL, 0, 0, delta_x * WHEEL_DELTA, 0)
        return {"delta_x": delta_x, "delta_y": delta_y}

    def drag(
        self,
        start_x: int | None = None,
        start_y: int | None = None,
        end_x: int | None = None,
        end_y: int | None = None,
        button: str = "left",
        steps: int = 10,
        duration_sec: float = 0.15,
        expected_hwnd: int | None = None,
        norm_start_x: float | None = None,
        norm_start_y: float | None = None,
        norm_end_x: float | None = None,
        norm_end_y: float | None = None,
        screen_id: int = 0,
    ) -> dict[str, Any]:
        self._precheck(expected_hwnd)
        btn = self.validate_button(button)
        sx, sy = self.resolve_coordinates(
            x=start_x, y=start_y, norm_x=norm_start_x, norm_y=norm_start_y, screen_id=screen_id
        )
        ex, ey = self.resolve_coordinates(
            x=end_x, y=end_y, norm_x=norm_end_x, norm_y=norm_end_y, screen_id=screen_id
        )
        if isinstance(steps, bool) or not isinstance(steps, int) or not (1 <= steps <= 100):
            raise MouseValidationError("steps must be an integer between 1 and 100.")
        if isinstance(duration_sec, bool) or not isinstance(duration_sec, (int, float)) or not (0.0 <= duration_sec <= 5.0):
            raise MouseValidationError("duration_sec must be between 0.0 and 5.0.")

        self.press(btn, sx, sy, expected_hwnd=expected_hwnd)
        sleep_step = duration_sec / steps if steps > 0 else 0.0
        try:
            for idx in range(1, steps + 1):
                self._precheck(expected_hwnd)
                ix = round(sx + (ex - sx) * (idx / steps))
                iy = round(sy + (ey - sy) * (idx / steps))
                self.move(ix, iy, expected_hwnd=expected_hwnd)
                if sleep_step > 0:
                    time.sleep(sleep_step)
        finally:
            # Always release button even if emergency stop or focus loss triggers mid-drag
            _, up_flag = BUTTON_FLAGS[btn]
            try:
                self._send_button_event(up_flag)
            finally:
                with self._lock:
                    self._held_buttons.discard(btn)
        return {"start": [sx, sy], "end": [ex, ey], "button": btn}
