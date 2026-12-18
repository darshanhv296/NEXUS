"""Controlled Windows keyboard input engine for NEXUS.

This engine only injects explicit authorized input. It never installs keyboard hooks,
never logs keystrokes, and never captures credentials.
"""

from __future__ import annotations

import ctypes
import logging
import sys
import threading
import time
from ctypes import wintypes
from typing import Any

from core.lifecycle import ensure_thread_input_desktop, is_interactive_desktop_available
from core.permissions import FocusLostError, PermissionManager


INPUT_KEYBOARD = 1
KEYEVENTF_EXTENDEDKEY = 0x0001
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004
MAX_SENDINPUT_CHARS_PER_BATCH = 8
DEFAULT_BATCH_PACING_SEC = 0.004
MAX_HOLD_DURATION_SEC = 10.0

EXTENDED_KEYS = {"insert", "delete", "home", "end", "page_up", "page_down", "left", "right", "up", "down", "win", "rctrl", "ralt"}

VK_MAP: dict[str, int] = {
    "backspace": 0x08,
    "tab": 0x09,
    "enter": 0x0D,
    "return": 0x0D,
    "shift": 0x10,
    "ctrl": 0x11,
    "control": 0x11,
    "alt": 0x12,
    "pause": 0x13,
    "caps_lock": 0x14,
    "esc": 0x1B,
    "escape": 0x1B,
    "space": 0x20,
    "page_up": 0x21,
    "page_down": 0x22,
    "end": 0x23,
    "home": 0x24,
    "left": 0x25,
    "up": 0x26,
    "right": 0x27,
    "down": 0x28,
    "print_screen": 0x2C,
    "insert": 0x2D,
    "delete": 0x2E,
    "win": 0x5B,
    "lwin": 0x5B,
    "rwin": 0x5C,
    "lshift": 0xA0,
    "rshift": 0xA1,
    "lctrl": 0xA2,
    "rctrl": 0xA3,
    "lalt": 0xA4,
    "ralt": 0xA5,
    "f1": 0x70,
    "f2": 0x71,
    "f3": 0x72,
    "f4": 0x73,
    "f5": 0x74,
    "f6": 0x75,
    "f7": 0x76,
    "f8": 0x77,
    "f9": 0x78,
    "f10": 0x79,
    "f11": 0x7A,
    "f12": 0x7B,
    "`": 0xC0,
    "grave": 0xC0,
    "backtick": 0xC0,
    "-": 0xBD,
    "=": 0xBB,
    "[": 0xDB,
    "]": 0xDD,
    "\\": 0xDC,
    ";": 0xBA,
    "'": 0xDE,
    ",": 0xBC,
    ".": 0xBE,
    "/": 0xBF,
}

# Add 0-9 and a-z
for _ch in "0123456789":
    VK_MAP[_ch] = ord(_ch)
for _ch in "abcdefghijklmnopqrstuvwxyz":
    VK_MAP[_ch] = ord(_ch.upper())


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", wintypes.WORD),
        ("wScan", wintypes.WORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", wintypes.LONG),
        ("dy", wintypes.LONG),
        ("mouseData", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


class HARDWAREINPUT(ctypes.Structure):
    _fields_ = [
        ("uMsg", wintypes.DWORD),
        ("wParamL", wintypes.WORD),
        ("wParamH", wintypes.WORD),
    ]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [
        ("mi", MOUSEINPUT),
        ("ki", KEYBDINPUT),
        ("hi", HARDWAREINPUT),
    ]


class INPUT(ctypes.Structure):
    _fields_ = [("type", wintypes.DWORD), ("union", _INPUT_UNION)]


class KeyboardValidationError(ValueError):
    """Raised when keyboard input or key names are invalid."""


class KeyboardInjectionError(RuntimeError):
    """Raised when Windows SendInput rejects or partially accepts keyboard events."""

    def __init__(
        self,
        message: str,
        *,
        accepted_events: int = 0,
        expected_events: int = 0,
        win32_error: int = 0,
    ) -> None:
        super().__init__(message)
        self.accepted_events = accepted_events
        self.expected_events = expected_events
        self.win32_error = win32_error


class KeyboardEngine:
    """Validates and executes controlled Windows keyboard input."""

    def __init__(self, permissions: PermissionManager, max_hold_sec: float = MAX_HOLD_DURATION_SEC) -> None:
        self._permissions = permissions
        self._logger = logging.getLogger("remote296.keyboard")
        self._lock = threading.RLock()
        self._held_keys: dict[str, int] = {}
        self._held_timers: dict[str, threading.Timer] = {}
        self._max_hold_sec = max(0.1, float(max_hold_sec))
        self._permissions.register_emergency_stop_hook(self.release_all)

    def _cancel_hold_timer_locked(self, name: str) -> None:
        t = self._held_timers.pop(name, None)
        if t is not None:
            t.cancel()

    def _schedule_hold_timer_locked(self, name: str) -> None:
        self._cancel_hold_timer_locked(name)
        timer = threading.Timer(self._max_hold_sec, self._auto_release_expired_key, args=(name,))
        timer.daemon = True
        self._held_timers[name] = timer
        timer.start()

    def _auto_release_expired_key(self, name: str) -> None:
        with self._lock:
            vk = self._held_keys.pop(name, None)
            self._held_timers.pop(name, None)
            if vk is None:
                return
            try:
                self._send_vk(vk, name, key_up=True)
                self._logger.warning("Auto-released held key '%s' after %.1fs safety timeout.", name, self._max_hold_sec)
            except Exception as exc:
                self._logger.warning("Failed auto-releasing held key %s: %s", name, exc)

    @staticmethod
    def get_foreground_hwnd() -> int | None:
        """Return the current foreground window handle (HWND), or None if unavailable."""
        if sys.platform != "win32":
            return None
        hwnd = int(ctypes.windll.user32.GetForegroundWindow())
        return hwnd if hwnd != 0 else None

    def release_all(self) -> list[str]:
        """Release all tracked held keys (safe to call during emergency stop)."""
        with self._lock:
            keys = list(self._held_keys.items())
            self._held_keys.clear()
            for t in self._held_timers.values():
                t.cancel()
            self._held_timers.clear()
        released: list[str] = []
        for name, vk in reversed(keys):
            try:
                self._send_vk(vk, name, key_up=True)
                released.append(name)
            except Exception as exc:
                self._logger.warning("Failed releasing key %s: %s", name, exc)
        return released

    def _precheck(self, expected_hwnd: int | None = None) -> None:
        self._permissions.assert_input_allowed()
        ok, reason = is_interactive_desktop_available()
        if not ok:
            raise RuntimeError(f"Interactive desktop unavailable: {reason}")
        ensure_thread_input_desktop()
        if expected_hwnd is not None:
            if isinstance(expected_hwnd, bool) or not isinstance(expected_hwnd, int) or expected_hwnd <= 0:
                raise KeyboardValidationError("expected_hwnd must be a positive integer window handle.")
            current_hwnd = self.get_foreground_hwnd()
            if current_hwnd != expected_hwnd:
                raise FocusLostError(
                    f"Foreground window mismatch: expected hwnd={expected_hwnd}, got hwnd={current_hwnd}."
                )

    @staticmethod
    def resolve_key(key: Any) -> tuple[str, int]:
        if not isinstance(key, str) or not key.strip():
            raise KeyboardValidationError("Key must be a non-empty string.")
        norm = key.strip().lower()
        if norm not in VK_MAP:
            raise KeyboardValidationError(f"Unsupported or disallowed key: {key!r}")
        return norm, VK_MAP[norm]

    @staticmethod
    def _send_input_events(events: list[INPUT], release_dangling_up: bool = False) -> int:
        if not events:
            return 0
        if sys.platform != "win32":
            return len(events)
        count = len(events)
        arr = (INPUT * count)(*events)
        ctypes.windll.kernel32.SetLastError(0)
        inserted = int(ctypes.windll.user32.SendInput(count, arr, ctypes.sizeof(INPUT)))
        if inserted != count:
            err = int(ctypes.windll.kernel32.GetLastError())
            # If a paired [down, up, ...] batch stopped on an odd count, emit the paired key-up
            # for the last accepted key-down so Windows never auto-repeats a stuck key.
            if release_dangling_up and 0 < inserted < count and (inserted % 2 == 1):
                try:
                    up_arr = (INPUT * 1)(events[inserted])
                    ctypes.windll.user32.SendInput(1, up_arr, ctypes.sizeof(INPUT))
                except Exception:
                    pass
            raise KeyboardInjectionError(
                f"SendInput accepted {inserted} of {count} events (win32_error={err}).",
                accepted_events=inserted,
                expected_events=count,
                win32_error=err,
            )
        return inserted

    @staticmethod
    def _build_vk_event(vk: int, key_name: str, key_up: bool = False) -> INPUT:
        flags = KEYEVENTF_KEYUP if key_up else 0
        if key_name in EXTENDED_KEYS:
            flags |= KEYEVENTF_EXTENDEDKEY
        return INPUT(
            type=INPUT_KEYBOARD,
            union=_INPUT_UNION(ki=KEYBDINPUT(wVk=vk, wScan=0, dwFlags=flags, time=0, dwExtraInfo=0)),
        )

    @staticmethod
    def _build_unicode_events(ch: str) -> list[INPUT]:
        raw_utf16 = ch.encode("utf-16-le")
        code_units = [int.from_bytes(raw_utf16[i : i + 2], "little") for i in range(0, len(raw_utf16), 2)]
        events: list[INPUT] = []
        for unit in code_units:
            events.append(
                INPUT(
                    type=INPUT_KEYBOARD,
                    union=_INPUT_UNION(ki=KEYBDINPUT(wVk=0, wScan=unit, dwFlags=KEYEVENTF_UNICODE, time=0, dwExtraInfo=0)),
                )
            )
            events.append(
                INPUT(
                    type=INPUT_KEYBOARD,
                    union=_INPUT_UNION(
                        ki=KEYBDINPUT(wVk=0, wScan=unit, dwFlags=KEYEVENTF_UNICODE | KEYEVENTF_KEYUP, time=0, dwExtraInfo=0)
                    ),
                )
            )
        return events

    @classmethod
    def _build_char_events(cls, ch: str) -> list[INPUT]:
        if ch == " ":
            return [
                cls._build_vk_event(VK_MAP["space"], "space", key_up=False),
                cls._build_vk_event(VK_MAP["space"], "space", key_up=True),
            ]
        if ch == "\n":
            return [
                cls._build_vk_event(VK_MAP["enter"], "enter", key_up=False),
                cls._build_vk_event(VK_MAP["enter"], "enter", key_up=True),
            ]
        if ch == "\t":
            return [
                cls._build_vk_event(VK_MAP["tab"], "tab", key_up=False),
                cls._build_vk_event(VK_MAP["tab"], "tab", key_up=True),
            ]
        return cls._build_unicode_events(ch)

    @classmethod
    def _send_vk(cls, vk: int, key_name: str, key_up: bool = False) -> int:
        if sys.platform != "win32":
            return 1
        return cls._send_input_events([cls._build_vk_event(vk, key_name, key_up=key_up)])

    @classmethod
    def _send_unicode_char(cls, ch: str) -> int:
        events = cls._build_unicode_events(ch)
        if sys.platform != "win32":
            return len(events)
        return cls._send_input_events(events, release_dangling_up=True)

    def press_key(self, key: str, hold: bool = False, expected_hwnd: int | None = None) -> dict[str, Any]:
        """Press a single key (or hold it down if hold=True)."""
        with self._lock:
            self._precheck(expected_hwnd)
            name, vk = self.resolve_key(key)
            self._held_keys[name] = vk
            accepted = 0
            expected = 1 if hold else 2
            if hold:
                try:
                    ret = self._send_vk(vk, name, key_up=False)
                    accepted += 1 if ret is None else int(ret)
                    self._schedule_hold_timer_locked(name)
                except Exception:
                    self._cancel_hold_timer_locked(name)
                    self._held_keys.pop(name, None)
                    raise
            else:
                try:
                    ret = self._send_vk(vk, name, key_up=False)
                    accepted += 1 if ret is None else int(ret)
                finally:
                    try:
                        ret_up = self._send_vk(vk, name, key_up=True)
                        accepted += 1 if ret_up is None else int(ret_up)
                    finally:
                        self._cancel_hold_timer_locked(name)
                        self._held_keys.pop(name, None)
            return {"key": name, "hold": hold, "accepted_events": accepted, "expected_events": expected}

    def release_key(self, key: str, expected_hwnd: int | None = None) -> dict[str, Any]:
        """Release a previously held key."""
        with self._lock:
            self._precheck(expected_hwnd)
            name, vk = self.resolve_key(key)
            try:
                ret = self._send_vk(vk, name, key_up=True)
                accepted = 1 if ret is None else int(ret)
            finally:
                self._cancel_hold_timer_locked(name)
                self._held_keys.pop(name, None)
            return {"key": name, "released": True, "accepted_events": accepted, "expected_events": 1}

    def shortcut(self, keys: list[str], expected_hwnd: int | None = None) -> dict[str, Any]:
        """Execute a key combination such as ['ctrl', 's'] or ['ctrl', 'shift', 'p']."""
        with self._lock:
            self._precheck(expected_hwnd)
            if not isinstance(keys, list) or not (1 <= len(keys) <= 5):
                raise KeyboardValidationError("keys must be a list of 1 to 5 key names.")
            resolved = [self.resolve_key(k) for k in keys]
            pressed: list[tuple[str, int]] = []
            accepted = 0
            expected = len(resolved) * 2
            try:
                for name, vk in resolved:
                    self._precheck(expected_hwnd)
                    ret = self._send_vk(vk, name, key_up=False)
                    accepted += 1 if ret is None else int(ret)
                    self._held_keys[name] = vk
                    pressed.append((name, vk))
                    time.sleep(0.01)
            finally:
                for name, vk in reversed(pressed):
                    try:
                        ret_up = self._send_vk(vk, name, key_up=True)
                        accepted += 1 if ret_up is None else int(ret_up)
                    except Exception as exc:
                        self._logger.warning("Failed releasing shortcut key %s: %s", name, exc)
                    finally:
                        self._held_keys.pop(name, None)
                    time.sleep(0.01)
            return {"keys": [name for name, _ in resolved], "accepted_events": accepted, "expected_events": expected}

    def type_text(
        self,
        text: str,
        interval_sec: float = 0.0,
        expected_hwnd: int | None = None,
    ) -> dict[str, Any]:
        """Type plain text using serialized, paired Unicode SendInput events."""
        if not isinstance(text, str):
            raise KeyboardValidationError("text must be a string.")
        if len(text) > 2000:
            raise KeyboardValidationError("text length exceeds 2000 characters per request.")
        if isinstance(interval_sec, bool) or not isinstance(interval_sec, (int, float)) or not (0.0 <= interval_sec <= 0.5):
            raise KeyboardValidationError("interval_sec must be between 0.0 and 0.5.")

        with self._lock:
            self._precheck(expected_hwnd)
            if not text:
                return {"length": 0, "accepted_events": 0, "expected_events": 0}

            if interval_sec == 0.0:
                accepted = 0
                expected = 0
                for start_idx in range(0, len(text), MAX_SENDINPUT_CHARS_PER_BATCH):
                    chunk = text[start_idx : start_idx + MAX_SENDINPUT_CHARS_PER_BATCH]
                    self._precheck(expected_hwnd)
                    events: list[INPUT] = []
                    for ch in chunk:
                        events.extend(self._build_char_events(ch))
                    expected += len(events)
                    accepted += self._send_input_events(events, release_dangling_up=True)
                    if start_idx + MAX_SENDINPUT_CHARS_PER_BATCH < len(text):
                        time.sleep(DEFAULT_BATCH_PACING_SEC)
                return {"length": len(text), "accepted_events": accepted, "expected_events": expected}

            accepted = 0
            expected = 0
            for ch in text:
                self._precheck(expected_hwnd)
                ch_events = self._build_char_events(ch)
                expected += len(ch_events)
                accepted += self._send_input_events(ch_events, release_dangling_up=True)
                time.sleep(interval_sec)
            return {"length": len(text), "accepted_events": accepted, "expected_events": expected}
