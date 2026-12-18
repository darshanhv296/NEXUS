"""Part 2D regression tests for PC Agent KeyboardEngine reliability."""

from __future__ import annotations

import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import pytest

from agent import Remote296Agent
from config import AgentConfig
from core.permissions import FocusLostError
from engines.keyboard_engine import (
    KEYEVENTF_KEYUP,
    KEYEVENTF_UNICODE,
    MAX_SENDINPUT_CHARS_PER_BATCH,
    VK_MAP,
    KeyboardEngine,
    KeyboardInjectionError,
)


def _decode_events(batches: list[list[tuple[int, int, int]]]) -> list[tuple[str, int | str]]:
    """Decode recorded (wVk, wScan, dwFlags) batches into ordered ('down'/'up', char_or_vk) events."""
    out: list[tuple[str, int | str]] = []
    for batch in batches:
        for wvk, wscan, flags in batch:
            is_up = bool(flags & KEYEVENTF_KEYUP)
            kind = "up" if is_up else "down"
            if flags & KEYEVENTF_UNICODE:
                out.append((kind, chr(wscan)))
            else:
                out.append((kind, wvk))
    return out


def _reconstruct_typed_text(batches: list[list[tuple[int, int, int]]]) -> str:
    """Reconstruct exact typed string from paired SendInput batches."""
    flat = [ev for b in batches for ev in b]
    assert len(flat) % 2 == 0
    chars: list[str] = []
    utf16_buf: list[int] = []

    def _flush_utf16() -> None:
        if utf16_buf:
            raw = b"".join(u.to_bytes(2, "little") for u in utf16_buf)
            chars.append(raw.decode("utf-16-le"))
            utf16_buf.clear()

    for i in range(0, len(flat), 2):
        vk_d, scan_d, flags_d = flat[i]
        vk_u, scan_u, flags_u = flat[i + 1]
        assert (flags_d & KEYEVENTF_KEYUP) == 0
        assert (flags_u & KEYEVENTF_KEYUP) != 0
        assert vk_d == vk_u and scan_d == scan_u
        if flags_d & KEYEVENTF_UNICODE:
            utf16_buf.append(scan_d)
        else:
            _flush_utf16()
            if vk_d == VK_MAP["space"]:
                chars.append(" ")
            elif vk_d == VK_MAP["enter"]:
                chars.append("\n")
            elif vk_d == VK_MAP["tab"]:
                chars.append("\t")
            else:
                raise AssertionError(f"Unexpected VK in type_text: {vk_d}")
    _flush_utf16()
    return "".join(chars)


@pytest.mark.parametrize(
    "text",
    [
        "hello world",
        "hello  world",
        "hello123Hello uuuuuuuuuuuuuuu1234",
        "one two three four five",
        "ABC 123 xyz",
        "hello-world_test@example.com",
        "café 🚀 naive\tline1\nline2",
        "a" * 500,
        ("hello world " * 84)[:1000],
        ("NEXUS296 café " * 150)[:2000],
    ],
)
def test_kbd_space_unicode_and_long_text_batched_order(agent_instance: Remote296Agent, text: str) -> None:
    batches: list[list[tuple[int, int, int]]] = []

    def _fake_send_input(count: int, arr, _cbsize: int) -> int:
        assert count <= MAX_SENDINPUT_CHARS_PER_BATCH * 4
        batches.append([(int(arr[i].union.ki.wVk), int(arr[i].union.ki.wScan), int(arr[i].union.ki.dwFlags)) for i in range(count)])
        return count

    with (
        patch("engines.keyboard_engine.is_interactive_desktop_available", return_value=(True, "ok")),
        patch("engines.keyboard_engine.ensure_thread_input_desktop"),
        patch("engines.keyboard_engine.ctypes.windll.user32.SendInput", side_effect=_fake_send_input),
    ):
        res = agent_instance.keyboard.type_text(text, interval_sec=0.0)

    assert res["length"] == len(text)
    assert res["accepted_events"] == res["expected_events"]
    assert _reconstruct_typed_text(batches) == text

    # Verify U+0020 specifically uses VK_SPACE (0x20) rather than KEYEVENTF_UNICODE
    if " " in text:
        space_downs = [ev for b in batches for ev in b if ev[0] == VK_MAP["space"] and (ev[2] & KEYEVENTF_KEYUP) == 0]
        assert len(space_downs) == text.count(" ")


def test_kbd_partial_and_zero_sendinput_failures(agent_instance: Remote296Agent) -> None:
    # Zero acceptance
    with (
        patch("engines.keyboard_engine.is_interactive_desktop_available", return_value=(True, "ok")),
        patch("engines.keyboard_engine.ensure_thread_input_desktop"),
        patch("engines.keyboard_engine.ctypes.windll.user32.SendInput", return_value=0),
    ):
        with pytest.raises(KeyboardInjectionError) as exc_info:
            agent_instance.keyboard.type_text("abc")
        assert exc_info.value.accepted_events == 0

    # Partial acceptance (odd count -> emits dangling key-up)
    calls: list[int] = []

    def _partial(count: int, _arr, _cbsize: int) -> int:
        calls.append(count)
        return 3 if count > 1 else 1

    with (
        patch("engines.keyboard_engine.is_interactive_desktop_available", return_value=(True, "ok")),
        patch("engines.keyboard_engine.ensure_thread_input_desktop"),
        patch("engines.keyboard_engine.ctypes.windll.user32.SendInput", side_effect=_partial),
    ):
        with pytest.raises(KeyboardInjectionError) as exc_info:
            agent_instance.keyboard.type_text("abcd")
        assert exc_info.value.accepted_events == 3
        assert calls == [8, 1]


def test_kbd_interrupted_focus_loss_and_held_key_safety(agent_instance: Remote296Agent) -> None:
    # Interrupted mid-batch when foreground HWND changes between chunks
    hwnds = iter([100, 100, 999])
    with (
        patch("engines.keyboard_engine.is_interactive_desktop_available", return_value=(True, "ok")),
        patch("engines.keyboard_engine.ensure_thread_input_desktop"),
        patch.object(agent_instance.keyboard, "get_foreground_hwnd", side_effect=lambda: next(hwnds, 999)),
        patch("engines.keyboard_engine.ctypes.windll.user32.SendInput", side_effect=lambda c, _a, _s: c),
    ):
        with pytest.raises(FocusLostError):
            agent_instance.keyboard.type_text("a" * (MAX_SENDINPUT_CHARS_PER_BATCH + 2), expected_hwnd=100)

    # Hold-duration safety timer auto-releases forgotten held key
    kbd = KeyboardEngine(agent_instance.permissions, max_hold_sec=0.15)
    sent: list[tuple[int, int]] = []
    with (
        patch("engines.keyboard_engine.is_interactive_desktop_available", return_value=(True, "ok")),
        patch("engines.keyboard_engine.ensure_thread_input_desktop"),
        patch.object(kbd, "_send_vk", side_effect=lambda vk, _n, key_up=False: sent.append((vk, int(key_up))) or 1),
    ):
        kbd.press_key("u", hold=True)
        assert "u" in kbd._held_keys
        time.sleep(0.3)
    assert "u" not in kbd._held_keys
    assert sent == [(VK_MAP["u"], 0), (VK_MAP["u"], 1)]


def test_kbd_concurrent_requests_never_interleave(agent_instance: Remote296Agent) -> None:
    batches: list[list[tuple[int, int, int]]] = []

    def _capture(count: int, arr, _cbsize: int) -> int:
        batches.append([(int(arr[i].union.ki.wVk), int(arr[i].union.ki.wScan), int(arr[i].union.ki.dwFlags)) for i in range(count)])
        return count

    with (
        patch("engines.keyboard_engine.is_interactive_desktop_available", return_value=(True, "ok")),
        patch("engines.keyboard_engine.ensure_thread_input_desktop"),
        patch("engines.keyboard_engine.ctypes.windll.user32.SendInput", side_effect=_capture),
    ):
        with ThreadPoolExecutor(max_workers=4) as pool:
            f1 = pool.submit(agent_instance.keyboard.type_text, "AAAA " * 4)
            f2 = pool.submit(agent_instance.keyboard.type_text, "BBBB " * 4)
            assert f1.result()["accepted_events"] == 40
            assert f2.result()["accepted_events"] == 40

    full = _reconstruct_typed_text(batches)
    assert full in ("AAAA " * 4 + "BBBB " * 4, "BBBB " * 4 + "AAAA " * 4)
