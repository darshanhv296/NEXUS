"""Mocked automated tests for MouseEngine and KeyboardEngine (V1.1).

Physical OS input is mocked so unattended pytest runs never move the cursor
or type into the real desktop.
"""

from __future__ import annotations

import uuid
from unittest.mock import patch

import pytest

from agent import Remote296Agent
from core.permissions import FocusLostError, PermissionDeniedError


def test_mouse_coordinate_boundaries_and_button_validation(agent_instance: Remote296Agent) -> None:
    with (
        patch.object(agent_instance.mouse, "get_screen_size", return_value=(1920, 1080)),
        patch.object(agent_instance.mouse, "_send_button_event"),
        patch("engines.mouse_engine.ctypes.windll.user32.SetCursorPos", return_value=1),
    ):
        # Valid boundaries
        assert agent_instance.mouse.validate_coordinates(0, 0) == (0, 0)
        assert agent_instance.mouse.validate_coordinates(1919, 1079) == (1919, 1079)

        # Out of bounds & malformed
        for bad_x, bad_y in [(-1, 0), (0, -1), (1920, 0), (0, 1080), (True, 10), ("10", 10)]:
            resp = agent_instance.adapter.handle_request(
                {"request_id": uuid.uuid4().hex, "operation": "mouse.move", "payload": {"x": bad_x, "y": bad_y}}
            )
            assert not resp.ok

        # Invalid button
        r_btn = agent_instance.adapter.handle_request(
            {
                "request_id": uuid.uuid4().hex,
                "operation": "mouse.click",
                "payload": {"x": 100, "y": 100, "button": "side_button"},
            }
        )
        assert not r_btn.ok
        assert r_btn.error["code"] == "MouseValidationError"

        # Invalid scroll types
        r_scroll = agent_instance.adapter.handle_request(
            {"request_id": uuid.uuid4().hex, "operation": "mouse.scroll", "payload": {"delta_y": True}}
        )
        assert not r_scroll.ok
        assert r_scroll.error["code"] == "MouseValidationError"


def test_mouse_drag_releases_button_on_exception(agent_instance: Remote296Agent) -> None:
    sent_flags: list[int] = []

    def fake_send(flag: int) -> None:
        sent_flags.append(flag)

    with (
        patch.object(agent_instance.mouse, "get_screen_size", return_value=(1920, 1080)),
        patch.object(agent_instance.mouse, "_send_button_event", side_effect=fake_send),
        patch("engines.mouse_engine.ctypes.windll.user32.SetCursorPos", side_effect=[1, RuntimeError("move failed")]),
    ):
        with pytest.raises(RuntimeError, match="move failed"):
            agent_instance.mouse.drag(10, 10, 100, 100, steps=2, duration_sec=0.0)

    # LEFTDOWN (0x0002) followed by LEFTUP (0x0004) in finally
    assert sent_flags == [0x0002, 0x0004]
    assert len(agent_instance.mouse._held_buttons) == 0


def test_keyboard_validation_and_safe_release_on_exception(agent_instance: Remote296Agent) -> None:
    # Malformed shortcuts rejected
    for bad_keys in [[], ["ctrl", "a", "b", "c", "d", "e"], "ctrl+a", ["ctrl", "nonexistent_key"]]:
        resp = agent_instance.adapter.handle_request(
            {"request_id": uuid.uuid4().hex, "operation": "keyboard.shortcut", "payload": {"keys": bad_keys}}
        )
        assert not resp.ok
        assert resp.error["code"] == "KeyboardValidationError"

    # Exception mid-shortcut must still release all already-pressed modifier keys
    events: list[tuple[str, bool]] = []

    def fake_send_vk(vk: int, name: str, key_up: bool = False) -> None:
        events.append((name, key_up))
        if name == "c" and not key_up:
            raise RuntimeError("SendInput failure")

    with patch.object(agent_instance.keyboard, "_send_vk", side_effect=fake_send_vk):
        with pytest.raises(RuntimeError, match="SendInput failure"):
            agent_instance.keyboard.shortcut(["ctrl", "shift", "c"])

    # ctrl down, shift down, c down (raises) -> shift up, ctrl up
    assert ("ctrl", False) in events
    assert ("shift", False) in events
    assert ("shift", True) in events
    assert ("ctrl", True) in events
    assert len(agent_instance.keyboard._held_keys) == 0


def test_emergency_stop_releases_held_keys_and_buttons(agent_instance: Remote296Agent) -> None:
    released_keys: list[tuple[str, bool]] = []
    released_buttons: list[int] = []

    with (
        patch.object(agent_instance.keyboard, "_send_vk", side_effect=lambda _vk, n, key_up=False: released_keys.append((n, key_up))),
        patch.object(agent_instance.mouse, "_send_button_event", side_effect=lambda f: released_buttons.append(f)),
    ):
        agent_instance.keyboard.press_key("ctrl", hold=True)
        agent_instance.mouse.press("left")
        assert "ctrl" in agent_instance.keyboard._held_keys
        assert "left" in agent_instance.mouse._held_buttons

        resp = agent_instance.adapter.handle_request(
            {"request_id": uuid.uuid4().hex, "operation": "security.emergency_stop", "payload": {}}
        )
        assert resp.ok
        assert ("ctrl", True) in released_keys
        assert 0x0004 in released_buttons  # MOUSEEVENTF_LEFTUP
        assert len(agent_instance.keyboard._held_keys) == 0
        assert len(agent_instance.mouse._held_buttons) == 0

        # Subsequent input immediately blocked
        with pytest.raises(PermissionDeniedError):
            agent_instance.keyboard.type_text("blocked")


def test_foreground_focus_loss_blocks_input(agent_instance: Remote296Agent) -> None:
    with (
        patch.object(agent_instance.mouse, "get_foreground_hwnd", return_value=99999),
        patch.object(agent_instance.keyboard, "get_foreground_hwnd", return_value=99999),
    ):
        r_mouse = agent_instance.adapter.handle_request(
            {
                "request_id": uuid.uuid4().hex,
                "operation": "mouse.click",
                "payload": {"x": 100, "y": 100, "expected_hwnd": 12345},
            }
        )
        assert not r_mouse.ok
        assert r_mouse.error["code"] == "FocusLostError"

        r_kbd = agent_instance.adapter.handle_request(
            {
                "request_id": uuid.uuid4().hex,
                "operation": "keyboard.type",
                "payload": {"text": "hello", "expected_hwnd": 12345},
            }
        )
        assert not r_kbd.ok
        assert r_kbd.error["code"] == "FocusLostError"


def test_mouse_move_relative_click_drag_and_sendinput_fallback_mocked(agent_instance: Remote296Agent) -> None:
    """Mocked Windows API tests for absolute/relative move, click, drag, and SendInput fallback."""
    sent_flags: list[int] = []
    with (
        patch("engines.mouse_engine.is_interactive_desktop_available", return_value=(True, "available")),
        patch.object(agent_instance.mouse, "_ensure_input_desktop", return_value=True) as mock_desk,
        patch.object(agent_instance.mouse, "get_virtual_screen_bounds", return_value=(0, 0, 1920, 1080)),
        patch.object(agent_instance.mouse, "get_monitors", return_value=[{"screen_id": 0, "left": 0, "top": 0, "width": 1920, "height": 1080, "primary": True}]),
        patch.object(agent_instance.mouse, "get_cursor_pos", return_value=(500, 400)),
        patch.object(agent_instance.mouse, "_send_button_event", side_effect=lambda f: sent_flags.append(f)),
        patch("engines.mouse_engine.ctypes.windll.user32.SetCursorPos", return_value=1),
    ):
        # Absolute pixel move (REMOTE296 v2.0 strict_protocol=True)
        r_abs = agent_instance.adapter.handle_request(
            {
                "protocol": "REMOTE296",
                "version": "2.0",
                "request_id": uuid.uuid4().hex,
                "action": "mouse.move",
                "payload": {"x": 654, "y": 231, "screen_id": 0},
            },
            strict_protocol=True,
        )
        assert r_abs.ok and r_abs.data == {"x": 654, "y": 231}

        # Relative move
        r_rel = agent_instance.adapter.handle_request(
            {
                "protocol": "REMOTE296",
                "version": "2.0",
                "request_id": uuid.uuid4().hex,
                "action": "mouse.move_relative",
                "payload": {"dx": 11, "dy": -15},
            },
            strict_protocol=True,
        )
        assert r_rel.ok and r_rel.data == {"x": 511, "y": 385, "dx": 11, "dy": -15}

        # Click & Drag
        r_click = agent_instance.adapter.handle_request(
            {
                "protocol": "REMOTE296",
                "version": "2.0",
                "request_id": uuid.uuid4().hex,
                "action": "mouse.click",
                "payload": {"button": "left", "x": 100, "y": 100},
            },
            strict_protocol=True,
        )
        assert r_click.ok and r_click.data["clicks"] == 1

        r_drag = agent_instance.adapter.handle_request(
            {
                "protocol": "REMOTE296",
                "version": "2.0",
                "request_id": uuid.uuid4().hex,
                "action": "mouse.drag",
                "payload": {"start_x": 10, "start_y": 10, "end_x": 50, "end_y": 50, "steps": 2, "duration_sec": 0.0},
            },
            strict_protocol=True,
        )
        assert r_drag.ok and r_drag.data == {"start": [10, 10], "end": [50, 50], "button": "left"}
        assert mock_desk.called
        assert sent_flags == [0x0002, 0x0004, 0x0002, 0x0004]

    # SendInput fallback succeeds when SetCursorPos returns 0
    with (
        patch("engines.mouse_engine.is_interactive_desktop_available", return_value=(True, "available")),
        patch.object(agent_instance.mouse, "_ensure_input_desktop", return_value=True),
        patch.object(agent_instance.mouse, "get_virtual_screen_bounds", return_value=(0, 0, 1920, 1080)),
        patch.object(agent_instance.mouse, "get_cursor_pos", return_value=(300, 200)),
        patch("engines.mouse_engine.ctypes.windll.user32.SetCursorPos", return_value=0),
        patch("engines.mouse_engine.ctypes.windll.user32.SendInput", return_value=1) as mock_send_input,
    ):
        r_fb_abs = agent_instance.adapter.handle_request(
            {
                "protocol": "REMOTE296",
                "version": "2.0",
                "request_id": uuid.uuid4().hex,
                "action": "mouse.move",
                "payload": {"x": 400, "y": 300},
            },
            strict_protocol=True,
        )
        assert r_fb_abs.ok and r_fb_abs.data == {"x": 400, "y": 300}

        r_fb_rel = agent_instance.adapter.handle_request(
            {
                "protocol": "REMOTE296",
                "version": "2.0",
                "request_id": uuid.uuid4().hex,
                "action": "mouse.move_relative",
                "payload": {"dx": 15, "dy": 0},
            },
            strict_protocol=True,
        )
        assert r_fb_rel.ok
        assert mock_send_input.call_count == 2


def test_mouse_move_returns_structured_error_when_setcursorpos_and_sendinput_fail(
    agent_instance: Remote296Agent,
) -> None:
    """Mocked Windows API failure must return structured InternalError AgentResponse, never fake success."""
    with (
        patch("engines.mouse_engine.is_interactive_desktop_available", return_value=(True, "available")),
        patch.object(agent_instance.mouse, "_ensure_input_desktop", return_value=False),
        patch.object(agent_instance.mouse, "get_virtual_screen_bounds", return_value=(0, 0, 1920, 1080)),
        patch.object(agent_instance.mouse, "get_cursor_pos", return_value=(0, 0)),
        patch("engines.mouse_engine.ctypes.windll.user32.SetCursorPos", return_value=0),
        patch("engines.mouse_engine.ctypes.windll.user32.SendInput", return_value=0),
    ):
        r_err = agent_instance.adapter.handle_request(
            {
                "protocol": "REMOTE296",
                "version": "2.0",
                "request_id": uuid.uuid4().hex,
                "action": "mouse.move_relative",
                "payload": {"dx": 11, "dy": 0},
            },
            strict_protocol=True,
        )
        assert not r_err.ok
        assert r_err.error["code"] == "InternalError"
        assert "SetCursorPos failed" in r_err.error["message"]
        assert "SendInput fallback failed" in r_err.error["message"]


def test_real_windows_worker_thread_zero_delta_move(agent_instance: Remote296Agent) -> None:
    """Real Windows desktop test (zero-delta move in asyncio.to_thread) verifying SetThreadDesktop binding."""
    import asyncio
    from core.lifecycle import is_interactive_desktop_available

    ok, _reason = is_interactive_desktop_available()
    if not ok:
        pytest.skip("Interactive Windows desktop unavailable in current session.")

    res = asyncio.run(
        asyncio.to_thread(
            agent_instance.adapter.handle_request,
            {
                "protocol": "REMOTE296",
                "version": "2.0",
                "request_id": uuid.uuid4().hex,
                "action": "mouse.move_relative",
                "payload": {"dx": 0, "dy": 0},
            },
            True,
        )
    )
    assert res.ok
    assert res.data["dx"] == 0 and res.data["dy"] == 0


def test_mouse_click_and_double_click_without_coordinates_use_current_cursor(
    agent_instance: Remote296Agent,
) -> None:
    """Omitting coordinates clicks/double-clicks at current cursor without moving."""
    sent_flags: list[int] = []
    with (
        patch("engines.mouse_engine.is_interactive_desktop_available", return_value=(True, "available")),
        patch.object(agent_instance.mouse, "_ensure_input_desktop", return_value=False),
        patch.object(agent_instance.mouse, "get_cursor_pos", return_value=(420, 310)),
        patch.object(agent_instance.mouse, "_send_button_event", side_effect=sent_flags.append),
        patch.object(agent_instance.mouse, "move") as mock_move,
    ):
        r_click = agent_instance.adapter.handle_request(
            {
                "protocol": "REMOTE296",
                "version": "2.0",
                "request_id": uuid.uuid4().hex,
                "action": "mouse.click",
                "payload": {"button": "left", "screen_id": 0},
            },
            strict_protocol=True,
        )
        assert r_click.ok, r_click.error
        assert r_click.data == {"x": 420, "y": 310, "button": "left", "clicks": 1}

        r_dbl = agent_instance.adapter.handle_request(
            {
                "protocol": "REMOTE296",
                "version": "2.0",
                "request_id": uuid.uuid4().hex,
                "action": "mouse.double_click",
                "payload": {"button": "right", "screen_id": 0},
            },
            strict_protocol=True,
        )
        assert r_dbl.ok, r_dbl.error
        assert r_dbl.data == {"x": 420, "y": 310, "button": "right", "clicks": 2}
        mock_move.assert_not_called()

    # Left down/up + 2x Right down/up
    assert sent_flags == [0x0002, 0x0004, 0x0008, 0x0010, 0x0008, 0x0010]


def test_mouse_click_partial_coordinates_rejected_and_absolute_preserved(
    agent_instance: Remote296Agent,
) -> None:
    """Partial coordinates must fail validation; full coordinates must move then click."""
    with (
        patch("engines.mouse_engine.is_interactive_desktop_available", return_value=(True, "available")),
        patch.object(agent_instance.mouse, "_ensure_input_desktop", return_value=False),
        patch.object(agent_instance.mouse, "get_virtual_screen_bounds", return_value=(0, 0, 1920, 1080)),
        patch.object(agent_instance.mouse, "get_monitors", return_value=[{"screen_id": 0, "left": 0, "top": 0, "width": 1920, "height": 1080, "primary": True}]),
        patch.object(agent_instance.mouse, "_send_button_event"),
        patch("engines.mouse_engine.ctypes.windll.user32.SetCursorPos", return_value=1) as mock_set_pos,
    ):
        for partial in [{"x": 100}, {"y": 200}, {"norm_x": 0.5}, {"norm_y": 0.5}]:
            r_bad = agent_instance.adapter.handle_request(
                {
                    "protocol": "REMOTE296",
                    "version": "2.0",
                    "request_id": uuid.uuid4().hex,
                    "action": "mouse.click",
                    "payload": {"button": "left", **partial},
                },
                strict_protocol=True,
            )
            assert not r_bad.ok
            assert r_bad.error["code"] == "MouseValidationError"

        r_abs = agent_instance.adapter.handle_request(
            {
                "protocol": "REMOTE296",
                "version": "2.0",
                "request_id": uuid.uuid4().hex,
                "action": "mouse.click",
                "payload": {"button": "left", "x": 500, "y": 300},
            },
            strict_protocol=True,
        )
        assert r_abs.ok, r_abs.error
        assert r_abs.data == {"x": 500, "y": 300, "button": "left", "clicks": 1}
        mock_set_pos.assert_called_with(500, 300)
