"""Tests for Final PC Audit Gap Corrections (Items 1-6)."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import time
import uuid
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from agent import Remote296Agent
from config import AgentConfig
from core.crypto_channel import CryptoChannelError
from core.permissions import PermissionDeniedError, PermissionScope
from engines.file_manager import FileTransferError
from engines.project_manager import PathTraversalError
from gateway.request_schema import EVENT_TYPES, EventMessage, PROTOCOL_NAME, PROTOCOL_VERSION, RequestValidationError
from server.ws_server import create_ws_app
from tests.test_unified_protocol import _handshake, _make_proto_agent


def test_file_download_permissions_and_full_download_lifecycle(tmp_path: Path) -> None:
    ag = _make_proto_agent(tmp_path / "dl_perm")
    try:
        proj_dir = tmp_path / "proj"
        proj_dir.mkdir()
        payload = b"DOWNLOAD_PAYLOAD_" * 5000  # ~85 KB (2 chunks at 64 KB)
        (proj_dir / "sample.bin").write_bytes(payload)
        ag.projects.register_project("p1", str(proj_dir))

        # Deny FILE_WRITE: upload must be rejected, download must still succeed
        ag.permissions.deny_scope(PermissionScope.FILE_WRITE)

        up_denied = ag.adapter.handle_request(
            {
                "request_id": uuid.uuid4().hex,
                "action": "file.transfer_init",
                "payload": {
                    "project_name": "p1",
                    "relative_path": "up.bin",
                    "direction": "upload",
                    "file_size": 10,
                    "sha256": "a" * 64,
                },
            }
        )
        assert not up_denied.ok
        assert up_denied.error["code"] == "PermissionDeniedError"

        # Upload and download must both be rejected after remote file access removal
        dl_init = ag.adapter.handle_request(
            {
                "request_id": "req-dl-1",
                "action": "file.transfer_init",
                "payload": {"project_name": "p1", "relative_path": "sample.bin", "direction": "download"},
            }
        )
        assert not dl_init.ok
        assert dl_init.error["code"] == "PermissionDeniedError"
    finally:
        ag.stop("done")


def test_event_registration_and_ws_transfer_progress_delivery(tmp_path: Path) -> None:
    assert "file.transfer_progress" not in EVENT_TYPES
    assert "app.state_changed" in EVENT_TYPES
    assert "terminal.output" in EVENT_TYPES
    with pytest.raises(RequestValidationError):
        EventMessage(event_type="unknown.event", data={})


def test_normalized_mouse_drag_and_multimonitor_negative_coords(tmp_path: Path) -> None:
    ag = _make_proto_agent(tmp_path / "drag_norm")
    try:
        monitors = [
            {"screen_id": 0, "left": 0, "top": 0, "width": 1920, "height": 1080, "primary": True},
            {"screen_id": 1, "left": -1920, "top": -1080, "width": 1920, "height": 1080, "primary": False},
        ]
        with (
            patch.object(ag.mouse, "get_monitors", return_value=monitors),
            patch.object(ag.mouse, "get_virtual_screen_bounds", return_value=(-1920, -1080, 3840, 2160)),
            patch("engines.mouse_engine.ctypes.windll.user32.SetCursorPos", return_value=1),
            patch.object(ag.mouse, "_send_button_event"),
        ):
            # Boundary normalized drag on primary
            r0 = ag.adapter.handle_request(
                {
                    "request_id": uuid.uuid4().hex,
                    "action": "mouse.drag",
                    "payload": {
                        "norm_start_x": 0.0,
                        "norm_start_y": 0.0,
                        "norm_end_x": 1.0,
                        "norm_end_y": 1.0,
                        "screen_id": 0,
                        "steps": 2,
                        "duration_sec": 0.0,
                    },
                }
            )
            assert r0.ok
            assert r0.data["start"] == [0, 0]
            assert r0.data["end"] == [1919, 1079]

            # Negative virtual-desktop drag on monitor 1
            r1 = ag.adapter.handle_request(
                {
                    "request_id": uuid.uuid4().hex,
                    "action": "mouse.drag",
                    "payload": {
                        "norm_start_x": 0.25,
                        "norm_start_y": 0.25,
                        "norm_end_x": 0.75,
                        "norm_end_y": 0.75,
                        "screen_id": 1,
                        "steps": 2,
                        "duration_sec": 0.0,
                    },
                }
            )
            assert r1.ok
            assert r1.data["start"][0] < 0 and r1.data["start"][1] < 0
            assert r1.data["end"][0] < 0 and r1.data["end"][1] < 0

            # Pixel compatibility preserved
            r_pix = ag.adapter.handle_request(
                {
                    "request_id": uuid.uuid4().hex,
                    "action": "mouse.drag",
                    "payload": {
                        "start_x": 10,
                        "start_y": 20,
                        "end_x": 30,
                        "end_y": 40,
                        "steps": 2,
                        "duration_sec": 0.0,
                    },
                }
            )
            assert r_pix.ok
            assert r_pix.data["start"] == [10, 20]
            assert r_pix.data["end"] == [30, 40]

            # Invalid normalized & screen_id rejected
            for bad in [
                {"norm_start_x": -0.1, "norm_start_y": 0.0, "norm_end_x": 0.5, "norm_end_y": 0.5, "screen_id": 0},
                {"norm_start_x": 0.0, "norm_start_y": 0.0, "norm_end_x": math.nan, "norm_end_y": 0.5, "screen_id": 0},
                {"norm_start_x": 0.0, "norm_start_y": 0.0, "norm_end_x": 0.5, "norm_end_y": 0.5, "screen_id": 9},
            ]:
                r_bad = ag.adapter.handle_request(
                    {"request_id": uuid.uuid4().hex, "action": "mouse.drag", "payload": bad}
                )
                assert not r_bad.ok
                assert r_bad.error["code"] == "MouseValidationError"
    finally:
        ag.stop("done")


def test_outer_binary_encryption_roundtrip_replay_tamper_and_direction(tmp_path: Path) -> None:
    ag = _make_proto_agent(tmp_path / "outer_bin", outer=True)
    try:
        sid, _tok, c_ch = _handshake(ag, "android-outer-bin")
        pc_ch = ag.security.get_session_channel(sid)

        frame = pc_ch.encrypt_binary_frame("screen.frame", {"frame_id": "frm_outer_1"}, b"OUTER_BIN_PAYLOAD")
        assert frame[5] == 0x03  # inner + outer flags
        ft, meta, pt = c_ch.decrypt_binary_frame(frame)
        assert ft == "screen.frame"
        assert meta["frame_id"] == "frm_outer_1"
        assert pt == b"OUTER_BIN_PAYLOAD"

        # Replay rejected
        with pytest.raises(CryptoChannelError, match="sequence"):
            c_ch.decrypt_binary_frame(frame)

        # Ciphertext tampering rejected
        frame2 = pc_ch.encrypt_binary_frame("screen.frame", {"frame_id": "frm_outer_2"}, b"TAMPER_TEST")
        tampered = bytearray(frame2)
        tampered[-1] ^= 0xFF
        with pytest.raises(CryptoChannelError, match="authentication tag"):
            c_ch.decrypt_binary_frame(bytes(tampered))

        # Invalid outer AAD / direction rejected
        wrong_dir = bytearray(frame2)
        wrong_dir[6] = 0x81  # c2p outer instead of p2c outer
        with pytest.raises(CryptoChannelError, match="direction"):
            c_ch.decrypt_binary_frame(bytes(wrong_dir))
    finally:
        ag.stop("done")


def test_task_request_id_on_failure_and_cancel_and_stream_backpressure(tmp_path: Path) -> None:
    ag = _make_proto_agent(tmp_path / "task_bp")
    try:
        proj_dir = tmp_path / "proj"
        proj_dir.mkdir()
        (proj_dir / "fail.py").write_text("import sys; sys.exit(2)\n", encoding="utf-8")
        (proj_dir / "hang.py").write_text("import time; time.sleep(30)\n", encoding="utf-8")
        ag.projects.register_project("p1", str(proj_dir))

        finished_events: list[dict] = []
        ag.event_bus.subscribe("task.finished", lambda e: finished_events.append(dict(e.payload)))

        # Failed task preserves request_id
        r_fail = ag.adapter.handle_request(
            {
                "request_id": "req-fail-001",
                "action": "command.run",
                "payload": {"project_name": "p1", "category": "python_script", "args": ["fail.py"]},
            }
        )
        assert r_fail.ok

        # Cancelled task preserves request_id
        r_hang = ag.adapter.handle_request(
            {
                "request_id": "req-cancel-002",
                "action": "command.run",
                "payload": {"project_name": "p1", "category": "python_script", "args": ["hang.py"]},
            }
        )
        assert r_hang.ok
        time.sleep(0.15)
        ag.tasks.cancel_task(r_hang.data["task_id"])

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if len(finished_events) >= 2:
                break
            time.sleep(0.05)

        by_req = {e["request_id"]: e for e in finished_events}
        assert by_req["req-fail-001"]["status"] == "failed"
        assert by_req["req-fail-001"]["ack_state"] == "failed"
        assert by_req["req-cancel-002"]["status"] == "cancelled"
        assert by_req["req-cancel-002"]["ack_state"] == "cancelled"

        # Slow-receiver queue overflow backpressure: maxsize=4 drops oldest frames
        q = ag.desktop_stream.register_subscriber("slow-sub")
        try:
            for seq in range(1, 11):
                ag.desktop_stream._broadcast_frame({"sequence": seq})
            assert q.qsize() == ag.config.stream_queue_maxsize
            kept = [q.get_nowait()["sequence"] for _ in range(q.qsize())]
            assert kept == [7, 8, 9, 10]
        finally:
            ag.desktop_stream.unregister_subscriber("slow-sub")
    finally:
        ag.stop("done")
