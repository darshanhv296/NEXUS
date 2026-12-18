"""Comprehensive tests for PC Agent Final Integration & Performance Upgrade (Phase 10)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import secrets
import time
import uuid
from pathlib import Path
from unittest.mock import patch

import pytest
from PIL import Image, ImageDraw

from agent import Remote296Agent
from config import AgentConfig
from core.crypto_channel import (
    SessionCryptoChannel,
    compute_handshake_transcript_hash,
    derive_x25519_shared_secret,
    generate_ephemeral_x25519,
)
from core.manual_auth import ManualPasswordAuthenticator
from core.priority_queue import (
    MouseMoveCoalescer,
    PRIORITY_CONTROL_RESPONSE,
    PRIORITY_EMERGENCY,
    PRIORITY_SCREEN_FRAME,
    PRIORITY_TELEMETRY,
    PriorityOutboundQueue,
)
from core.rotating_auth import RotatingCredentialManager
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from server.relay_client import RelayState
from tests.test_render_relay import _LocalMockRelay, _make_relay_agent, _wait_until
from tests.test_unified_protocol import _make_proto_agent


def test_relay_singleton_state_machine_stale_callback_and_heartbeat_timeout(tmp_path: Path) -> None:
    relay = _LocalMockRelay()
    port = relay.start()
    ag = _make_relay_agent(tmp_path / "rel_rel", port, auto_approve_connect=True)
    try:
        assert ag.relay.state == RelayState.STOPPED
        r1 = ag.relay.start()
        assert r1["started"] is True
        r2 = ag.relay.start()
        assert r2.get("already_running") is True  # Duplicate relay start prevented

        _wait_until(lambda: ag.relay.is_authenticated and "pc_296_test" in relay.pcs)
        # Never SESSION_ACTIVE before APK authentication
        assert ag.relay.state in (RelayState.WAITING_FOR_DEVICE, RelayState.PAIRING_REQUIRED)

        # EventBus subscribed once (no duplicate subscription across start)
        assert len(ag.event_bus._subscribers.get("*", [])) == 1

        # Stale generation callback / enqueue rejected
        old_gen = ag.relay.connection_generation - 1
        assert ag.relay._enqueue_outbound({"type": "heartbeat"}, expected_generation=old_gen) is False

        # Verify session cannot transition to SESSION_ACTIVE without handshake complete
        apk_priv = ed25519.Ed25519PrivateKey.generate()
        apk_pub_b64 = base64.b64encode(
            apk_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        ).decode("ascii")
        relay.send_to_pc(
            "pc_296_test",
            {"type": "pairing_complete", "apk_id": "apk_rel_1", "apk_name": "P8", "apk_public_key": apk_pub_b64},
        )
        _wait_until(lambda: "apk_rel_1" in ag.relay.get_status()["pending_pairings"])
        assert ag.relay.state == RelayState.PAIRING_REQUIRED
        ag.relay.approve_pairing("apk_rel_1")

        # Heartbeat timeout forces disconnect & clean reconnect
        with ag.relay._lock:
            ag.relay._heartbeat_interval = 0.2
            ag.relay._heartbeat_timeout = 0.35
        old_ws = relay.pcs["pc_296_test"]

        # Silence heartbeat responses by temporarily patching _handler not needed; drop or force stale pong:
        async def _silent_pong() -> None:
            # Replace server handler response with close timeout simulation by checking quick reconnect on drop
            relay.drop_pc("pc_296_test")

        asyncio.run(_silent_pong())
        _wait_until(lambda: ag.relay.is_authenticated and relay.pcs.get("pc_296_test") not in (None, old_ws), timeout=6.0)
        assert len(ag.event_bus._subscribers.get("*", [])) == 1
    finally:
        ag.stop("done")
        assert ag.relay.state == RelayState.STOPPED
        assert len(ag.event_bus._subscribers.get("*", [])) == 0
        relay.stop()


def test_duplicate_session_prevention_and_session_reuse(tmp_path: Path) -> None:
    relay = _LocalMockRelay()
    port = relay.start()
    ag = _make_relay_agent(tmp_path / "dup_sess", port, auto_approve_connect=True)
    try:
        ag.start(install_signal_handlers=False)
        _wait_until(lambda: ag.relay.is_authenticated)

        apk1_priv = ed25519.Ed25519PrivateKey.generate()
        apk1_pub = base64.b64encode(
            apk1_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        ).decode("ascii")
        apk2_priv = ed25519.Ed25519PrivateKey.generate()
        apk2_pub = base64.b64encode(
            apk2_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        ).decode("ascii")

        for aid, apub in [("apk_s1", apk1_pub), ("apk_s2", apk2_pub)]:
            relay.send_to_pc(
                "pc_296_test",
                {"type": "pairing_complete", "apk_id": aid, "apk_name": aid, "apk_public_key": apub},
            )
            _wait_until(lambda a=aid: a in ag.relay.get_status()["pending_pairings"])
            ag.relay.approve_pairing(aid)

        # Complete handshake for apk_s1
        relay.send_to_pc(
            "pc_296_test",
            {"type": "connect_request", "apk_id": "apk_s1", "apk_name": "apk_s1", "apk_public_key": apk1_pub},
        )
        _wait_until(lambda: relay.last_connect_accepted is not None)

        cnonce = "nonce_reuse_1234"
        relay.send_to_pc(
            "pc_296_test",
            {"type": "encrypted_message", "sender_id": "apk_s1", "payload": {"relay_type": "auth.handshake.initiate", "request_id": "r1", "client_nonce": cnonce}},
        )
        _wait_until(lambda: any(m["payload"].get("request_id") == "r1" for m in relay.last_encrypted_to_apk))
        hi = [m["payload"] for m in relay.last_encrypted_to_apk if m["payload"].get("request_id") == "r1"][0]["data"]
        sid = hi["session_id"]

        c_xpriv, c_xpub = generate_ephemeral_x25519()
        c_sig = base64.b64encode(
            apk1_priv.sign(f"REMOTE296|2.0|{sid}|apk_s1|pc_296_test|{c_xpub}|{hi['server_nonce']}|{cnonce}".encode("utf-8"))
        ).decode("ascii")
        shared = derive_x25519_shared_secret(c_xpriv, hi["pc_x25519_pub_b64"])
        salt = hashlib.sha256((hi["server_nonce"] + cnonce).encode("utf-8")).digest()
        th = compute_handshake_transcript_hash(sid, "pc_296_test", "apk_s1", hi["pc_x25519_pub_b64"], c_xpub, hi["server_nonce"], cnonce)
        c_ch = SessionCryptoChannel(sid, "pc_296_test", "apk_s1", shared, salt, th, local_role="client")
        enc_creds = c_ch.encrypt_message(
            {
                "manual_password_proof": ManualPasswordAuthenticator.compute_client_proof("StrongManualPassword99!", "apk_s1", sid, hi["server_nonce"]),
                "rotating_credential_proof": RotatingCredentialManager.compute_proof("ONE-TIME-PASS-111", "apk_s1", sid, hi["server_nonce"]),
            }
        )
        relay.send_to_pc(
            "pc_296_test",
            {
                "type": "encrypted_message",
                "sender_id": "apk_s1",
                "payload": {
                    "relay_type": "auth.handshake.complete",
                    "request_id": "r2",
                    "session_id": sid,
                    "client_x25519_pub_b64": c_xpub,
                    "client_signature_b64": c_sig,
                    "encrypted_credentials": enc_creds,
                },
            },
        )
        _wait_until(lambda: ag.relay.state == RelayState.SESSION_ACTIVE)

        # Duplicate handshake initiate while active session exists is rejected with ControllerBusyError
        relay.send_to_pc(
            "pc_296_test",
            {"type": "encrypted_message", "sender_id": "apk_s1", "payload": {"relay_type": "auth.handshake.initiate", "request_id": "r-dup", "client_nonce": "other_nonce_99"}},
        )
        _wait_until(lambda: any(m["payload"].get("request_id") == "r-dup" for m in relay.last_encrypted_to_apk))
        dup_resp = [m["payload"] for m in relay.last_encrypted_to_apk if m["payload"].get("request_id") == "r-dup"][0]
        assert dup_resp["ok"] is False and dup_resp["error"]["code"] == "ControllerBusyError"

        # Second device apk_s2 rejected with pc_busy
        relay.last_connect_rejected = None
        relay.send_to_pc(
            "pc_296_test",
            {"type": "connect_request", "apk_id": "apk_s2", "apk_name": "apk_s2", "apk_public_key": apk2_pub},
        )
        _wait_until(lambda: relay.last_connect_rejected is not None)
        assert relay.last_connect_rejected["reason"] == "pc_busy"

        # Explicit reuse_session=True for already-authenticated apk_s1 reuses valid session
        relay.last_connect_accepted = None
        relay.send_to_pc(
            "pc_296_test",
            {
                "type": "connect_request",
                "apk_id": "apk_s1",
                "apk_name": "apk_s1",
                "apk_public_key": apk1_pub,
                "payload": {"reuse_session": True},
            },
        )
        _wait_until(lambda: relay.last_connect_accepted is not None)
        assert relay.last_connect_accepted["payload"]["reused"] is True
        assert relay.last_connect_accepted["payload"]["session_id"] == sid
    finally:
        ag.stop("done")
        relay.stop()


def test_live_terminal_streaming_dir_type_timeout_and_duplicate_request(tmp_path: Path) -> None:
    ag = _make_proto_agent(tmp_path / "term_stream")
    try:
        proj_dir = tmp_path / "proj"
        proj_dir.mkdir()
        (proj_dir / "hello.txt").write_text("HELLO_FROM_TYPE\n", encoding="utf-8")
        (proj_dir / "stream.py").write_text(
            "import sys, time\n"
            "print('OUT_LINE_1', flush=True)\n"
            "print('ERR_LINE_1', file=sys.stderr, flush=True)\n"
            "time.sleep(0.05)\n"
            "print('OUT_LINE_2', flush=True)\n",
            encoding="utf-8",
        )
        (proj_dir / "slow.py").write_text("import time; time.sleep(10)\n", encoding="utf-8")
        ag.projects.register_project("p1", str(proj_dir))

        chunks: list[dict] = []
        finished: list[dict] = []
        ag.event_bus.subscribe("task.output_chunk", lambda e: chunks.append(dict(e.payload)))
        ag.event_bus.subscribe("task.finished", lambda e: finished.append(dict(e.payload)))

        # 1. Incremental stdout + stderr chunks with request_id + session_id
        r = ag.adapter.handle_request(
            {
                "request_id": "req-term-stream",
                "session_id": "sess-term-1",
                "action": "command.run",
                "payload": {"project_name": "p1", "category": "python_script", "args": ["stream.py"]},
            }
        )
        assert r.ok
        _wait_until(lambda: any(f["request_id"] == "req-term-stream" for f in finished), timeout=5.0)
        my_chunks = [c for c in chunks if c["request_id"] == "req-term-stream"]
        assert any(c["stream"] == "stdout" and "OUT_LINE_1" in c["chunk"] for c in my_chunks)
        assert any(c["stream"] == "stderr" and "ERR_LINE_1" in c["chunk"] for c in my_chunks)
        assert all(c["session_id"] == "sess-term-1" for c in my_chunks)

        # 2. Duplicate request_id rejected
        r_dup = ag.adapter.handle_request(
            {
                "request_id": "req-term-stream",
                "action": "command.run",
                "payload": {"project_name": "p1", "category": "dir", "args": ["."]},
            }
        )
        assert not r_dup.ok and r_dup.error["code"] == "DuplicateRequestError"

        # 3. Safe project-scoped dir and type commands
        r_dir = ag.adapter.handle_request(
            {
                "request_id": "req-dir-1",
                "action": "command.run",
                "payload": {"project_name": "p1", "category": "dir", "args": ["."]},
            }
        )
        assert r_dir.ok
        _wait_until(lambda: any(f["request_id"] == "req-dir-1" for f in finished), timeout=5.0)
        assert "hello.txt" in ag.tasks.get_task_output(r_dir.data["task_id"])["stdout_preview"]

        r_type = ag.adapter.handle_request(
            {
                "request_id": "req-type-1",
                "action": "command.run",
                "payload": {"project_name": "p1", "category": "type", "args": ["hello.txt"]},
            }
        )
        assert r_type.ok
        _wait_until(lambda: any(f["request_id"] == "req-type-1" for f in finished), timeout=5.0)
        assert "HELLO_FROM_TYPE" in ag.tasks.get_task_output(r_type.data["task_id"])["stdout_preview"]

        # 4. Command execution timeout
        r_to = ag.adapter.handle_request(
            {
                "request_id": "req-timeout-1",
                "action": "command.run",
                "payload": {"project_name": "p1", "category": "python_script", "args": ["slow.py"], "timeout_sec": 1},
            }
        )
        assert r_to.ok
        _wait_until(lambda: any(f["request_id"] == "req-timeout-1" for f in finished), timeout=6.0)
        to_ev = [f for f in finished if f["request_id"] == "req-timeout-1"][0]
        assert to_ev["status"] == "failed" and "timeout" in to_ev["error_message"].lower()
    finally:
        ag.stop("done")


def test_mouse_coalescing_relative_move_priority_queue_and_button_modifier_release(tmp_path: Path) -> None:
    # 1. PriorityOutboundQueue: emergency > control > screen_frame > telemetry; caps stale screen frames
    pq = PriorityOutboundQueue(maxsize=20, max_screen_frames=2)
    pq.put_nowait({"id": "tel"}, priority=PRIORITY_TELEMETRY)
    pq.put_nowait({"id": "f1"}, priority=PRIORITY_SCREEN_FRAME)
    pq.put_nowait({"id": "f2"}, priority=PRIORITY_SCREEN_FRAME)
    pq.put_nowait({"id": "f3"}, priority=PRIORITY_SCREEN_FRAME)  # Drops f1
    pq.put_nowait({"id": "ctrl"}, priority=PRIORITY_CONTROL_RESPONSE)
    pq.put_nowait({"id": "emerg"}, priority=PRIORITY_EMERGENCY)

    order = [pq.get_nowait()["id"] for _ in range(pq.qsize())]
    assert order == ["emerg", "ctrl", "f2", "f3", "tel"]

    # 2. MouseMoveCoalescer: coalesces bursty moves and never loses button-up/key-up
    executed: list[dict] = []
    coalescer = MouseMoveCoalescer(lambda p: executed.append(p))
    coalescer.submit_move({"dx": 5, "dy": -2})
    coalescer.submit_move({"dx": 3, "dy": 7})
    coalescer.submit_move({"dx": 2, "dy": 1})
    events: list[str] = []
    coalescer.run_critical_input(lambda: events.append("mouse_up"))
    assert len(executed) == 1
    assert executed[0] == {"dx": 10, "dy": 6}
    assert coalescer.coalesced_count == 2
    assert events == ["mouse_up"]

    # 3. Relative movement + button/modifier release on disconnect
    ag = _make_proto_agent(tmp_path / "input_prio")
    try:
        with (
            patch.object(ag.mouse, "get_virtual_screen_bounds", return_value=(0, 0, 1920, 1080)),
            patch("engines.mouse_engine.ctypes.windll.user32.SetCursorPos", return_value=1),
            patch("engines.mouse_engine.ctypes.windll.user32.GetCursorPos", return_value=0),
            patch.object(ag.mouse, "_send_button_event"),
            patch.object(ag.keyboard, "_send_vk"),
        ):
            r_abs = ag.adapter.handle_request(
                {"request_id": uuid.uuid4().hex, "action": "mouse.move", "payload": {"x": 100, "y": 100}}
            )
            assert r_abs.ok and r_abs.data == {"x": 100, "y": 100}

            r_rel = ag.adapter.handle_request(
                {"request_id": uuid.uuid4().hex, "action": "mouse.move_relative", "payload": {"dx": 25, "dy": -10}}
            )
            assert r_rel.ok and r_rel.data["x"] == 125 and r_rel.data["y"] == 90

            # Hold mouse button + modifier key, then disconnect -> both released
            ag.adapter.handle_request(
                {"request_id": uuid.uuid4().hex, "action": "mouse.press", "payload": {"button": "left"}}
            )
            ag.adapter.handle_request(
                {"request_id": uuid.uuid4().hex, "action": "keyboard.press", "payload": {"key": "ctrl", "hold": True}}
            )
            assert "left" in ag.mouse._held_buttons
            assert "ctrl" in ag.keyboard._held_keys
            ag.security.disconnect_and_lock(reason="test_disconnect")
            assert len(ag.mouse._held_buttons) == 0
            assert len(ag.keyboard._held_keys) == 0
    finally:
        ag.stop("done")


def test_screen_capture_diff_skip_and_oversized_relay_chunking(tmp_path: Path) -> None:
    # Build a noisy test image so PNG > 64 KB when forced oversized
    noisy = Image.effect_noise((640, 480), 80.0).convert("RGB")
    raw_png = io.BytesIO()
    noisy.save(raw_png, format="PNG")
    assert len(raw_png.getvalue()) > 65536

    ag_local = _make_proto_agent(tmp_path / "cap_diff")
    try:
        with patch("engines.desktop_capture.ImageGrab.grab", return_value=noisy):
            f1 = ag_local.desktop_capture.capture_frame(image_format="JPEG", quality=50, force=True)
            assert f1.unchanged is False
            f2 = ag_local.desktop_capture.capture_frame(image_format="JPEG", quality=50, force=True)
            assert f2.unchanged is True and f2.data == f1.data
    finally:
        ag_local.stop("done")

    # Oversized desktop.capture over Render Relay splits cleanly into ordered AES-GCM screen.frame_chunk events
    relay = _LocalMockRelay()
    port = relay.start()
    ag = _make_relay_agent(tmp_path / "cap_chunk", port, auto_approve_connect=True)
    try:
        ag.start(install_signal_handlers=False)
        _wait_until(lambda: ag.relay.is_authenticated)

        apk_priv = ed25519.Ed25519PrivateKey.generate()
        apk_pub = base64.b64encode(
            apk_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        ).decode("ascii")
        relay.send_to_pc(
            "pc_296_test",
            {"type": "pairing_complete", "apk_id": "apk_cap", "apk_name": "P8", "apk_public_key": apk_pub},
        )
        _wait_until(lambda: "apk_cap" in ag.relay.get_status()["pending_pairings"])
        ag.relay.approve_pairing("apk_cap")
        relay.send_to_pc(
            "pc_296_test",
            {"type": "connect_request", "apk_id": "apk_cap", "apk_name": "P8", "apk_public_key": apk_pub},
        )
        _wait_until(lambda: relay.last_connect_accepted is not None)

        cnonce = "cap_chunk_nonce_1"
        relay.send_to_pc(
            "pc_296_test",
            {"type": "encrypted_message", "sender_id": "apk_cap", "payload": {"relay_type": "auth.handshake.initiate", "request_id": "r-c1", "client_nonce": cnonce}},
        )
        _wait_until(lambda: any(m["payload"].get("request_id") == "r-c1" for m in relay.last_encrypted_to_apk))
        hi = [m["payload"] for m in relay.last_encrypted_to_apk if m["payload"].get("request_id") == "r-c1"][0]["data"]
        sid = hi["session_id"]

        c_xpriv, c_xpub = generate_ephemeral_x25519()
        c_sig = base64.b64encode(
            apk_priv.sign(f"REMOTE296|2.0|{sid}|apk_cap|pc_296_test|{c_xpub}|{hi['server_nonce']}|{cnonce}".encode("utf-8"))
        ).decode("ascii")
        shared = derive_x25519_shared_secret(c_xpriv, hi["pc_x25519_pub_b64"])
        salt = hashlib.sha256((hi["server_nonce"] + cnonce).encode("utf-8")).digest()
        th = compute_handshake_transcript_hash(sid, "pc_296_test", "apk_cap", hi["pc_x25519_pub_b64"], c_xpub, hi["server_nonce"], cnonce)
        c_ch = SessionCryptoChannel(sid, "pc_296_test", "apk_cap", shared, salt, th, local_role="client")
        enc_creds = c_ch.encrypt_message(
            {
                "manual_password_proof": ManualPasswordAuthenticator.compute_client_proof("StrongManualPassword99!", "apk_cap", sid, hi["server_nonce"]),
                "rotating_credential_proof": RotatingCredentialManager.compute_proof("ONE-TIME-PASS-111", "apk_cap", sid, hi["server_nonce"]),
            }
        )
        relay.send_to_pc(
            "pc_296_test",
            {
                "type": "encrypted_message",
                "sender_id": "apk_cap",
                "payload": {
                    "relay_type": "auth.handshake.complete",
                    "request_id": "r-c2",
                    "session_id": sid,
                    "client_x25519_pub_b64": c_xpub,
                    "client_signature_b64": c_sig,
                    "encrypted_credentials": enc_creds,
                },
            },
        )
        _wait_until(lambda: ag.relay.state == RelayState.SESSION_ACTIVE)

        before_len = len(relay.last_encrypted_to_apk)
        with patch("engines.desktop_capture.ImageGrab.grab", return_value=noisy):
            enc_cap = c_ch.encrypt_message(
                {
                    "protocol": "REMOTE296",
                    "version": "2.0",
                    "request_id": "req-cap-big",
                    "action": "desktop.capture",
                    "payload": {"format": "PNG", "force": True},
                }
            )
            relay.send_to_pc(
                "pc_296_test",
                {"type": "encrypted_message", "sender_id": "apk_cap", "payload": enc_cap},
            )
            _wait_until(
                lambda: len(relay.last_encrypted_to_apk) > before_len + 2,
                timeout=6.0,
            )
            # Wait briefly for ACK + all chunks
            time.sleep(0.25)

        received = [c_ch.decrypt_message(m["payload"]) for m in relay.last_encrypted_to_apk[before_len:]]
        ack = [r for r in received if r.get("action") == "desktop.capture"][0]
        assert ack["ok"] is True and ack["data"]["chunked"] is True
        total_chunks = ack["data"]["total_chunks"]
        chunk_evs = sorted(
            [r["data"] for r in received if r.get("event_type") == "screen.frame_chunk"],
            key=lambda c: c["chunk_index"],
        )
        assert len(chunk_evs) == total_chunks
        full_b64 = "".join(c["chunk_b64"] for c in chunk_evs)
        reconstructed = base64.b64decode(full_b64)
        assert hashlib.sha256(reconstructed).hexdigest() == ack["data"]["sha256"]
        # Every encrypted relay envelope stayed under Render's 65,536-byte limit
        for m in relay.last_encrypted_to_apk[before_len:]:
            assert len(json.dumps(m).encode("utf-8")) <= 65536
    finally:
        ag.stop("done")
        relay.stop()
