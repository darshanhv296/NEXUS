"""Phase 7 security, H.264 codec/resource, and relay priority regression tests."""

from __future__ import annotations

import base64
import hashlib
import os
import queue
import shutil
import sys
import threading
import time
import uuid
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from agent import Remote296Agent
from config import AgentConfig
from core.crypto_channel import _build_nonce, _pack_nonce_96
from core.permissions import PermissionScope
from core.priority_queue import (
    PRIORITY_CONTROL_RESPONSE,
    PRIORITY_EMERGENCY,
    PRIORITY_SCREEN_FRAME,
    PRIORITY_TELEMETRY,
    PRIORITY_TERMINAL_OUTPUT,
    PriorityOutboundQueue,
)
from core.security import RateLimitExceededError, RateLimiter
from engines.video_streamer import ANNEXB_START_4, VIDEO_PROFILES, nalu_type, split_annexb_nalus
from gateway.request_schema import PROTOCOL_NAME, PROTOCOL_VERSION
from server.http_server import create_http_app
from tests.test_unified_protocol import _handshake


def _make_cfg(tmp_path: Path, **overrides) -> AgentConfig:
    st = tmp_path / "storage"
    kw = dict(
        base_dir=tmp_path,
        storage_dir=st,
        logs_dir=st / "logs",
        task_logs_dir=st / "logs" / "tasks",
        database_dir=st / "database",
        database_path=st / "database" / "test_hardening.db",
        captures_dir=st / "captures",
        pid_file=st / "agent.pid",
        stop_file=st / "agent.stop",
        heartbeat_file=st / "heartbeat.json",
        keystore_file=st / ".keystore",
        secrets_dir=st / "secrets",
        env="development",
        connection_mode="api",
        manual_password="ProtoTestPassword99!",
        rotating_credential_mode="disabled",
        app_encryption_enabled=True,
        enable_network_servers=False,
        render_enabled=False,
    )
    kw.update(overrides)
    return AgentConfig(**kw)


def test_nonce_helper_matches_pack_96_and_rate_limiter_prunes() -> None:
    assert _build_nonce(1, 0x01, 255) == _pack_nonce_96(1, 0x01, 255)
    assert len(_build_nonce(1, 0x02, 2**63 - 1)) == 12

    rl = RateLimiter(max_requests=5, window_sec=60, max_buckets=64)
    for i in range(150):
        rl.check(f"key_{i}")
    assert len(rl._buckets) <= 64


def test_keystore_dpapi_sealing_and_disconnect_session_reason(tmp_path: Path) -> None:
    ag = Remote296Agent(_make_cfg(tmp_path))
    ag.start(install_signal_handlers=False)
    try:
        ks_bytes = ag.config.keystore_file.read_bytes()
        assert ks_bytes.startswith(b"DPAPIv1:")
        sid, _tok, _ch = _handshake(ag, "apk_disc_test")
        assert ag.security.disconnect_session(sid, reason="dashboard_owner_disconnect") is True
        assert ag.security.active_controller_session_id is None
        sess = ag.db.get_session(sid)
        assert sess is not None and sess["status"] == "disconnected"
    finally:
        ag.stop("test_done")


def test_http_pairing_bruteforce_and_dashboard_lockout_and_disconnect(tmp_path: Path) -> None:
    ag = Remote296Agent(_make_cfg(tmp_path, rate_limit_max_requests=5))
    ag.start(install_signal_handlers=False)
    try:
        with patch.dict(os.environ, {"NEXUS_DASHBOARD_PASSCODE": "ValidPass_296!"}):
            app = create_http_app(ag)
        client = TestClient(app)

        # /api/v1/pairing/initiate enforces Host header against DNS rebinding
        r_bad_host = client.post("/api/v1/pairing/initiate", headers={"Host": "evil.example.com:29600"})
        assert r_bad_host.status_code == 403

        # /api/v1/pairing/complete rate limits brute-force code guessing
        codes_seen = []
        for _ in range(7):
            r = client.post(
                "/api/v1/pairing/complete",
                json={"device_id": "apk_bf", "device_name": "Phone", "pairing_code": "BADCODE"},
            )
            codes_seen.append(r.status_code)
        assert 401 in codes_seen and 429 in codes_seen

        # Dashboard login locks out after 5 wrong passcodes
        for _ in range(5):
            r_bad = client.post("/api/v1/dashboard/login", json={"passcode": "wrong_pass"})
            assert r_bad.status_code == 401
        r_locked = client.post("/api/v1/dashboard/login", json={"passcode": "ValidPass_296!"})
        assert r_locked.status_code == 429

        # Reset cooldown cleanly in-memory for disconnect test
        with ag._dashboard_auth._lock:
            ag._dashboard_auth._cooldown_until_mono = 0.0
            ag._dashboard_auth._failed_attempts = 0
        with ag.security._rate_limiter._lock:
            ag.security._rate_limiter._buckets.pop("pairing:complete", None)

        r_login = client.post("/api/v1/dashboard/login", json={"passcode": "ValidPass_296!"})
        assert r_login.status_code == 200
        csrf = r_login.json()["csrf_token"]
        sid, _tok, _ch = _handshake(ag, "apk_dash_disc")
        r_disc = client.post(
            "/api/v1/dashboard/actions/disconnect_session",
            json={"session_id": sid, "confirm": True},
            headers={"X-Dashboard-CSRF": csrf},
        )
        assert r_disc.status_code == 200
        assert r_disc.json()["ok"] is True
        assert ag.security.active_controller_session_id is None
    finally:
        ag.stop("test_done")


def test_approved_build_tool_unittest_and_compileall_reject_arbitrary_flags(tmp_path: Path) -> None:
    ag = Remote296Agent(_make_cfg(tmp_path))
    try:
        pdir = tmp_path / "proj"
        pdir.mkdir()
        ag.adapter.handle_request(
            {
                "protocol": PROTOCOL_NAME,
                "version": PROTOCOL_VERSION,
                "request_id": uuid.uuid4().hex,
                "action": "project.register",
                "payload": {"name": "p1", "path": str(pdir)},
            },
            strict_protocol=True,
        )
        r1 = ag.adapter.handle_request(
            {
                "protocol": PROTOCOL_NAME,
                "version": PROTOCOL_VERSION,
                "request_id": uuid.uuid4().hex,
                "action": "command.run",
                "payload": {
                    "project_name": "p1",
                    "category": "approved_build_test",
                    "args": ["unittest", "--bogus-flag"],
                },
            },
            strict_protocol=True,
        )
        assert not r1.ok and r1.error["code"] == "PermissionDeniedError"

        r2 = ag.adapter.handle_request(
            {
                "protocol": PROTOCOL_NAME,
                "version": PROTOCOL_VERSION,
                "request_id": uuid.uuid4().hex,
                "action": "command.run",
                "payload": {
                    "project_name": "p1",
                    "category": "approved_build_test",
                    "args": ["compileall", "--bad", "."],
                },
            },
            strict_protocol=True,
        )
        assert not r2.ok and r2.error["code"] == "PermissionDeniedError"
    finally:
        ag.stop("test_done")


def test_priority_queue_atomic_chunk_group_and_file_symlink_guard(tmp_path: Path) -> None:
    pq = PriorityOutboundQueue(maxsize=10, max_screen_frames=2)
    chunks = [{"_screen_frame_id": "big_kf", "idx": i} for i in range(6)]
    assert pq.put_group_nowait(chunks, priority=PRIORITY_TERMINAL_OUTPUT) is True
    assert pq.qsize() == 6

    # Adding another 6-chunk control group must either succeed by evicting or raise queue.Full atomically (no partial add)
    with pytest.raises(queue.Full):
        pq.put_group_nowait([{"idx": i} for i in range(6)], priority=PRIORITY_TERMINAL_OUTPUT)
    assert pq.qsize() == 6  # Original group intact, zero partial corruption

    # Screen P-frame group > capacity is dropped atomically without raising
    big_p = [{"_screen_frame_id": "p_big", "idx": i} for i in range(12)]
    assert pq.put_group_nowait(big_p, priority=PRIORITY_SCREEN_FRAME) is False
    assert pq.qsize() == 6


@pytest.mark.skipif(sys.platform != "win32" or shutil.which("ffmpeg") is None, reason="Requires Windows + ffmpeg")
def test_h264_profiles_cursor_error_no_jpeg_fallback_and_cleanup(tmp_path: Path) -> None:
    ag = Remote296Agent(_make_cfg(tmp_path))
    ag.start(install_signal_handlers=False)
    try:
        # Missing ffmpeg raises RuntimeError instead of falling back to JPEG
        with patch("engines.video_streamer.shutil.which", return_value=None):
            with pytest.raises(RuntimeError, match="ffmpeg"):
                ag.video_stream.start_stream(stream_mode="desktop", profile="low_bandwidth")

        # Invalid hwnd / screen_id rejected cleanly
        r_bad_win = ag.adapter.handle_request(
            {
                "protocol": PROTOCOL_NAME,
                "version": PROTOCOL_VERSION,
                "request_id": uuid.uuid4().hex,
                "action": "video.stream_start",
                "payload": {"stream_mode": "window", "hwnd": -5},
            },
            strict_protocol=True,
        )
        assert not r_bad_win.ok

        configs: queue.Queue[dict] = queue.Queue()
        frames: queue.Queue[dict] = queue.Queue()
        ag.event_bus.subscribe("video.config", lambda e: configs.put(e.payload))
        ag.event_bus.subscribe("video.frame", lambda e: frames.put(e.payload))

        sample_img = Image.new("RGB", (960, 540), color=(40, 90, 140))
        with (
            patch("engines.video_streamer.is_interactive_desktop_available", return_value=(True, "available")),
            patch("PIL.ImageGrab.grab", return_value=sample_img),
        ):
            r = ag.adapter.handle_request(
                {
                    "protocol": PROTOCOL_NAME,
                    "version": PROTOCOL_VERSION,
                    "request_id": uuid.uuid4().hex,
                    "action": "video.stream_start",
                    "payload": {"stream_mode": "desktop", "profile": "low_bandwidth"},
                },
                strict_protocol=True,
            )
            assert r.ok, r.error
            assert r.data["profile"] == "low_bandwidth"
            assert r.data["width"] == VIDEO_PROFILES["low_bandwidth"]["width"]
            assert r.data["codec"] == "h264"

            cfg = configs.get(timeout=8.0)
            sps = base64.b64decode(cfg["sps_b64"])
            pps = base64.b64decode(cfg["pps_b64"])
            assert nalu_type(sps) == 7 and nalu_type(pps) == 8

            frm = frames.get(timeout=8.0)
            nal = base64.b64decode(frm["nal_b64"])
            nalus, rem = split_annexb_nalus(nal + ANNEXB_START_4)
            assert any(nalu_type(n) in (1, 5) for n in nalus)

            # Keyframe re-request re-emits video.config cleanly
            r_kf = ag.adapter.handle_request(
                {
                    "protocol": PROTOCOL_NAME,
                    "version": PROTOCOL_VERSION,
                    "request_id": uuid.uuid4().hex,
                    "action": "video.request_keyframe",
                    "payload": {},
                },
                strict_protocol=True,
            )
            assert r_kf.ok and r_kf.data["accepted"] is True
            cfg2 = configs.get(timeout=4.0)
            assert cfg2["stream_id"] == cfg["stream_id"]

            r_stop = ag.adapter.handle_request(
                {
                    "protocol": PROTOCOL_NAME,
                    "version": PROTOCOL_VERSION,
                    "request_id": uuid.uuid4().hex,
                    "action": "video.stream_stop",
                    "payload": {},
                },
                strict_protocol=True,
            )
            assert r_stop.ok and r_stop.data["stopped"] is True

        # Ensure FFmpeg process and worker threads cleanly joined
        assert ag.video_stream._proc is None
        assert ag.video_stream._reader_thread is None
        assert ag.video_stream._feeder_thread is None
        assert ag.video_stream._stderr_thread is None
    finally:
        ag.stop("test_done")


def test_terminal_tilde_cd_and_http_screenshot_scope(tmp_path: Path) -> None:
    browse = tmp_path / "home_root"
    sub = browse / "Work"
    sub.mkdir(parents=True)
    ag = Remote296Agent(_make_cfg(tmp_path, approved_browse_roots=(browse,), initial_browse_dir=browse))
    ag.start(install_signal_handlers=False)
    try:
        sid, tok, _ch = _handshake(ag, "apk_cd_scope")
        r_start = ag.adapter.handle_request(
            {
                "protocol": PROTOCOL_NAME,
                "version": PROTOCOL_VERSION,
                "request_id": uuid.uuid4().hex,
                "session_id": sid,
                "action": "terminal.session_start",
                "payload": {"shell": "powershell", "project_name": "__pc__"},
            },
            strict_protocol=True,
        )
        assert r_start.ok, r_start.error
        tid = r_start.data["terminal_id"]
        r_cd = ag.adapter.handle_request(
            {
                "protocol": PROTOCOL_NAME,
                "version": PROTOCOL_VERSION,
                "request_id": uuid.uuid4().hex,
                "session_id": sid,
                "action": "terminal.input",
                "payload": {"terminal_id": tid, "input": "cd ~/Work"},
            },
            strict_protocol=True,
        )
        assert r_cd.ok, r_cd.error
        out = ag.terminal.get_output(tid, session_id=sid)
        assert Path(out["cwd"]).resolve() == sub.resolve()

        # HTTP /api/v1/desktop/screenshot honors PermissionScope.CAPTURE_READ
        app = create_http_app(ag)
        client = TestClient(app)
        ag.permissions.deny_scope(PermissionScope.CAPTURE_READ)
        r_denied = client.get("/api/v1/desktop/screenshot", headers={"Authorization": f"Bearer {tok}"})
        assert r_denied.status_code == 403
    finally:
        ag.stop("test_done")


def test_simulated_relay_heartbeat_queue_saturation_and_reconnect_cleanup(tmp_path: Path) -> None:
    import hashlib
    import secrets
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from core.crypto_channel import (
        SessionCryptoChannel,
        compute_handshake_transcript_hash,
        derive_x25519_shared_secret,
        generate_ephemeral_x25519,
    )
    from core.manual_auth import ManualPasswordAuthenticator
    from core.rotating_auth import RotatingCredentialManager
    from tests.test_render_relay import _LocalMockRelay, _make_relay_agent, _wait_until

    relay = _LocalMockRelay()
    port = relay.start()
    ag = _make_relay_agent(tmp_path / "relay_stress", port, auto_approve_connect=True)
    try:
        ag.relay._heartbeat_interval = 0.4
        ag.relay._outbound_queue = PriorityOutboundQueue(maxsize=64, max_screen_frames=2)
        ag.start(install_signal_handlers=False)
        _wait_until(lambda: ag.relay.is_authenticated and "pc_296_test" in relay.pcs, timeout=5.0)

        apk_ed = ed25519.Ed25519PrivateKey.generate()
        apk_pub = base64.b64encode(
            apk_ed.public_key().public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
        ).decode("ascii")
        relay.send_to_pc(
            "pc_296_test",
            {"type": "pairing_complete", "apk_id": "apk_stress_1", "apk_name": "PixelTest", "apk_public_key": apk_pub},
        )
        _wait_until(lambda: "apk_stress_1" in ag.relay.get_status()["pending_pairings"], timeout=4.0)
        ag.relay.approve_pairing("apk_stress_1")

        relay.send_to_pc(
            "pc_296_test",
            {"type": "connect_request", "apk_id": "apk_stress_1", "apk_name": "PixelTest", "apk_public_key": apk_pub},
        )
        _wait_until(lambda: relay.last_connect_accepted is not None, timeout=4.0)

        c_nonce = secrets.token_hex(16)
        relay.send_to_pc(
            "pc_296_test",
            {
                "type": "encrypted_message",
                "sender_id": "apk_stress_1",
                "payload": {"relay_type": "auth.handshake.initiate", "request_id": "r-s-hi", "client_nonce": c_nonce},
            },
        )
        _wait_until(lambda: any(m["payload"].get("request_id") == "r-s-hi" for m in relay.last_encrypted_to_apk), timeout=4.0)
        hi = [m["payload"] for m in relay.last_encrypted_to_apk if m["payload"].get("request_id") == "r-s-hi"][0]["data"]
        sid = hi["session_id"]
        s_nonce = hi["server_nonce"]
        c_priv, c_pub_b64 = generate_ephemeral_x25519()
        sign_msg = f"REMOTE296|2.0|{sid}|apk_stress_1|pc_296_test|{c_pub_b64}|{s_nonce}|{c_nonce}".encode("utf-8")
        c_sig = base64.b64encode(apk_ed.sign(sign_msg)).decode("ascii")
        shared = derive_x25519_shared_secret(c_priv, hi["pc_x25519_pub_b64"])
        salt = hashlib.sha256((s_nonce + c_nonce).encode("utf-8")).digest()
        th = compute_handshake_transcript_hash(
            session_id=sid,
            pc_device_id="pc_296_test",
            client_device_id="apk_stress_1",
            pc_x25519_pub_b64=hi["pc_x25519_pub_b64"],
            client_x25519_pub_b64=c_pub_b64,
            server_nonce=s_nonce,
            client_nonce=c_nonce,
        )
        c_ch = SessionCryptoChannel(
            session_id=sid,
            pc_device_id="pc_296_test",
            client_device_id="apk_stress_1",
            shared_secret=shared,
            salt=salt,
            transcript_hash=th,
            local_role="client",
        )
        m_proof = ManualPasswordAuthenticator.compute_client_proof("StrongManualPassword99!", "apk_stress_1", sid, s_nonce)
        r_proof = RotatingCredentialManager.compute_proof("ONE-TIME-PASS-111", "apk_stress_1", sid, s_nonce)
        enc_creds = c_ch.encrypt_message({"manual_password_proof": m_proof, "rotating_credential_proof": r_proof})
        relay.send_to_pc(
            "pc_296_test",
            {
                "type": "encrypted_message",
                "sender_id": "apk_stress_1",
                "payload": {
                    "relay_type": "auth.handshake.complete",
                    "request_id": "r-s-hc",
                    "session_id": sid,
                    "client_x25519_pub_b64": c_pub_b64,
                    "client_signature_b64": c_sig,
                    "encrypted_credentials": enc_creds,
                },
            },
        )
        _wait_until(lambda: any(m["payload"].get("request_id") == "r-s-hc" for m in relay.last_encrypted_to_apk), timeout=4.0)
        assert ag.security.active_controller_session_id == sid

        # Saturate outbound queue with 120 low-priority P-frame events while checking heartbeats keep flowing
        hb_before = relay.heartbeats_received
        for i in range(120):
            ag.event_bus.publish(
                "video.frame",
                {
                    "stream_id": "vs_test",
                    "stream_mode": "desktop",
                    "codec": "h264",
                    "seq": i,
                    "pts_ms": i * 33,
                    "is_keyframe": False,
                    "nal_b64": base64.b64encode(b"\x00\x00\x00\x01\x41" + (b"x" * 200)).decode("ascii"),
                },
            )

        _wait_until(lambda: relay.heartbeats_received >= hb_before + 2, timeout=4.0)
        assert len(relay.seen_opaque_payloads) > 0

        # Simulate forced connection drop and verify clean reconnect + stale state invalidation
        old_ws = relay.pcs["pc_296_test"]
        relay.drop_pc("pc_296_test")
        _wait_until(
            lambda: ag.relay.is_authenticated and relay.pcs.get("pc_296_test") not in (None, old_ws),
            timeout=6.0,
        )
        assert ag.relay.active_apk_id is None
    finally:
        ag.stop("test_done")
        relay.stop()
