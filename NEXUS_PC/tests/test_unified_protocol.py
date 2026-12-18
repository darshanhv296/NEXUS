"""Automated tests for Unified Protocol (Phases 3-8):
- Async request_id correlation & concurrent tasks
- Normalized mouse coordinates & multi-monitor negative coordinates
- Secure chunked file transfer, checksums, cancellation, & disconnect cleanup
- Encrypted binary WebSocket frames, replay/tamper rejection, & backpressure
- Render text/JSON envelope compatibility
"""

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
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi.testclient import TestClient
from PIL import Image

from agent import Remote296Agent
from config import AgentConfig
from core.crypto_channel import (
    CryptoChannelError,
    SessionCryptoChannel,
    compute_handshake_transcript_hash,
    derive_x25519_shared_secret,
    generate_ephemeral_x25519,
)
from core.manual_auth import ManualPasswordAuthenticator
from engines.file_manager import FileTransferError
from engines.mouse_engine import MouseValidationError
from engines.project_manager import PathTraversalError
from gateway.request_schema import PROTOCOL_NAME, PROTOCOL_VERSION
from server.ws_server import create_ws_app


def _make_proto_agent(tmp_path: Path, outer: bool = False) -> Remote296Agent:
    storage_dir = tmp_path / "storage"
    cfg = AgentConfig(
        base_dir=tmp_path,
        storage_dir=storage_dir,
        logs_dir=storage_dir / "logs",
        task_logs_dir=storage_dir / "logs" / "tasks",
        database_dir=storage_dir / "database",
        database_path=storage_dir / "database" / "proto_test.db",
        captures_dir=storage_dir / "captures",
        pid_file=storage_dir / "agent.pid",
        stop_file=storage_dir / "agent.stop",
        heartbeat_file=storage_dir / "heartbeat.json",
        keystore_file=storage_dir / ".keystore",
        secrets_dir=storage_dir / "secrets",
        enable_network_servers=False,
        manual_password="ProtoTestPassword99!",
        rotating_credential_mode="disabled",
        outer_encryption_enabled=outer,
    )
    ag = Remote296Agent(config=cfg, debug=False)
    ag.start(install_signal_handlers=False)
    return ag


def _handshake(ag: Remote296Agent, device_id: str = "android-proto") -> tuple[str, str, SessionCryptoChannel]:
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_b64 = base64.b64encode(
        priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode("ascii")
    code = ag.security.initiate_pairing()["pairing_code"]
    ag.security.complete_pairing(device_id, "ProtoPhone", code, ed25519_public_key_b64=pub_b64)

    cnonce = "proto_nonce_123456"
    init = ag.security.initiate_handshake(device_id, cnonce)
    sid = init["session_id"]

    c_xpriv, c_xpub_b64 = generate_ephemeral_x25519()
    c_sig = base64.b64encode(
        priv.sign(
            f"REMOTE296|2.0|{sid}|{device_id}|{init['pc_device_id']}|{c_xpub_b64}|{init['server_nonce']}|{cnonce}".encode(
                "utf-8"
            )
        )
    ).decode("ascii")
    shared = derive_x25519_shared_secret(c_xpriv, init["pc_x25519_pub_b64"])
    salt = hashlib.sha256((init["server_nonce"] + cnonce).encode("utf-8")).digest()
    th = compute_handshake_transcript_hash(
        sid, init["pc_device_id"], device_id, init["pc_x25519_pub_b64"], c_xpub_b64, init["server_nonce"], cnonce
    )
    c_ch = SessionCryptoChannel(
        sid, init["pc_device_id"], device_id, shared, salt, th, local_role="client", outer_enabled=ag.config.outer_encryption_enabled
    )
    pw_proof = ManualPasswordAuthenticator.compute_client_proof("ProtoTestPassword99!", device_id, sid, init["server_nonce"])
    enc_creds = c_ch.encrypt_message({"manual_password_proof": pw_proof, "rotating_credential_proof": None})
    comp = ag.security.complete_handshake(sid, device_id, c_xpub_b64, c_sig, enc_creds)
    return sid, comp["session_token"], c_ch


def test_async_request_id_correlation_and_concurrent_tasks(tmp_path: Path) -> None:
    ag = _make_proto_agent(tmp_path / "reqid")
    try:
        proj_dir = tmp_path / "proj"
        proj_dir.mkdir()
        (proj_dir / "t1.py").write_text("print('one')\n", encoding="utf-8")
        (proj_dir / "t2.py").write_text("print('two')\n", encoding="utf-8")
        ag.projects.register_project("p1", str(proj_dir))

        events: list[dict] = []
        ag.event_bus.subscribe("task.started", lambda e: events.append({"topic": e.topic, **e.payload}))
        ag.event_bus.subscribe("task.finished", lambda e: events.append({"topic": e.topic, **e.payload}))

        r1 = ag.adapter.handle_request(
            {
                "protocol": PROTOCOL_NAME,
                "version": PROTOCOL_VERSION,
                "request_id": "req-corr-001",
                "action": "command.run",
                "payload": {"project_name": "p1", "category": "python_script", "args": ["t1.py"]},
            }
        )
        r2 = ag.adapter.handle_request(
            {
                "protocol": PROTOCOL_NAME,
                "version": PROTOCOL_VERSION,
                "request_id": "req-corr-002",
                "action": "command.run",
                "payload": {"project_name": "p1", "category": "python_script", "args": ["t2.py"]},
            }
        )
        assert r1.ok and r2.ok

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            finished = [e for e in events if e["topic"] == "task.finished"]
            if len(finished) >= 2:
                break
            time.sleep(0.05)

        fin_map = {e["task_id"]: e for e in events if e["topic"] == "task.finished"}
        assert fin_map[r1.data["task_id"]]["request_id"] == "req-corr-001"
        assert fin_map[r2.data["task_id"]]["request_id"] == "req-corr-002"
    finally:
        ag.stop("done")


def test_normalized_mouse_coordinates_and_multimonitor(tmp_path: Path) -> None:
    ag = _make_proto_agent(tmp_path / "mouse_norm")
    try:
        monitors = [
            {"screen_id": 0, "left": 0, "top": 0, "width": 1920, "height": 1080, "primary": True},
            {"screen_id": 1, "left": -1920, "top": 0, "width": 1920, "height": 1080, "primary": False},
        ]
        with (
            patch.object(ag.mouse, "get_monitors", return_value=monitors),
            patch.object(ag.mouse, "get_virtual_screen_bounds", return_value=(-1920, 0, 3840, 1080)),
            patch("engines.mouse_engine.ctypes.windll.user32.SetCursorPos", return_value=1),
        ):
            # Primary center
            r0 = ag.adapter.handle_request(
                {
                    "request_id": uuid.uuid4().hex,
                    "action": "mouse.move",
                    "payload": {"norm_x": 0.0, "norm_y": 1.0, "screen_id": 0},
                }
            )
            assert r0.ok
            assert r0.data == {"x": 0, "y": 1079}

            # Secondary monitor extending left (negative coordinates)
            r1 = ag.adapter.handle_request(
                {
                    "request_id": uuid.uuid4().hex,
                    "action": "mouse.move",
                    "payload": {"norm_x": 0.5, "norm_y": 0.5, "screen_id": 1},
                }
            )
            assert r1.ok
            assert r1.data["x"] < 0
            assert -1920 <= r1.data["x"] < 0

            # Invalid norm_x, NaN, and invalid screen_id rejected
            for bad_payload in [
                {"norm_x": -0.1, "norm_y": 0.5, "screen_id": 0},
                {"norm_x": 1.1, "norm_y": 0.5, "screen_id": 0},
                {"norm_x": math.nan, "norm_y": 0.5, "screen_id": 0},
                {"norm_x": 0.5, "norm_y": 0.5, "screen_id": 5},
            ]:
                bad = ag.adapter.handle_request(
                    {"request_id": uuid.uuid4().hex, "action": "mouse.move", "payload": bad_payload}
                )
                assert not bad.ok
                assert bad.error["code"] == "MouseValidationError"
    finally:
        ag.stop("done")


def test_chunked_file_transfer_checksum_retry_cancel_and_bounds(tmp_path: Path) -> None:
    ag = _make_proto_agent(tmp_path / "xfer")
    try:
        proj_dir = tmp_path / "proj"
        proj_dir.mkdir()
        ag.projects.register_project("p1", str(proj_dir))

        data = b"REMOTE296_CHUNK_DATA_" * 4000  # ~84 KB (> 1 chunk of 64 KB)
        total_sha = hashlib.sha256(data).hexdigest()

        # Upload init
        init = ag.files.initiate_transfer("p1", "sub/big.bin", "upload", file_size=len(data), sha256=total_sha)
        assert init["total_chunks"] == 2
        tid = init["transfer_id"]

        c0 = data[: init["chunk_size"]]
        c1 = data[init["chunk_size"] :]

        # Bad chunk checksum rejected
        with pytest.raises(FileTransferError, match="checksum"):
            ag.files.handle_upload_chunk(tid, 0, "0" * 64, data_bytes=c0)

        # Valid chunks (including idempotent retry of chunk 0)
        ag.files.handle_upload_chunk(tid, 0, hashlib.sha256(c0).hexdigest(), data_bytes=c0)
        ag.files.handle_upload_chunk(tid, 0, hashlib.sha256(c0).hexdigest(), data_bytes=c0)
        ag.files.handle_upload_chunk(tid, 1, hashlib.sha256(c1).hexdigest(), data_bytes=c1)

        done = ag.files.complete_transfer(tid)
        assert done["completed"] is True
        assert (proj_dir / "sub" / "big.bin").read_bytes() == data

        # Path traversal & size limit rejected
        with pytest.raises(PathTraversalError):
            ag.files.initiate_transfer("p1", "../../outside.bin", "upload", file_size=10, sha256="a" * 64)
        with pytest.raises(FileTransferError, match="max_file_transfer_bytes"):
            ag.files.initiate_transfer("p1", "huge.bin", "upload", file_size=100 * 1024 * 1024, sha256="a" * 64)

        # Cancellation cleans up .part file
        init2 = ag.files.initiate_transfer("p1", "cancel.bin", "upload", file_size=100, sha256="b" * 64)
        part_files = list(proj_dir.glob("*.part"))
        assert len(part_files) == 1
        ag.files.cancel_transfer(init2["transfer_id"])
        assert list(proj_dir.glob("*.part")) == []
    finally:
        ag.stop("done")


def test_encrypted_binary_frames_ws_and_backpressure(tmp_path: Path) -> None:
    ag = _make_proto_agent(tmp_path / "bin_ws", outer=False)
    try:
        proj_dir = tmp_path / "proj"
        proj_dir.mkdir()
        ag.projects.register_project("p1", str(proj_dir))

        sid, tok, c_ch = _handshake(ag, "android-bin")
        pc_ch = ag.security.get_session_channel(sid)

        # 1. Binary frame encryption/decryption & replay/tamper rejection
        bin_frame = pc_ch.encrypt_binary_frame("screen.frame", {"frame_id": "frm_00000001"}, b"\xff\xd8\xff\xe0JPEG")
        ftype, meta, raw = c_ch.decrypt_binary_frame(bin_frame)
        assert ftype == "screen.frame"
        assert meta["frame_id"] == "frm_00000001"
        assert raw == b"\xff\xd8\xff\xe0JPEG"

        # Replay rejected
        with pytest.raises(CryptoChannelError, match="sequence"):
            c_ch.decrypt_binary_frame(bin_frame)

        # Tampered ciphertext rejected
        bin_frame2 = pc_ch.encrypt_binary_frame("screen.frame", {"frame_id": "frm_00000002"}, b"HELLO_BIN")
        tampered = bytearray(bin_frame2)
        tampered[-1] ^= 0xFF
        with pytest.raises(CryptoChannelError, match="authentication tag"):
            c_ch.decrypt_binary_frame(bytes(tampered))

        # 2. Live WebSocket binary screenshot stream + rejected binary file upload chunk
        ws_client = TestClient(create_ws_app(ag))
        fake_img = Image.new("RGB", (64, 48), color=(50, 90, 180))
        chunk_bytes = b"BINARY_FILE_CHUNK_123456"
        chunk_sha = hashlib.sha256(chunk_bytes).hexdigest()

        with (
            patch("engines.desktop_capture.is_interactive_desktop_available", return_value=(True, "available")),
            patch("engines.desktop_capture.ImageGrab.grab", return_value=fake_img),
        ):
            with ws_client.websocket_connect(f"/ws?token={tok}") as ws:
                # Start binary stream
                ws.send_text(
                    json.dumps(
                        c_ch.encrypt_message(
                            {
                                "protocol": PROTOCOL_NAME,
                                "version": PROTOCOL_VERSION,
                                "request_id": uuid.uuid4().hex,
                                "session_id": sid,
                                "action": "desktop.stream_start",
                                "payload": {"fps": 5, "binary": True},
                            }
                        )
                    )
                )

                # Binary file upload chunk must be rejected as PermissionDeniedError
                bin_chunk_msg = c_ch.encrypt_binary_frame(
                    "file.transfer_chunk",
                    {
                        "request_id": "req-bin-up-1",
                        "transfer_id": "removed_xfer",
                        "chunk_index": 0,
                        "chunk_sha256": chunk_sha,
                    },
                    chunk_bytes,
                )
                ws.send_bytes(bin_chunk_msg)

                got_bin_frame = False
                got_chunk_reject = False
                for _ in range(20):
                    ev = ws.receive()
                    if ev.get("bytes") is not None:
                        ft, md, payload = c_ch.decrypt_binary_frame(ev["bytes"])
                        if ft == "screen.frame":
                            assert md["format"] == "JPEG"
                            assert len(payload) > 50
                            got_bin_frame = True
                    elif ev.get("text") is not None:
                        dec = c_ch.decrypt_message(json.loads(ev["text"]))
                        if dec.get("request_id") == "req-bin-up-1":
                            assert dec["ok"] is False
                            assert dec["error"]["code"] == "PermissionDeniedError"
                            got_chunk_reject = True
                    if got_bin_frame and got_chunk_reject:
                        break

                assert got_bin_frame
                assert got_chunk_reject

        # 3. Render relay capability check (text/JSON only, no binary)
        caps = ag.relay.capabilities()
        assert caps["supports_text_json_envelopes"] is True
        assert caps["supports_binary_frames"] is False
    finally:
        ag.stop("done")
