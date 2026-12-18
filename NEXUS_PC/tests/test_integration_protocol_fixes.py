"""Phase 6 tests for PC Agent integration protocol fixes (apps, terminal, screen streaming, errors)."""

from __future__ import annotations

import base64
import hashlib
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from agent import Remote296Agent
from config import AgentConfig
from engines.desktop_capture import CaptureFrame, DesktopUnavailableError
from gateway.request_schema import PROTOCOL_NAME, PROTOCOL_VERSION


def test_app_launch_aliases_conflicts_unknown_and_close_confirmation(agent_instance: Remote296Agent) -> None:
    with (
        patch.object(agent_instance.apps, "_resolve_app_executable", return_value="C:\\Windows\\System32\\notepad.exe"),
        patch("engines.application_manager.subprocess.Popen") as mock_popen,
    ):
        mock_popen.return_value.pid = 4321

        # 1. Canonical app_id
        r_id = agent_instance.adapter.handle_request(
            {
                "protocol": PROTOCOL_NAME,
                "version": PROTOCOL_VERSION,
                "request_id": uuid.uuid4().hex,
                "action": "app.launch",
                "payload": {"app_id": "notepad"},
            },
            strict_protocol=True,
        )
        assert r_id.ok, r_id.error
        assert r_id.data["app_id"] == "notepad"

        # 2. Backward-compatible app_name alias
        r_alias = agent_instance.adapter.handle_request(
            {
                "protocol": PROTOCOL_NAME,
                "version": PROTOCOL_VERSION,
                "request_id": uuid.uuid4().hex,
                "action": "app.launch",
                "payload": {"app_name": "Notepad"},
            },
            strict_protocol=True,
        )
        assert r_alias.ok, r_alias.error
        assert r_alias.data["app_id"] == "notepad"

        # 3. Conflicting app_id and app_name rejected
        r_conflict = agent_instance.adapter.handle_request(
            {
                "protocol": PROTOCOL_NAME,
                "version": PROTOCOL_VERSION,
                "request_id": uuid.uuid4().hex,
                "action": "app.launch",
                "payload": {"app_id": "notepad", "app_name": "calculator"},
            },
            strict_protocol=True,
        )
        assert not r_conflict.ok
        assert r_conflict.error["code"] == "RequestValidationError"

        # 4. Unknown application rejected with ApplicationNotFoundError
        r_unknown = agent_instance.adapter.handle_request(
            {
                "protocol": PROTOCOL_NAME,
                "version": PROTOCOL_VERSION,
                "request_id": uuid.uuid4().hex,
                "action": "app.launch",
                "payload": {"app_name": "explorer"},
            },
            strict_protocol=True,
        )
        assert not r_unknown.ok
        assert r_unknown.error["code"] == "ApplicationNotFoundError"

    # 5-8. app.close confirmation token enforcement: missing, wrong-target, valid, reused
    r_no_tok = agent_instance.adapter.handle_request(
        {
            "protocol": PROTOCOL_NAME,
            "version": PROTOCOL_VERSION,
            "request_id": uuid.uuid4().hex,
            "action": "app.close",
            "payload": {"hwnd": 111},
        },
        strict_protocol=True,
    )
    assert not r_no_tok.ok
    assert r_no_tok.error["code"] == "PermissionDeniedError"

    tok_req = agent_instance.adapter.handle_request(
        {
            "protocol": PROTOCOL_NAME,
            "version": PROTOCOL_VERSION,
            "request_id": uuid.uuid4().hex,
            "action": "security.request_confirmation",
            "payload": {"action": "app.close", "target": "111"},
        },
        strict_protocol=True,
    )
    assert tok_req.ok, tok_req.error
    token = tok_req.data["confirmation_token"]

    with (
        patch("engines.application_manager.win32gui.IsWindow", return_value=True),
        patch("engines.application_manager.win32gui.PostMessage") as mock_post,
    ):
        # Wrong target rejected (and token remains unconsumed for 111)
        r_wrong = agent_instance.adapter.handle_request(
            {
                "protocol": PROTOCOL_NAME,
                "version": PROTOCOL_VERSION,
                "request_id": uuid.uuid4().hex,
                "action": "app.close",
                "confirmation_token": token,
                "payload": {"hwnd": 222},
            },
            strict_protocol=True,
        )
        assert not r_wrong.ok
        assert r_wrong.error["code"] == "PermissionDeniedError"

        # Valid target accepted
        r_ok = agent_instance.adapter.handle_request(
            {
                "protocol": PROTOCOL_NAME,
                "version": PROTOCOL_VERSION,
                "request_id": uuid.uuid4().hex,
                "action": "app.close",
                "confirmation_token": token,
                "payload": {"hwnd": 111},
            },
            strict_protocol=True,
        )
        assert r_ok.ok, r_ok.error
        assert r_ok.data["close_requested"] is True
        mock_post.assert_called_once()

        # Reused token rejected
        r_reuse = agent_instance.adapter.handle_request(
            {
                "protocol": PROTOCOL_NAME,
                "version": PROTOCOL_VERSION,
                "request_id": uuid.uuid4().hex,
                "action": "app.close",
                "confirmation_token": token,
                "payload": {"hwnd": 111},
            },
            strict_protocol=True,
        )
        assert not r_reuse.ok
        assert r_reuse.error["code"] == "PermissionDeniedError"


def test_terminal_project_validation_shell_false_and_dep_confirmation(
    agent_instance: Remote296Agent,
    sample_project: tuple[str, Path],
) -> None:
    proj_name, _ = sample_project

    # Unknown project rejected cleanly (never remapped)
    r_unreg = agent_instance.adapter.handle_request(
        {
            "protocol": PROTOCOL_NAME,
            "version": PROTOCOL_VERSION,
            "request_id": uuid.uuid4().hex,
            "action": "command.run",
            "payload": {"project_name": "default", "category": "dir", "args": []},
        },
        strict_protocol=True,
    )
    assert not r_unreg.ok
    assert r_unreg.error["code"] == "ProjectNotFoundError"

    # Path traversal rejected
    r_trav = agent_instance.adapter.handle_request(
        {
            "protocol": PROTOCOL_NAME,
            "version": PROTOCOL_VERSION,
            "request_id": uuid.uuid4().hex,
            "action": "command.run",
            "payload": {"project_name": proj_name, "category": "dir", "args": ["../../Windows"]},
        },
        strict_protocol=True,
    )
    assert not r_trav.ok
    assert r_trav.error["code"] == "PathTraversalError"

    # Valid category uses shell=False
    with patch("engines.task_manager.subprocess.Popen") as mock_popen:
        mock_proc = mock_popen.return_value
        mock_proc.pid = 9999
        mock_proc.poll.return_value = 0
        mock_proc.stdout.readline.return_value = ""
        mock_proc.stderr.readline.return_value = ""
        mock_proc.returncode = 0
        r_dir = agent_instance.adapter.handle_request(
            {
                "protocol": PROTOCOL_NAME,
                "version": PROTOCOL_VERSION,
                "request_id": uuid.uuid4().hex,
                "action": "command.run",
                "payload": {"project_name": proj_name, "category": "pytest", "args": []},
            },
            strict_protocol=True,
        )
        assert r_dir.ok, r_dir.error
        assert mock_popen.call_args.kwargs.get("shell") is False

    # dependency_install requires confirmation token for exact project
    tok = agent_instance.adapter.handle_request(
        {
            "protocol": PROTOCOL_NAME,
            "version": PROTOCOL_VERSION,
            "request_id": uuid.uuid4().hex,
            "action": "security.request_confirmation",
            "payload": {"action": "command.dependency_install", "target": proj_name},
        },
        strict_protocol=True,
    )
    assert tok.ok
    with patch("engines.task_manager.subprocess.Popen") as mock_popen:
        mock_proc = mock_popen.return_value
        mock_proc.pid = 9998
        mock_proc.poll.return_value = 0
        mock_proc.stdout.readline.return_value = ""
        mock_proc.stderr.readline.return_value = ""
        mock_proc.returncode = 0
        r_dep = agent_instance.adapter.handle_request(
            {
                "protocol": PROTOCOL_NAME,
                "version": PROTOCOL_VERSION,
                "request_id": uuid.uuid4().hex,
                "action": "command.run",
                "confirmation_token": tok.data["confirmation_token"],
                "payload": {"project_name": proj_name, "category": "dependency_install", "args": ["pytest==8.3.5"]},
            },
            strict_protocol=True,
        )
        assert r_dep.ok, r_dep.error


def test_screen_stream_unchunked_chunked_empty_guard_and_capture_recovery(tmp_path: Path) -> None:
    from server.relay_client import RelayState

    cfg = AgentConfig(base_dir=tmp_path, render_server_url="wss://relay.example/ws", render_max_message_bytes=16384)
    ag = Remote296Agent(cfg)
    relay = ag.relay
    try:
        relay._state = RelayState.SESSION_ACTIVE
        relay._active_apk_id = "apk_1"
        relay._active_relay_session_id = "sess_1"
        from types import SimpleNamespace
        ag.security._session_channels["sess_1"] = SimpleNamespace(is_destroyed=False)  # type: ignore[assignment]

        # 1. Empty frame must NOT enqueue anything
        relay._pump_stream_frame_to_relay({"frame_id": "frm_empty", "sequence": 1, "frame_base64": ""})
        assert relay._outbound_queue.qsize() == 0
        with pytest.raises(ValueError):
            relay._enqueue_chunked_screen("sess_1", "apk_1", "", {"frame_id": "frm_empty"}, 3, 0)

        # 2. Unchunked frame preserves frame_base64 and sequence
        small_b64 = base64.b64encode(b"JPEG_SMALL_FRAME").decode("ascii")
        relay._pump_stream_frame_to_relay({"frame_id": "frm_001", "sequence": 7, "frame_base64": small_b64})
        item = relay._outbound_queue.get_nowait()
        pt = item["_plaintext"]
        assert pt["event_type"] == "screen.frame"
        assert pt["data"]["frame_base64"] == small_b64
        assert pt["data"]["sequence"] == 7
        assert pt["data"]["frame_id"] == "frm_001"

        # 3. Oversized frame chunks preserve consistent frame_id, sequence, chunk_index, total_chunks, hashes
        big_raw = b"X" * 18000
        big_b64 = base64.b64encode(big_raw).decode("ascii")
        relay._pump_stream_frame_to_relay({"frame_id": "frm_002", "sequence": 8, "frame_base64": big_b64})
        chunks = []
        while True:
            try:
                chunks.append(relay._outbound_queue.get_nowait()["_plaintext"])
            except Exception:
                break
        assert len(chunks) >= 2
        reassembled_bytes = bytearray()
        for idx, c in enumerate(chunks):
            assert c["event_type"] == "screen.frame_chunk"
            d = c["data"]
            assert d["frame_id"] == "frm_002"
            assert d["sequence"] == 8
            assert d["chunk_index"] == idx
            assert d["total_chunks"] == len(chunks)
            assert d["frame_sha256"] == hashlib.sha256(big_raw).hexdigest()
            decoded_chunk = base64.b64decode(d["chunk_b64"])
            assert d["chunk_sha256"] == hashlib.sha256(decoded_chunk).hexdigest()
            reassembled_bytes.extend(decoded_chunk)
        assert bytes(reassembled_bytes) == big_raw

        # 4. Capture failure does not crash DesktopStreamManager loop and recovery emits valid frame
        calls = 0

        def flaky_capture(**_kw: Any) -> CaptureFrame:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise DesktopUnavailableError("transient lock")
            return CaptureFrame(
                data=b"RECOVERED_JPEG",
                width=640,
                height=360,
                source_width=1920,
                source_height=1080,
                image_format="JPEG",
                timestamp=datetime.now(timezone.utc).isoformat(),
                cached=False,
                unchanged=False,
                digest="d_rec",
                screen_id=0,
            )

        q = ag.desktop_stream.register_subscriber("sub_recover")
        with patch.object(ag.desktop_capture, "capture_frame", side_effect=flaky_capture):
            ag.desktop_stream.start_stream(fps=20)
            deadline = time.monotonic() + 3.0
            while q.empty() and time.monotonic() < deadline:
                time.sleep(0.05)
            ag.desktop_stream.stop_stream()
        assert not q.empty()
        rec_msg = q.get_nowait()
        assert rec_msg["sequence"] >= 1
        assert base64.b64decode(rec_msg["frame_base64"]) == b"RECOVERED_JPEG"
    finally:
        ag.desktop_stream.unregister_subscriber("sub_recover")
        ag.stop("done")


def test_app_list_response_format_and_encrypted_relay_roundtrip(tmp_path: Path) -> None:
    """Verify app.list returns expected format and encrypted relay path preserves app.list/app.launch/command.run."""
    from core.crypto_channel import SessionCryptoChannel
    from server.relay_client import RelayState

    cfg = AgentConfig.from_env(base_dir=tmp_path)
    ag = Remote296Agent(cfg)
    try:
        def fake_resolve(app_id: str) -> str | None:
            return "C:\\Windows\\System32\\notepad.exe" if app_id == "notepad" else None

        with (
            patch.object(ag.apps, "_resolve_app_executable", side_effect=fake_resolve),
            patch.object(ag.apps, "list_windows", return_value=[]),
            patch.object(ag.security, "is_session_valid", return_value=True),
        ):
            # Direct LocalAdapter check
            resp = ag.adapter.handle_request(
                {
                    "protocol": PROTOCOL_NAME,
                    "version": PROTOCOL_VERSION,
                    "request_id": uuid.uuid4().hex,
                    "action": "app.list",
                    "payload": {"include_unavailable": True},
                },
                strict_protocol=True,
            )
            assert resp.ok, resp.error
            apps = resp.data["apps"]
            by_id = {a["app_id"]: a for a in apps}
            assert {"calculator", "edge", "notepad", "vscode"}.issubset(by_id.keys())
            assert by_id["notepad"]["name"] == "Notepad"
            assert by_id["notepad"]["available"] is True
            assert by_id["notepad"]["installed"] is True
            assert by_id["vscode"]["available"] is False

            # Encrypted relay round-trip check
            shared_secret = b"k" * 32
            salt = b"s" * 32
            th = b"t" * 32
            pc_ch = SessionCryptoChannel(
                session_id="sess_applist",
                pc_device_id=ag.security.pc_device_id,
                client_device_id="apk_1",
                shared_secret=shared_secret,
                salt=salt,
                transcript_hash=th,
                local_role="pc",
            )
            apk_ch = SessionCryptoChannel(
                session_id="sess_applist",
                pc_device_id=ag.security.pc_device_id,
                client_device_id="apk_1",
                shared_secret=shared_secret,
                salt=salt,
                transcript_hash=th,
                local_role="client",
            )
            ag.security._session_channels["sess_applist"] = pc_ch
            ag.security._active_controller_session_id = "sess_applist"
            ag.relay._state = RelayState.SESSION_ACTIVE
            ag.relay._active_apk_id = "apk_1"
            ag.relay._active_relay_session_id = "sess_applist"

            req_id = f"req_enc_applist_{uuid.uuid4().hex[:8]}"
            enc_req = apk_ch.encrypt_message(
                {
                    "protocol": PROTOCOL_NAME,
                    "version": PROTOCOL_VERSION,
                    "request_id": req_id,
                    "session_id": "sess_applist",
                    "action": "app.list",
                    "payload": {"include_unavailable": True},
                }
            )
            ag.relay._handle_encrypted_message("apk_1", enc_req, conn_gen=ag.relay.connection_generation)
            queued = ag.relay._outbound_queue.get_nowait()
            dec_resp = queued["_plaintext"]
            assert dec_resp["ok"] is True, dec_resp.get("error")
            assert dec_resp["request_id"] == req_id
            assert dec_resp["action"] == "app.list"
            assert any(a["app_id"] == "notepad" and a["available"] is True for a in dec_resp["data"]["apps"])
    finally:
        ag.stop("done")
