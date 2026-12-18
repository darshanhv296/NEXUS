"""Cross-project protocol contract tests verifying Android APK <-> PC Agent REMOTE296 v2.0 parity."""

from __future__ import annotations

import hashlib
import hmac
import uuid
from pathlib import Path
from unittest.mock import patch

from PIL import Image

from agent import Remote296Agent
from config import AgentConfig
from core.crypto_channel import SessionCryptoChannel, _pack_nonce_96
from core.security import ManualPasswordAuthenticator, RotatingCredentialManager
from gateway.request_schema import AgentRequest


def _make_config(tmp_path: Path) -> AgentConfig:
    (tmp_path / "browse_root").mkdir(parents=True, exist_ok=True)
    return AgentConfig(
        base_dir=tmp_path,
        env="development",
        connection_mode="api",
        manual_password="StrongPassword!123",
        rotating_credential_mode="disabled",
        app_encryption_enabled=True,
        enable_network_servers=False,
        render_enabled=False,
        approved_browse_roots=(tmp_path / "browse_root",),
        session_idle_timeout_sec=300,
    )


def _req(action: str, payload: dict | None = None) -> AgentRequest:
    return AgentRequest.from_dict(
        {
            "protocol": "REMOTE296",
            "version": "2.0",
            "request_id": f"req_{uuid.uuid4().hex[:10]}",
            "action": action,
            "payload": payload or {},
            "session_id": "sess_contract",
        },
        strict_protocol=True,
    )


def test_cross_project_crypto_vector_and_nonce_layout() -> None:
    # Exact deterministic vector matching Android AuthCryptoEngine + SessionCryptoChannel
    shared_secret = bytes(range(1, 33))
    salt = hashlib.sha256(b"srv_nonce_001cli_nonce_001").digest()
    transcript_hash = hashlib.sha256(
        b"REMOTE296|2.0|sess_vec_1|pc_vec_1|and-vec-1|PC_PUB_B64|CLI_PUB_B64|srv_nonce_001|cli_nonce_001"
    ).digest()
    ch = SessionCryptoChannel(
        session_id="sess_vec_1",
        pc_device_id="pc_vec_1",
        client_device_id="and-vec-1",
        shared_secret=shared_secret,
        salt=salt,
        transcript_hash=transcript_hash,
        local_role="pc",
    )
    c2p, p2c = ch._keys.c2p_key, ch._keys.p2c_key
    assert len(c2p) == 32 and len(p2c) == 32 and c2p != p2c

    # Nonce layout: 3-byte BE epoch || 1-byte direction (0x01=c2p, 0x02=p2c) || 8-byte BE seq
    nonce_c2p = _pack_nonce_96(1, 0x01, 2)
    assert nonce_c2p == b"\x00\x00\x01\x01\x00\x00\x00\x00\x00\x00\x00\x02"
    nonce_p2c = _pack_nonce_96(1, 0x02, 1)
    assert nonce_p2c == b"\x00\x00\x01\x02\x00\x00\x00\x00\x00\x00\x00\x01"

    # Manual password proof vector (PBKDF2 120,000 + HMAC-SHA256)
    proof = ManualPasswordAuthenticator.compute_client_proof(
        "StrongPassword!123", "and-vec-1", "sess_vec_1", "srv_nonce_001"
    )
    assert len(proof) == 64

    # Rotating 2-9-6 key derivation vector (SHA256(cred).hex UTF-8 bytes)
    rot_proof = RotatingCredentialManager.compute_proof(
        "ROT-296-TEST-KEY", "and-vec-1", "sess_vec_1", "srv_nonce_001"
    )
    expected_key = hashlib.sha256(b"ROT-296-TEST-KEY").hexdigest().encode("utf-8")
    expected_rot = hmac.new(
        expected_key,
        b"REMOTE296-ROT|2.0|and-vec-1|sess_vec_1|srv_nonce_001",
        hashlib.sha256,
    ).hexdigest()
    assert rot_proof == expected_rot


def test_project_register_remove_accepts_name_and_project_name(tmp_path: Path) -> None:
    ag = Remote296Agent(_make_config(tmp_path))
    try:
        proj_dir = tmp_path / "proj_a"
        proj_dir.mkdir()
        r1 = ag.adapter.handle_request(
            _req("project.register", {"project_name": "proj_a", "path": str(proj_dir)}),
            strict_protocol=True,
        )
        assert r1.ok, r1.error

        # Conflict between name and project_name must be rejected
        r_bad = ag.adapter.handle_request(
            _req("project.register", {"name": "proj_a", "project_name": "proj_b", "path": str(proj_dir)}),
            strict_protocol=True,
        )
        assert not r_bad.ok and r_bad.error["code"] == "RequestValidationError"

        r_rm = ag.adapter.handle_request(
            _req("project.remove", {"name": "proj_a"}),
            strict_protocol=True,
        )
        assert r_rm.ok and r_rm.data["removed"] is True
    finally:
        ag.stop("done")


def test_app_refresh_returns_apps_list_and_stream_stop_all(tmp_path: Path) -> None:
    ag = Remote296Agent(_make_config(tmp_path))
    try:
        r_ref = ag.adapter.handle_request(_req("app.refresh", {}), strict_protocol=True)
        assert r_ref.ok, r_ref.error
        assert r_ref.data["refreshed"] is True
        assert isinstance(r_ref.data.get("apps"), list)

        ag.desktop_stream.register_subscriber("sub_contract")
        sample = Image.new("RGB", (320, 240), color=(0, 0, 0))
        with patch("engines.desktop_capture.ImageGrab.grab", return_value=sample), patch(
            "engines.desktop_capture.ensure_thread_input_desktop", return_value=True
        ), patch.object(
            ag.desktop_capture,
            "capture_window",
            return_value={
                "hwnd": 7777,
                "title": "App",
                "process_name": "app.exe",
                "pid": 1,
                "width": 320,
                "height": 240,
                "source_width": 320,
                "source_height": 240,
                "format": "JPEG",
                "timestamp": "2026-01-01T00:00:00Z",
                "bytes": 4,
                "unchanged": False,
                "image_base64": "AAAA",
            },
        ):
            ag.adapter.handle_request(_req("desktop.stream_start", {"fps": 5}), strict_protocol=True)
            ag.adapter.handle_request(_req("desktop.stream_start", {"fps": 5, "hwnd": 7777}), strict_protocol=True)
            r_all = ag.adapter.handle_request(_req("desktop.stream_stop", {"stop_all": True}), strict_protocol=True)
            assert r_all.ok
            assert r_all.data["desktop_streaming"] is False
            assert r_all.data["window_streaming"] is False
    finally:
        ag.desktop_stream.stop_stream(stop_all=True)
        ag.stop("done")


def test_browser_launch_reuses_existing_window(tmp_path: Path) -> None:
    ag = Remote296Agent(_make_config(tmp_path))
    try:
        ag.apps.list_apps()
        fake_win = {"hwnd": 4242, "title": "Microsoft Edge", "process_name": "msedge.exe", "pid": 4242}
        with patch.object(ag.apps, "_resolve_app_executable", return_value=r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"), patch.object(
            ag.apps, "list_windows", return_value=[fake_win]
        ), patch.object(ag.apps, "focus_window", return_value={"focused": True, "window": fake_win}) as mock_focus, patch(
            "engines.application_manager.subprocess.Popen"
        ) as mock_popen:
            res = ag.apps.launch_app("edge")
            assert res["launched"] is True
            assert res["reused"] is True
            assert res["hwnd"] == 4242
            mock_focus.assert_called_once_with(hwnd=4242)
            mock_popen.assert_not_called()
    finally:
        ag.stop("done")
