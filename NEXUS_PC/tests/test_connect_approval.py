"""Regression tests for PC connection approval, TTL expiration, localhost API, and CLI."""

from __future__ import annotations

import asyncio
import base64
import queue
import threading
import urllib.error
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from fastapi.testclient import TestClient

import cli
from agent import Remote296Agent
from config import AgentConfig
from core.crypto_channel import SessionCryptoChannel, compute_handshake_transcript_hash
from core.manual_auth import ManualPasswordAuthenticator
from core.rotating_auth import RotatingCredentialManager
from server.http_server import create_http_app
from server.relay_client import (
    PENDING_CONNECT_TTL_SEC,
    PendingConnectExpiredError,
    PendingConnectValidationError,
    RelayState,
)


def _make_agent(
    tmp_path: Path, *, auto_approve: bool = False, auto_approve_paired: bool = False
) -> Remote296Agent:
    base = tmp_path / "agent_root"
    base.mkdir(parents=True, exist_ok=True)
    pass_file = base / "pass.txt"
    pass_file.write_text("ALPHA-111\nBRAVO-222\nCHARLIE-333\nDELTA-444\n", encoding="utf-8")
    cfg = AgentConfig(
        base_dir=base,
        storage_dir=base / "storage",
        logs_dir=base / "storage" / "logs",
        task_logs_dir=base / "storage" / "logs" / "tasks",
        database_dir=base / "storage" / "database",
        database_path=base / "storage" / "database" / "remote296.db",
        captures_dir=base / "storage" / "captures",
        secrets_dir=base / "storage" / "secrets",
        keystore_file=base / "storage" / ".keystore",
        env="development",
        connection_mode="render",
        manual_password="StrongManualPassword99!",
        rotating_password_file=pass_file,
        rotating_credential_mode="enabled",
        rotating_policy="dynamic_296",
        app_encryption_enabled=True,
        enable_network_servers=False,
        render_enabled=True,
        render_server_url="ws://127.0.0.1:29999/ws",
        render_device_id="pc_296_TEST_APPROVAL",
        render_auto_approve_connect=auto_approve,
        render_auto_approve_paired=auto_approve_paired,
    )
    return Remote296Agent(config=cfg)


def _pair_apk(agent: Remote296Agent, apk_id: str = "apk_test_1", apk_name: str = "Pixel 9"):
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_b64 = base64.b64encode(priv.public_key().public_bytes_raw()).decode("ascii")
    agent.security.register_relay_pairing(
        device_id=apk_id,
        device_name=apk_name,
        ed25519_public_key_b64=pub_b64,
    )
    return priv, pub_b64


def _inject_connect_request(
    agent: Remote296Agent,
    *,
    apk_id: str,
    apk_name: str,
    apk_pub_b64: str,
    pc_id: str | None = None,
    request_id: str | None = "req_conn_001",
    client_nonce: str | None = "cli_nonce_123456",
) -> None:
    payload: dict[str, Any] = {}
    if client_nonce is not None:
        payload["client_nonce"] = client_nonce
    if request_id is not None:
        payload["request_id"] = request_id
    if pc_id is not None:
        payload["pc_id"] = pc_id
    msg: dict[str, Any] = {
        "type": "connect_request",
        "apk_id": apk_id,
        "apk_name": apk_name,
        "apk_public_key": apk_pub_b64,
        "payload": payload,
    }
    if pc_id is not None:
        msg["pc_id"] = pc_id
    if request_id is not None:
        msg["request_id"] = request_id
    with agent.relay._lock:
        agent.relay._authenticated = True
        agent.relay._connected = True
        agent.relay._state = RelayState.WAITING_FOR_DEVICE
    asyncio.run(agent.relay._handle_relay_message(msg, agent.relay.connection_generation))


def _drain_outbound(agent: Remote296Agent) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    while True:
        try:
            items.append(agent.relay._outbound_queue.get_nowait())
        except queue.Empty:
            break
    return items


def test_1_to_3_pending_list_approve_and_reject(tmp_path: Path) -> None:
    ag = _make_agent(tmp_path)
    try:
        _, pub1 = _pair_apk(ag, "apk_1", "Pixel One")
        _inject_connect_request(
            ag,
            apk_id="apk_1",
            apk_name="Pixel One",
            apk_pub_b64=pub1,
            pc_id=ag.security.pc_device_id,
            request_id="req_1",
        )

        # 1. Pending connection listing
        app = create_http_app(ag)
        client = TestClient(app)
        r_list = client.get("/api/v1/relay/connect/pending")
        assert r_list.status_code == 200
        body = r_list.json()
        assert body["count"] == 1
        assert body["pending"][0]["apk_id"] == "apk_1"
        assert body["pending"][0]["apk_name"] == "Pixel One"
        assert body["pending"][0]["pc_id"] == ag.security.pc_device_id
        assert body["pending"][0]["request_id"] == "req_1"
        assert 1 <= body["pending"][0]["expires_in_sec"] <= int(PENDING_CONNECT_TTL_SEC)

        # 2. Approval of valid pending request
        r_app = client.post(
            "/api/v1/relay/connect/approve",
            json={"apk_id": "apk_1", "pc_id": ag.security.pc_device_id, "request_id": "req_1"},
        )
        assert r_app.status_code == 200
        assert r_app.json()["accepted"] is True
        assert ag.relay.list_pending_connects() == []
        out = _drain_outbound(ag)
        assert any(m.get("type") == "connect_accepted" and m.get("apk_id") == "apk_1" for m in out)

        # 3. Rejection of valid pending request
        _, pub2 = _pair_apk(ag, "apk_2", "Pixel Two")
        _inject_connect_request(
            ag,
            apk_id="apk_2",
            apk_name="Pixel Two",
            apk_pub_b64=pub2,
            pc_id=ag.security.pc_device_id,
            request_id="req_2",
        )
        r_rej = client.post(
            "/api/v1/relay/connect/reject",
            json={"apk_id": "apk_2", "reason": "user_declined", "request_id": "req_2"},
        )
        assert r_rej.status_code == 200
        assert r_rej.json()["rejected"] is True
        out2 = _drain_outbound(ag)
        assert any(
            m.get("type") == "connect_rejected" and m.get("apk_id") == "apk_2" and m.get("reason") == "user_declined"
            for m in out2
        )
    finally:
        ag.stop("done")


def test_4_and_5_expiration_after_120s_and_expired_approval_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = [1000.0]
    monkeypatch.setattr("server.relay_client.time.monotonic", lambda: clock[0])

    ag = _make_agent(tmp_path)
    try:
        _, pub1 = _pair_apk(ag, "apk_exp", "Expired Phone")
        _inject_connect_request(
            ag,
            apk_id="apk_exp",
            apk_name="Expired Phone",
            apk_pub_b64=pub1,
            pc_id=ag.security.pc_device_id,
            request_id="req_exp",
        )
        assert len(ag.relay.list_pending_connects()) == 1

        # Advance 121 seconds -> automatically purged & rejected
        clock[0] += 121.0
        assert ag.relay.list_pending_connects() == []
        out = _drain_outbound(ag)
        assert any(
            m.get("type") == "connect_rejected" and m.get("apk_id") == "apk_exp" and m.get("reason") == "expired"
            for m in out
        )

        # Approval of expired request must fail (PendingConnectExpiredError / HTTP 410)
        with pytest.raises(PendingConnectExpiredError):
            ag.relay.approve_connect_request("apk_exp", request_id="req_exp")

        client = TestClient(create_http_app(ag))
        r_app = client.post("/api/v1/relay/connect/approve", json={"apk_id": "apk_exp", "request_id": "req_exp"})
        assert r_app.status_code == 410
    finally:
        ag.stop("done")


def test_6_to_8_duplicate_approval_wrong_apk_pc_and_request_id(tmp_path: Path) -> None:
    ag = _make_agent(tmp_path)
    try:
        _, pub1 = _pair_apk(ag, "apk_dup", "Dup Phone")
        _inject_connect_request(
            ag,
            apk_id="apk_dup",
            apk_name="Dup Phone",
            apk_pub_b64=pub1,
            pc_id=ag.security.pc_device_id,
            request_id="req_dup",
        )
        client = TestClient(create_http_app(ag))

        # 8. Wrong PC ID or request ID rejected without consuming pending entry
        r_bad_pc = client.post(
            "/api/v1/relay/connect/approve",
            json={"apk_id": "apk_dup", "pc_id": "pc_wrong", "request_id": "req_dup"},
        )
        assert r_bad_pc.status_code == 400
        r_bad_req = client.post(
            "/api/v1/relay/connect/approve",
            json={"apk_id": "apk_dup", "pc_id": ag.security.pc_device_id, "request_id": "req_wrong"},
        )
        assert r_bad_req.status_code == 400
        assert len(ag.relay.list_pending_connects()) == 1

        # 6. First approval succeeds, duplicate fails safely (404)
        assert client.post("/api/v1/relay/connect/approve", json={"apk_id": "apk_dup"}).status_code == 200
        r_dup = client.post("/api/v1/relay/connect/approve", json={"apk_id": "apk_dup"})
        assert r_dup.status_code == 404

        # 7. Wrong / unknown APK ID is rejected (404)
        r_unknown = client.post("/api/v1/relay/connect/approve", json={"apk_id": "apk_unknown_xyz"})
        assert r_unknown.status_code == 404

        # Clear active slot via disconnect so impostor identity check is reached
        asyncio.run(
            ag.relay._handle_relay_message(
                {"type": "disconnect", "device_id": "apk_dup", "reason": "test_done"},
                ag.relay.connection_generation,
            )
        )

        # Wrong APK key on connect_request is also rejected upon approval
        _pair_apk(ag, "apk_impostor", "Impostor")
        other_pub = base64.b64encode(ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw()).decode("ascii")
        _inject_connect_request(
            ag,
            apk_id="apk_impostor",
            apk_name="Impostor",
            apk_pub_b64=other_pub,
            pc_id=ag.security.pc_device_id,
            request_id="req_imp",
        )
        r_imp = client.post("/api/v1/relay/connect/approve", json={"apk_id": "apk_impostor"})
        assert r_imp.status_code == 200
        assert r_imp.json()["accepted"] is False
        assert r_imp.json()["reason"] == "not_authorized"
    finally:
        ag.stop("done")


def test_9_non_loopback_http_client_rejected(tmp_path: Path) -> None:
    ag = _make_agent(tmp_path)
    try:
        app = create_http_app(ag)
        remote_client = TestClient(app, client=("192.168.1.55", 54321))
        assert remote_client.get("/api/v1/relay/connect/pending").status_code == 403
        assert remote_client.post("/api/v1/relay/connect/approve", json={"apk_id": "apk_1"}).status_code == 403
        assert remote_client.post("/api/v1/relay/connect/reject", json={"apk_id": "apk_1"}).status_code == 403
    finally:
        ag.stop("done")


def test_10_to_12_approval_requires_handshake_manual_auth_and_single_controller(tmp_path: Path) -> None:
    ag = _make_agent(tmp_path)
    try:
        apk_priv, pub1 = _pair_apk(ag, "apk_auth", "Auth Phone")
        _inject_connect_request(
            ag,
            apk_id="apk_auth",
            apk_name="Auth Phone",
            apk_pub_b64=pub1,
            pc_id=ag.security.pc_device_id,
            request_id="req_auth",
            client_nonce="cli_nonce_auth_1",
        )
        res = ag.relay.approve_connect_request("apk_auth")
        assert res["accepted"] is True

        # 10. Approval must NOT activate a session or bypass encrypted handshake
        assert ag.relay.get_status()["state"] == RelayState.AUTHENTICATION_REQUIRED.value
        assert ag.security.active_controller_session_id is None

        out = _drain_outbound(ag)
        accepted_msg = next(m for m in out if m.get("type") == "connect_accepted")
        hs = accepted_msg["payload"]
        session_id = hs["session_id"]

        # Derive client X25519 + SessionCryptoChannel
        c_xpriv = x25519.X25519PrivateKey.generate()
        c_xpub_b64 = base64.b64encode(c_xpriv.public_key().public_bytes_raw()).decode("ascii")
        sign_msg = (
            f"REMOTE296|2.0|{session_id}|apk_auth|{ag.security.pc_device_id}|"
            f"{c_xpub_b64}|{hs['server_nonce']}|cli_nonce_auth_1"
        ).encode("utf-8")
        c_sig_b64 = base64.b64encode(apk_priv.sign(sign_msg)).decode("ascii")

        import hashlib
        pc_xpub = x25519.X25519PublicKey.from_public_bytes(base64.b64decode(hs["pc_x25519_pub_b64"]))
        shared = c_xpriv.exchange(pc_xpub)
        salt = hashlib.sha256((hs["server_nonce"] + "cli_nonce_auth_1").encode("utf-8")).digest()
        th = compute_handshake_transcript_hash(
            session_id,
            ag.security.pc_device_id,
            "apk_auth",
            hs["pc_x25519_pub_b64"],
            c_xpub_b64,
            hs["server_nonce"],
            "cli_nonce_auth_1",
        )

        # 11. Wrong manual password fails even after connect_request approval
        bad_ch = SessionCryptoChannel(session_id, ag.security.pc_device_id, "apk_auth", shared, salt, th, local_role="client")
        rot_proof = RotatingCredentialManager.compute_proof("ALPHA-111", "apk_auth", session_id, hs["server_nonce"])
        bad_env = bad_ch.encrypt_message(
            {
                "manual_password_proof": ManualPasswordAuthenticator.compute_client_proof(
                    "WrongPassword!", "apk_auth", session_id, hs["server_nonce"]
                ),
                "rotating_credential_proof": rot_proof,
            }
        )
        ag.relay._handle_encrypted_message(
            "apk_auth",
            {
                "relay_type": "auth.handshake.complete",
                "request_id": "hs_bad",
                "session_id": session_id,
                "client_x25519_pub_b64": c_xpub_b64,
                "client_signature_b64": c_sig_b64,
                "encrypted_credentials": bad_env,
            },
            ag.relay.connection_generation,
        )
        bad_out = _drain_outbound(ag)
        assert bad_out[-1]["payload"]["ok"] is False
        assert bad_out[-1]["payload"]["error"]["code"] == "ManualAuthError"
        assert ag.security.active_controller_session_id is None

        # Valid manual password + rotating proof succeeds after re-initiating handshake
        hs2 = ag.security.initiate_handshake("apk_auth", "cli_nonce_auth_2")
        sid2 = hs2["session_id"]
        c_xpriv2 = x25519.X25519PrivateKey.generate()
        c_xpub2 = base64.b64encode(c_xpriv2.public_key().public_bytes_raw()).decode("ascii")
        sig2 = base64.b64encode(
            apk_priv.sign(
                f"REMOTE296|2.0|{sid2}|apk_auth|{ag.security.pc_device_id}|{c_xpub2}|{hs2['server_nonce']}|cli_nonce_auth_2".encode(
                    "utf-8"
                )
            )
        ).decode("ascii")
        shared2 = c_xpriv2.exchange(x25519.X25519PublicKey.from_public_bytes(base64.b64decode(hs2["pc_x25519_pub_b64"])))
        salt2 = hashlib.sha256((hs2["server_nonce"] + "cli_nonce_auth_2").encode("utf-8")).digest()
        th2 = compute_handshake_transcript_hash(
            sid2, ag.security.pc_device_id, "apk_auth", hs2["pc_x25519_pub_b64"], c_xpub2, hs2["server_nonce"], "cli_nonce_auth_2"
        )
        good_ch = SessionCryptoChannel(sid2, ag.security.pc_device_id, "apk_auth", shared2, salt2, th2, local_role="client")
        good_env = good_ch.encrypt_message(
            {
                "manual_password_proof": ManualPasswordAuthenticator.compute_client_proof(
                    "StrongManualPassword99!", "apk_auth", sid2, hs2["server_nonce"]
                ),
                "rotating_credential_proof": RotatingCredentialManager.compute_proof(
                    "ALPHA-111", "apk_auth", sid2, hs2["server_nonce"]
                ),
            }
        )
        ag.relay._handle_encrypted_message(
            "apk_auth",
            {
                "relay_type": "auth.handshake.complete",
                "request_id": "hs_good",
                "session_id": sid2,
                "client_x25519_pub_b64": c_xpub2,
                "client_signature_b64": sig2,
                "encrypted_credentials": good_env,
            },
            ag.relay.connection_generation,
        )
        good_out = _drain_outbound(ag)
        assert good_out[-1]["payload"]["ok"] is True, good_out
        assert ag.security.active_controller_session_id == sid2
        assert ag.relay.get_status()["state"] == RelayState.SESSION_ACTIVE.value

        # 12. Second APK cannot be approved while first controller is active (pc_busy)
        _, pub_second = _pair_apk(ag, "apk_second", "Second Phone")
        _inject_connect_request(
            ag,
            apk_id="apk_second",
            apk_name="Second Phone",
            apk_pub_b64=pub_second,
            pc_id=ag.security.pc_device_id,
            request_id="req_second",
        )
        res2 = ag.relay.approve_connect_request("apk_second")
        assert res2 == {"accepted": False, "reason": "pc_busy"}
    finally:
        ag.stop("done")


def test_13_ws_disconnect_clears_pending_requests(tmp_path: Path) -> None:
    ag = _make_agent(tmp_path)
    try:
        _, pub1 = _pair_apk(ag, "apk_disc", "Disconnect Phone")
        _inject_connect_request(
            ag,
            apk_id="apk_disc",
            apk_name="Disconnect Phone",
            apk_pub_b64=pub1,
            pc_id=ag.security.pc_device_id,
            request_id="req_disc",
        )
        assert len(ag.relay.list_pending_connects()) == 1

        # Simulate WebSocket disconnect message without device_id (full relay disconnect)
        asyncio.run(ag.relay._handle_relay_message({"type": "disconnect", "reason": "ws_closed"}, ag.relay.connection_generation))
        assert ag.relay.list_pending_connects() == []
    finally:
        ag.stop("done")


def test_cli_connect_commands_and_error_handling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # 1. Pending listing via CLI
    monkeypatch.setattr(
        cli,
        "_localhost_api_request",
        lambda method, path, payload=None, project_dir=None, timeout=5.0: (
            200,
            {
                "pc_device_id": "pc_1",
                "count": 1,
                "pending": [
                    {
                        "apk_id": "apk_cli_1",
                        "apk_name": "Pixel 9",
                        "pc_id": "pc_1",
                        "request_id": "req_cli_1",
                        "expires_in_sec": 95,
                    }
                ],
            },
        ),
    )
    rc = cli.main(["pc", "connect", "pending"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "Pixel 9" in out and "apk_cli_1" in out and "pc_1" in out and "req_cli_1" in out and "95s" in out

    # 2. Approve via CLI
    monkeypatch.setattr(
        cli,
        "_localhost_api_request",
        lambda method, path, payload=None, project_dir=None, timeout=5.0: (200, {"accepted": True, "apk_id": "apk_cli_1"}),
    )
    assert cli.main(["pc", "connect", "approve", "apk_cli_1"]) == 0
    assert "Approved" in capsys.readouterr().out

    # 3. Reject via CLI
    monkeypatch.setattr(
        cli,
        "_localhost_api_request",
        lambda method, path, payload=None, project_dir=None, timeout=5.0: (200, {"rejected": True, "reason": "user_declined"}),
    )
    assert cli.main(["pc", "connect", "reject", "apk_cli_1"]) == 0
    assert "Rejected" in capsys.readouterr().out

    # 4. Expired (410), Not Found (404), Offline (URLError), Timeout (TimeoutError)
    monkeypatch.setattr(
        cli,
        "_localhost_api_request",
        lambda *a, **kw: (410, {"detail": {"message": "Request expired."}}),
    )
    assert cli.main(["pc", "connect", "approve", "apk_cli_1"]) == 1
    assert "Expired:" in capsys.readouterr().err

    monkeypatch.setattr(
        cli,
        "_localhost_api_request",
        lambda *a, **kw: (404, {"detail": {"message": "Unknown APK."}}),
    )
    assert cli.main(["pc", "connect", "approve", "apk_missing"]) == 1
    assert "Not found:" in capsys.readouterr().err

    def _raise_offline(*a, **kw):
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr(cli, "_localhost_api_request", _raise_offline)
    assert cli.main(["pc", "connect", "pending"]) == 1
    assert "offline" in capsys.readouterr().err.lower()

    def _raise_timeout(*a, **kw):
        raise TimeoutError("timed out")

    monkeypatch.setattr(cli, "_localhost_api_request", _raise_timeout)
    assert cli.main(["pc", "connect", "approve", "apk_cli_1"]) == 1
    assert "timed out" in capsys.readouterr().err.lower()


# ---------------------------------------------------------------------------
# Phase P1: Trusted Paired APK Auto-Approval & Replay/Dedup Tests (1-22)
# ---------------------------------------------------------------------------


def test_p1_config_default_and_independence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RENDER_AUTO_APPROVE_CONNECT", raising=False)
    monkeypatch.delenv("RENDER_AUTO_APPROVE_PAIRED", raising=False)
    cfg_default = AgentConfig.from_env(tmp_path)
    assert cfg_default.render_auto_approve_connect is False
    assert cfg_default.render_auto_approve_paired is False

    monkeypatch.setenv("RENDER_AUTO_APPROVE_PAIRED", "true")
    cfg_paired = AgentConfig.from_env(tmp_path)
    assert cfg_paired.render_auto_approve_paired is True
    assert cfg_paired.render_auto_approve_connect is False


def test_p1_1_to_4_trusted_auto_approve_reconnect_and_pc_restart(tmp_path: Path) -> None:
    ag = _make_agent(tmp_path, auto_approve_paired=True)
    try:
        apk_priv, pub = _pair_apk(ag, "apk_p1_1", "Trusted Phone")

        # 1. Trusted paired APK auto-approved into AUTHENTICATION_REQUIRED (never SESSION_ACTIVE)
        _inject_connect_request(
            ag,
            apk_id="apk_p1_1",
            apk_name="Trusted Phone",
            apk_pub_b64=pub,
            pc_id=ag.security.pc_device_id,
            request_id="req_p1_1",
            client_nonce="cli_nonce_p1_1",
        )
        assert ag.relay.list_pending_connects() == []
        assert ag.relay.get_status()["state"] == RelayState.AUTHENTICATION_REQUIRED.value
        assert ag.security.active_controller_session_id is None
        out = _drain_outbound(ag)
        assert any(m.get("type") == "connect_accepted" and m.get("apk_id") == "apk_p1_1" for m in out)

        # Disconnect
        asyncio.run(
            ag.relay._handle_relay_message(
                {"type": "disconnect", "device_id": "apk_p1_1", "reason": "client_left"},
                ag.relay.connection_generation,
            )
        )
        assert ag.relay.get_status()["state"] == RelayState.WAITING_FOR_DEVICE.value

        # 2. Reconnect with fresh request_id
        _inject_connect_request(
            ag,
            apk_id="apk_p1_1",
            apk_name="Trusted Phone",
            apk_pub_b64=pub,
            pc_id=ag.security.pc_device_id,
            request_id="req_p1_2",
            client_nonce="cli_nonce_p1_2",
        )
        assert ag.relay.get_status()["state"] == RelayState.AUTHENTICATION_REQUIRED.value
        out2 = _drain_outbound(ag)
        assert any(m.get("type") == "connect_accepted" and m.get("apk_id") == "apk_p1_1" for m in out2)

        # Disconnect again
        asyncio.run(
            ag.relay._handle_relay_message(
                {"type": "disconnect", "device_id": "apk_p1_1", "reason": "client_left_2"},
                ag.relay.connection_generation,
            )
        )

        # 3. Reconnect WITHOUT request_id, WITH fresh client_nonce
        _inject_connect_request(
            ag,
            apk_id="apk_p1_1",
            apk_name="Trusted Phone",
            apk_pub_b64=pub,
            pc_id=ag.security.pc_device_id,
            request_id=None,
            client_nonce="cli_nonce_p1_3",
        )
        assert ag.relay.get_status()["state"] == RelayState.AUTHENTICATION_REQUIRED.value
        out3 = _drain_outbound(ag)
        assert any(m.get("type") == "connect_accepted" and m.get("apk_id") == "apk_p1_1" for m in out3)
    finally:
        ag.stop("done")

    # 4. Reconnect after PC agent restart using persistent SQLite pairing data
    ag2 = _make_agent(tmp_path, auto_approve_paired=True)
    try:
        _inject_connect_request(
            ag2,
            apk_id="apk_p1_1",
            apk_name="Trusted Phone",
            apk_pub_b64=pub,
            pc_id=ag2.security.pc_device_id,
            request_id=None,
            client_nonce="cli_nonce_p1_after_restart",
        )
        assert ag2.relay.get_status()["state"] == RelayState.AUTHENTICATION_REQUIRED.value
        assert ag2.security.active_controller_session_id is None
        out4 = _drain_outbound(ag2)
        assert any(m.get("type") == "connect_accepted" and m.get("apk_id") == "apk_p1_1" for m in out4)
    finally:
        ag2.stop("done")


def test_p1_5_to_9_unknown_revoked_key_mismatch_and_wrong_pc_id(tmp_path: Path) -> None:
    ag = _make_agent(tmp_path, auto_approve_paired=True)
    try:
        # 5. Unknown APK is NOT auto-approved
        unk_pub = base64.b64encode(ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw()).decode("ascii")
        _inject_connect_request(
            ag,
            apk_id="apk_unknown",
            apk_name="Unknown Phone",
            apk_pub_b64=unk_pub,
            pc_id=ag.security.pc_device_id,
            request_id="req_unk",
        )
        assert ag.relay.get_status()["state"] == RelayState.WAITING_FOR_DEVICE.value
        assert len(ag.relay.list_pending_connects()) == 1
        assert _drain_outbound(ag) == []

        # 6. Manual approval cannot bypass pairing verification
        man_res = ag.relay.approve_connect_request("apk_unknown")
        assert man_res == {"accepted": False, "reason": "not_authorized"}
        out_unk = _drain_outbound(ag)
        assert any(m.get("type") == "connect_rejected" and m.get("reason") == "not_authorized" for m in out_unk)

        # 7. Revoked APK is immediately rejected
        _, rev_pub = _pair_apk(ag, "apk_rev", "Revoked Phone")
        assert ag.security.revoke_device("apk_rev") is True
        _inject_connect_request(
            ag,
            apk_id="apk_rev",
            apk_name="Revoked Phone",
            apk_pub_b64=rev_pub,
            pc_id=ag.security.pc_device_id,
            request_id="req_rev",
        )
        out_rev = _drain_outbound(ag)
        assert any(m.get("type") == "connect_rejected" and m.get("apk_id") == "apk_rev" and m.get("reason") == "revoked" for m in out_rev)
        assert ag.relay.list_pending_connects() == []

        # 8. Public-key mismatch is rejected and audited
        _pair_apk(ag, "apk_mismatch", "Mismatch Phone")
        wrong_pub = base64.b64encode(ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw()).decode("ascii")
        _inject_connect_request(
            ag,
            apk_id="apk_mismatch",
            apk_name="Mismatch Phone",
            apk_pub_b64=wrong_pub,
            pc_id=ag.security.pc_device_id,
            request_id="req_mm",
        )
        out_mm = _drain_outbound(ag)
        assert any(m.get("type") == "connect_rejected" and m.get("apk_id") == "apk_mismatch" and m.get("reason") == "not_authorized" for m in out_mm)
        recent_audit = ag.audit.recent(limit=20)
        assert any(e.get("operation") == "relay.connect_key_mismatch" for e in recent_audit)

        # 9. Wrong PC ID is rejected
        _, ok_pub = _pair_apk(ag, "apk_wrong_pc", "Good Phone")
        _inject_connect_request(
            ag,
            apk_id="apk_wrong_pc",
            apk_name="Good Phone",
            apk_pub_b64=ok_pub,
            pc_id="pc_someone_else",
            request_id="req_wpc",
        )
        out_wpc = _drain_outbound(ag)
        assert any(m.get("type") == "connect_rejected" and m.get("reason") == "wrong_pc_id" for m in out_wpc)
    finally:
        ag.stop("done")


def test_p1_10_expired_request_rejected_inside_finalize(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [5000.0]
    monkeypatch.setattr("server.relay_client.time.monotonic", lambda: clock[0])
    ag = _make_agent(tmp_path, auto_approve_paired=False)
    try:
        _, pub = _pair_apk(ag, "apk_fin_exp", "Exp Phone")
        _inject_connect_request(
            ag,
            apk_id="apk_fin_exp",
            apk_name="Exp Phone",
            apk_pub_b64=pub,
            pc_id=ag.security.pc_device_id,
            request_id="req_fin_exp",
        )
        pending = ag.relay._pending_connects["apk_fin_exp"]
        clock[0] += 125.0
        res = ag.relay._finalize_connect_approval(pending, ag.relay.connection_generation)
        assert res == {"accepted": False, "reason": "expired"}
        out = _drain_outbound(ag)
        assert any(m.get("type") == "connect_rejected" and m.get("reason") == "expired" for m in out)
    finally:
        ag.stop("done")


def test_p1_11_to_14_dedup_and_disconnect_preservation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [2000.0]
    monkeypatch.setattr("server.relay_client.time.monotonic", lambda: clock[0])
    ag = _make_agent(tmp_path, auto_approve_paired=True)
    try:
        _, pub = _pair_apk(ag, "apk_dedup", "Dedup Phone")

        # 11. Duplicate request with request_id is deduplicated (even across disconnect!)
        _inject_connect_request(
            ag, apk_id="apk_dedup", apk_name="Dedup Phone", apk_pub_b64=pub,
            pc_id=ag.security.pc_device_id, request_id="req_same_1", client_nonce="nonce_alpha_1",
        )
        assert len([m for m in _drain_outbound(ag) if m.get("type") == "connect_accepted"]) == 1

        # Same request_id immediately -> deduplicated
        _inject_connect_request(
            ag, apk_id="apk_dedup", apk_name="Dedup Phone", apk_pub_b64=pub,
            pc_id=ag.security.pc_device_id, request_id="req_same_1", client_nonce="nonce_bravo_2",
        )
        assert _drain_outbound(ag) == []

        # Disconnect -> request_id replay record MUST survive until TTL expires
        asyncio.run(ag.relay._handle_relay_message({"type": "disconnect", "device_id": "apk_dedup"}, ag.relay.connection_generation))
        _drain_outbound(ag)  # clear device_status(busy=False) published on disconnect
        _inject_connect_request(
            ag, apk_id="apk_dedup", apk_name="Dedup Phone", apk_pub_b64=pub,
            pc_id=ag.security.pc_device_id, request_id="req_same_1", client_nonce="nonce_charlie_3",
        )
        assert _drain_outbound(ag) == []

        # 12 & 14. client_nonce dedup & preservation across disconnect
        _inject_connect_request(
            ag, apk_id="apk_dedup", apk_name="Dedup Phone", apk_pub_b64=pub,
            pc_id=ag.security.pc_device_id, request_id=None, client_nonce="nonce_replay_1",
        )
        assert len([m for m in _drain_outbound(ag) if m.get("type") == "connect_accepted"]) == 1

        # Disconnect -> same client_nonce MUST still be blocked until TTL
        asyncio.run(ag.relay._handle_relay_message({"type": "disconnect", "device_id": "apk_dedup"}, ag.relay.connection_generation))
        _drain_outbound(ag)  # clear device_status(busy=False) published on disconnect
        _inject_connect_request(
            ag, apk_id="apk_dedup", apk_name="Dedup Phone", apk_pub_b64=pub,
            pc_id=ag.security.pc_device_id, request_id=None, client_nonce="nonce_replay_1",
        )
        assert _drain_outbound(ag) == []

        # Fresh client_nonce succeeds!
        _inject_connect_request(
            ag, apk_id="apk_dedup", apk_name="Dedup Phone", apk_pub_b64=pub,
            pc_id=ag.security.pc_device_id, request_id=None, client_nonce="nonce_fresh_2",
        )
        assert len([m for m in _drain_outbound(ag) if m.get("type") == "connect_accepted"]) == 1
        asyncio.run(ag.relay._handle_relay_message({"type": "disconnect", "device_id": "apk_dedup"}, ag.relay.connection_generation))

        # 13 & 14. Hash-based duplicate delivery (no request_id, no client_nonce) deduplicated in burst, cleared on disconnect
        _inject_connect_request(
            ag, apk_id="apk_dedup", apk_name="Dedup Phone", apk_pub_b64=pub,
            pc_id=ag.security.pc_device_id, request_id=None, client_nonce=None,
        )
        assert len([m for m in _drain_outbound(ag) if m.get("type") == "connect_accepted"]) == 1
        _inject_connect_request(
            ag, apk_id="apk_dedup", apk_name="Dedup Phone", apk_pub_b64=pub,
            pc_id=ag.security.pc_device_id, request_id=None, client_nonce=None,
        )
        assert _drain_outbound(ag) == []
        # Disconnect clears hash-based entry while preserving req:/nonce: entries
        asyncio.run(ag.relay._handle_relay_message({"type": "disconnect", "device_id": "apk_dedup"}, ag.relay.connection_generation))
        assert any(k[2].startswith("req:") for k in ag.relay._recent_connect_dedup)
        assert any(k[2].startswith("nonce:") for k in ag.relay._recent_connect_dedup)
        assert not any(k[2].startswith("hash:") for k in ag.relay._recent_connect_dedup)
        _inject_connect_request(
            ag, apk_id="apk_dedup", apk_name="Dedup Phone", apk_pub_b64=pub,
            pc_id=ag.security.pc_device_id, request_id=None, client_nonce=None,
        )
        assert len([m for m in _drain_outbound(ag) if m.get("type") == "connect_accepted"]) == 1
    finally:
        ag.stop("done")


def test_p1_15_to_20_race_single_controller_and_mandatory_crypto_auth(tmp_path: Path) -> None:
    ag = _make_agent(tmp_path, auto_approve_paired=True)
    try:
        apk_priv, pub1 = _pair_apk(ag, "apk_race_1", "Phone 1")
        _, pub2 = _pair_apk(ag, "apk_race_2", "Phone 2")

        # Auto-approve Phone 1 -> AUTHENTICATION_REQUIRED
        _inject_connect_request(
            ag, apk_id="apk_race_1", apk_name="Phone 1", apk_pub_b64=pub1,
            pc_id=ag.security.pc_device_id, request_id="req_r1", client_nonce="cli_nonce_r1",
        )
        out = _drain_outbound(ag)
        hs = next(m["payload"] for m in out if m.get("type") == "connect_accepted")
        sid = hs["session_id"]

        # 15. Manual approval cannot re-approve the consumed request
        with pytest.raises(LookupError):
            ag.relay.approve_connect_request("apk_race_1")

        # 16. Second APK cannot take over while Phone 1 owns the PC
        _inject_connect_request(
            ag, apk_id="apk_race_2", apk_name="Phone 2", apk_pub_b64=pub2,
            pc_id=ag.security.pc_device_id, request_id="req_r2", client_nonce="cli_nonce_r2",
        )
        out2 = _drain_outbound(ag)
        assert any(m.get("type") == "connect_rejected" and m.get("apk_id") == "apk_race_2" and m.get("reason") == "pc_busy" for m in out2)

        # 18, 19, 20. Wrong password & wrong rotating credential fail; fresh X25519 + valid proofs required for SESSION_ACTIVE
        import hashlib
        c_xpriv = x25519.X25519PrivateKey.generate()
        c_xpub = base64.b64encode(c_xpriv.public_key().public_bytes_raw()).decode("ascii")
        sig = base64.b64encode(
            apk_priv.sign(
                f"REMOTE296|2.0|{sid}|apk_race_1|{ag.security.pc_device_id}|{c_xpub}|{hs['server_nonce']}|cli_nonce_r1".encode("utf-8")
            )
        ).decode("ascii")
        shared = c_xpriv.exchange(x25519.X25519PublicKey.from_public_bytes(base64.b64decode(hs["pc_x25519_pub_b64"])))
        salt = hashlib.sha256((hs["server_nonce"] + "cli_nonce_r1").encode("utf-8")).digest()
        th = compute_handshake_transcript_hash(
            sid, ag.security.pc_device_id, "apk_race_1", hs["pc_x25519_pub_b64"], c_xpub, hs["server_nonce"], "cli_nonce_r1"
        )
        ch = SessionCryptoChannel(sid, ag.security.pc_device_id, "apk_race_1", shared, salt, th, local_role="client")

        # Wrong rotating credential (after valid manual password) fails
        bad_rot_env = ch.encrypt_message(
            {
                "manual_password_proof": ManualPasswordAuthenticator.compute_client_proof(
                    "StrongManualPassword99!", "apk_race_1", sid, hs["server_nonce"]
                ),
                "rotating_credential_proof": RotatingCredentialManager.compute_proof(
                    "WRONG-ROT-CRED", "apk_race_1", sid, hs["server_nonce"]
                ),
            }
        )
        ag.relay._handle_encrypted_message(
            "apk_race_1",
            {
                "relay_type": "auth.handshake.complete",
                "request_id": "hs_bad_rot",
                "session_id": sid,
                "client_x25519_pub_b64": c_xpub,
                "client_signature_b64": sig,
                "encrypted_credentials": bad_rot_env,
            },
            ag.relay.connection_generation,
        )
        rot_out = _drain_outbound(ag)
        assert rot_out[-1]["payload"]["ok"] is False
        assert rot_out[-1]["payload"]["error"]["code"] == "RotatingCredentialError"
        assert ag.security.active_controller_session_id is None
    finally:
        ag.stop("done")


def test_p1_21_and_22_db_failure_fails_closed_and_dedup_cache_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = [3000.0]
    monkeypatch.setattr("server.relay_client.time.monotonic", lambda: clock[0])
    ag = _make_agent(tmp_path, auto_approve_paired=True)
    try:
        _, pub = _pair_apk(ag, "apk_db_err", "DB Phone")

        # 21. DB error during trust inspection fails closed
        monkeypatch.setattr(ag.db, "get_paired_device", lambda _dev_id: (_ for _ in ()).throw(RuntimeError("sqlite locked")))
        _inject_connect_request(
            ag, apk_id="apk_db_err", apk_name="DB Phone", apk_pub_b64=pub,
            pc_id=ag.security.pc_device_id, request_id="req_db_err",
        )
        out = _drain_outbound(ag)
        assert any(m.get("type") == "connect_rejected" and m.get("reason") == "internal_error" for m in out)
        assert ag.relay.get_status()["state"] == RelayState.WAITING_FOR_DEVICE.value

        # 22. Dedup cache remains bounded (<= 128) and expired entries are purged
        for i in range(160):
            ag.relay._check_and_record_connect_dedup(
                apk_id="apk_db_err",
                pc_id=ag.security.pc_device_id,
                apk_pub=pub,
                request_id=f"req_bound_{i}",
                payload={},
                now=clock[0],
            )
        assert len(ag.relay._recent_connect_dedup) <= 128

        clock[0] += 130.0
        ag.relay._check_and_record_connect_dedup(
            apk_id="apk_db_err",
            pc_id=ag.security.pc_device_id,
            apk_pub=pub,
            request_id="req_after_purge",
            payload={},
            now=clock[0],
        )
        assert len(ag.relay._recent_connect_dedup) == 1
    finally:
        ag.stop("done")


def test_p1_conn_gen_toctou_aborts_stale_approval(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ag = _make_agent(tmp_path, auto_approve_paired=True)
    try:
        _, pub = _pair_apk(ag, "apk_toctou", "TOCTOU Phone")
        _inject_connect_request(
            ag,
            apk_id="apk_toctou",
            apk_name="TOCTOU Phone",
            apk_pub_b64=pub,
            pc_id=ag.security.pc_device_id,
            request_id="req_toctou",
            client_nonce="cli_nonce_toctou_1",
        )
        _drain_outbound(ag)
        asyncio.run(
            ag.relay._handle_relay_message(
                {"type": "disconnect", "device_id": "apk_toctou", "reason": "reset"},
                ag.relay.connection_generation,
            )
        )

        # Simulate connection generation advancing while initiate_handshake is running
        orig_init = ag.security.initiate_handshake

        def _init_with_disconnect(device_id: str, client_nonce: str):
            res = orig_init(device_id=device_id, client_nonce=client_nonce)
            with ag.relay._lock:
                ag.relay._conn_generation += 1
            return res

        monkeypatch.setattr(ag.security, "initiate_handshake", _init_with_disconnect)

        from server.relay_client import PendingRelayConnect, PENDING_CONNECT_TTL_SEC
        import time

        now = time.monotonic()
        pending = PendingRelayConnect(
            apk_id="apk_toctou",
            apk_name="TOCTOU Phone",
            apk_public_key=pub,
            payload={"client_nonce": "cli_nonce_toctou_2"},
            received_at=now,
            expires_at=now + PENDING_CONNECT_TTL_SEC,
            pc_id=ag.security.pc_device_id,
            request_id="req_toctou_2",
        )
        gen_at_start = ag.relay.connection_generation
        with ag.relay._lock:
            ag.relay._pending_connects["apk_toctou"] = pending

        res = ag.relay._finalize_connect_approval(pending, gen_at_start)
        assert res == {"accepted": False, "reason": "stale_connection"}
        assert ag.relay.get_status()["active_apk_id"] is None
        assert ag.relay.list_pending_connects() == []
        assert not any(m.get("type") == "connect_accepted" for m in _drain_outbound(ag))
    finally:
        ag.stop("done")


def test_p1_concurrent_manual_vs_auto_and_two_apk_race(tmp_path: Path) -> None:
    # Part A: Concurrent manual approval vs automatic approval for the same pending request
    ag1 = _make_agent(tmp_path / "same", auto_approve_paired=False)
    try:
        _, pub1 = _pair_apk(ag1, "apk_conc_same", "Same Phone")
        _inject_connect_request(
            ag1,
            apk_id="apk_conc_same",
            apk_name="Same Phone",
            apk_pub_b64=pub1,
            pc_id=ag1.security.pc_device_id,
            request_id="req_conc_same",
            client_nonce="cli_nonce_conc_same",
        )

        # Enable paired auto-approve after request was queued to race manual approve vs incoming duplicate/auto path
        ag1.config.render_auto_approve_paired = True
        barrier = threading.Barrier(2)
        manual_outcomes: list[Any] = []
        auto_outcomes: list[Any] = []

        def _manual_worker() -> None:
            barrier.wait(timeout=5.0)
            try:
                manual_outcomes.append(ag1.relay.approve_connect_request("apk_conc_same"))
            except Exception as exc:
                manual_outcomes.append(exc)

        def _auto_worker() -> None:
            barrier.wait(timeout=5.0)
            asyncio.run(
                ag1.relay._handle_relay_message(
                    {
                        "type": "connect_request",
                        "apk_id": "apk_conc_same",
                        "apk_name": "Same Phone",
                        "apk_public_key": pub1,
                        "pc_id": ag1.security.pc_device_id,
                        "request_id": "req_conc_same",
                        "payload": {"client_nonce": "cli_nonce_conc_same", "request_id": "req_conc_same"},
                    },
                    ag1.relay.connection_generation,
                )
            )
            auto_outcomes.append("done")

        t1 = threading.Thread(target=_manual_worker)
        t2 = threading.Thread(target=_auto_worker)
        t1.start()
        t2.start()
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)

        out = _drain_outbound(ag1)
        accepted_msgs = [m for m in out if m.get("type") == "connect_accepted"]
        assert len(accepted_msgs) == 1
        assert len(manual_outcomes) == 1 and isinstance(manual_outcomes[0], dict) and manual_outcomes[0]["accepted"] is True
        assert auto_outcomes == ["done"]
        assert ag1.relay.get_status()["active_apk_id"] == "apk_conc_same"
        assert ag1.relay.list_pending_connects() == []
    finally:
        ag1.stop("done")

    # Part B: Concurrent approval attempts for two different paired APKs
    ag2 = _make_agent(tmp_path / "two", auto_approve_paired=True)
    try:
        _, pub_a = _pair_apk(ag2, "apk_two_a", "Phone A")
        _, pub_b = _pair_apk(ag2, "apk_two_b", "Phone B")
        with ag2.relay._lock:
            ag2.relay._authenticated = True
            ag2.relay._connected = True
            ag2.relay._state = RelayState.WAITING_FOR_DEVICE

        from server.relay_client import PendingRelayConnect, PENDING_CONNECT_TTL_SEC
        import time

        now = time.monotonic()
        p_a = PendingRelayConnect(
            apk_id="apk_two_a",
            apk_name="Phone A",
            apk_public_key=pub_a,
            payload={"client_nonce": "cli_nonce_two_a"},
            received_at=now,
            expires_at=now + PENDING_CONNECT_TTL_SEC,
            pc_id=ag2.security.pc_device_id,
            request_id="req_two_a",
        )
        p_b = PendingRelayConnect(
            apk_id="apk_two_b",
            apk_name="Phone B",
            apk_public_key=pub_b,
            payload={"client_nonce": "cli_nonce_two_b"},
            received_at=now,
            expires_at=now + PENDING_CONNECT_TTL_SEC,
            pc_id=ag2.security.pc_device_id,
            request_id="req_two_b",
        )

        barrier2 = threading.Barrier(2)
        results: list[dict[str, Any]] = []
        results_lock = threading.Lock()

        def _finalize_worker(pend: PendingRelayConnect) -> None:
            barrier2.wait(timeout=5.0)
            r = ag2.relay._finalize_connect_approval(pend, ag2.relay.connection_generation)
            with results_lock:
                results.append(r)

        ta = threading.Thread(target=_finalize_worker, args=(p_a,))
        tb = threading.Thread(target=_finalize_worker, args=(p_b,))
        ta.start()
        tb.start()
        ta.join(timeout=5.0)
        tb.join(timeout=5.0)

        accepted = [r for r in results if r.get("accepted") is True]
        rejected = [r for r in results if r.get("accepted") is False]
        assert len(accepted) == 1
        assert len(rejected) == 1
        assert rejected[0]["reason"] == "pc_busy"

        out2 = _drain_outbound(ag2)
        assert len([m for m in out2 if m.get("type") == "connect_accepted"]) == 1
        assert len([m for m in out2 if m.get("type") == "connect_rejected" and m.get("reason") == "pc_busy"]) == 1
        assert ag2.relay.get_status()["active_apk_id"] == accepted[0]["apk_id"]
    finally:
        ag2.stop("done")


def test_p1_auto_approve_paired_full_auth_regression(tmp_path: Path) -> None:
    import hashlib

    ag = _make_agent(tmp_path, auto_approve_paired=True)
    try:
        apk_priv, pub = _pair_apk(ag, "apk_full_p1", "Full P1 Phone")
        _inject_connect_request(
            ag,
            apk_id="apk_full_p1",
            apk_name="Full P1 Phone",
            apk_pub_b64=pub,
            pc_id=ag.security.pc_device_id,
            request_id="req_full_p1",
            client_nonce="cli_nonce_full_p1_1",
        )
        # Connection approval alone NEVER establishes SESSION_ACTIVE
        assert ag.relay.get_status()["state"] == RelayState.AUTHENTICATION_REQUIRED.value
        assert ag.security.active_controller_session_id is None

        out = _drain_outbound(ag)
        hs = next(m["payload"] for m in out if m.get("type") == "connect_accepted")
        sid1 = hs["session_id"]

        def _build_complete_payload(session_id: str, srv_nonce: str, cli_nonce: str, pc_xpub_b64: str, pw: str, rot: str) -> dict[str, Any]:
            c_xpriv = x25519.X25519PrivateKey.generate()
            c_xpub = base64.b64encode(c_xpriv.public_key().public_bytes_raw()).decode("ascii")
            sig = base64.b64encode(
                apk_priv.sign(
                    f"REMOTE296|2.0|{session_id}|apk_full_p1|{ag.security.pc_device_id}|{c_xpub}|{srv_nonce}|{cli_nonce}".encode("utf-8")
                )
            ).decode("ascii")
            shared = c_xpriv.exchange(x25519.X25519PublicKey.from_public_bytes(base64.b64decode(pc_xpub_b64)))
            salt = hashlib.sha256((srv_nonce + cli_nonce).encode("utf-8")).digest()
            th = compute_handshake_transcript_hash(
                session_id, ag.security.pc_device_id, "apk_full_p1", pc_xpub_b64, c_xpub, srv_nonce, cli_nonce
            )
            ch = SessionCryptoChannel(session_id, ag.security.pc_device_id, "apk_full_p1", shared, salt, th, local_role="client")
            env = ch.encrypt_message(
                {
                    "manual_password_proof": ManualPasswordAuthenticator.compute_client_proof(pw, "apk_full_p1", session_id, srv_nonce),
                    "rotating_credential_proof": RotatingCredentialManager.compute_proof(rot, "apk_full_p1", session_id, srv_nonce),
                }
            )
            return {
                "relay_type": "auth.handshake.complete",
                "request_id": f"hs_{session_id}",
                "session_id": session_id,
                "client_x25519_pub_b64": c_xpub,
                "client_signature_b64": sig,
                "encrypted_credentials": env,
            }

        # 1. Wrong manual password fails
        ag.relay._handle_encrypted_message(
            "apk_full_p1",
            _build_complete_payload(sid1, hs["server_nonce"], "cli_nonce_full_p1_1", hs["pc_x25519_pub_b64"], "WrongPassword!", "ALPHA-111"),
            ag.relay.connection_generation,
        )
        r_bad_pw = _drain_outbound(ag)[-1]["payload"]
        assert r_bad_pw["ok"] is False
        assert r_bad_pw["error"]["code"] == "ManualAuthError"
        assert ag.security.active_controller_session_id is None

        # 2. Wrong rotating 2-9-6 credential fails
        hs2 = ag.security.initiate_handshake("apk_full_p1", "cli_nonce_full_p1_2")
        ag.relay._handle_encrypted_message(
            "apk_full_p1",
            _build_complete_payload(hs2["session_id"], hs2["server_nonce"], "cli_nonce_full_p1_2", hs2["pc_x25519_pub_b64"], "StrongManualPassword99!", "BAD-ROT-999"),
            ag.relay.connection_generation,
        )
        r_bad_rot = _drain_outbound(ag)[-1]["payload"]
        assert r_bad_rot["ok"] is False
        assert r_bad_rot["error"]["code"] == "RotatingCredentialError"
        assert ag.security.active_controller_session_id is None

        # 3. Valid fresh X25519 handshake + valid manual password + valid 2-9-6 credential -> SESSION_ACTIVE
        hs3 = ag.security.initiate_handshake("apk_full_p1", "cli_nonce_full_p1_3")
        ag.relay._handle_encrypted_message(
            "apk_full_p1",
            _build_complete_payload(hs3["session_id"], hs3["server_nonce"], "cli_nonce_full_p1_3", hs3["pc_x25519_pub_b64"], "StrongManualPassword99!", "ALPHA-111"),
            ag.relay.connection_generation,
        )
        r_ok = _drain_outbound(ag)[-1]["payload"]
        assert r_ok["ok"] is True
        assert ag.security.active_controller_session_id == hs3["session_id"]
        assert ag.relay.get_status()["state"] == RelayState.SESSION_ACTIVE.value
    finally:
        ag.stop("done")


def test_p1_missing_or_empty_proofs_rejected(tmp_path: Path) -> None:
    import hashlib

    ag = _make_agent(tmp_path, auto_approve_paired=True)
    try:
        apk_priv, pub = _pair_apk(ag, "apk_missing_proof", "Proof Phone")
        _inject_connect_request(
            ag,
            apk_id="apk_missing_proof",
            apk_name="Proof Phone",
            apk_pub_b64=pub,
            pc_id=ag.security.pc_device_id,
            request_id="req_mp_1",
            client_nonce="cli_nonce_mp_1",
        )
        out = _drain_outbound(ag)
        hs1 = next(m["payload"] for m in out if m.get("type") == "connect_accepted")

        def _send_creds_dict(hs_data: dict[str, Any], cli_nonce: str, creds_dict: dict[str, Any], req_id: str) -> dict[str, Any]:
            sid = hs_data["session_id"]
            c_xpriv = x25519.X25519PrivateKey.generate()
            c_xpub = base64.b64encode(c_xpriv.public_key().public_bytes_raw()).decode("ascii")
            sig = base64.b64encode(
                apk_priv.sign(
                    f"REMOTE296|2.0|{sid}|apk_missing_proof|{ag.security.pc_device_id}|{c_xpub}|{hs_data['server_nonce']}|{cli_nonce}".encode("utf-8")
                )
            ).decode("ascii")
            shared = c_xpriv.exchange(x25519.X25519PublicKey.from_public_bytes(base64.b64decode(hs_data["pc_x25519_pub_b64"])))
            salt = hashlib.sha256((hs_data["server_nonce"] + cli_nonce).encode("utf-8")).digest()
            th = compute_handshake_transcript_hash(
                sid, ag.security.pc_device_id, "apk_missing_proof", hs_data["pc_x25519_pub_b64"], c_xpub, hs_data["server_nonce"], cli_nonce
            )
            ch = SessionCryptoChannel(sid, ag.security.pc_device_id, "apk_missing_proof", shared, salt, th, local_role="client")
            env = ch.encrypt_message(creds_dict)
            ag.relay._handle_encrypted_message(
                "apk_missing_proof",
                {
                    "relay_type": "auth.handshake.complete",
                    "request_id": req_id,
                    "session_id": sid,
                    "client_x25519_pub_b64": c_xpub,
                    "client_signature_b64": sig,
                    "encrypted_credentials": env,
                },
                ag.relay.connection_generation,
            )
            return _drain_outbound(ag)[-1]["payload"]

        # 1. Missing manual_password_proof
        r1 = _send_creds_dict(
            hs1,
            "cli_nonce_mp_1",
            {"rotating_credential_proof": RotatingCredentialManager.compute_proof("ALPHA-111", "apk_missing_proof", hs1["session_id"], hs1["server_nonce"])},
            "req_no_pw",
        )
        assert r1["ok"] is False and r1["error"]["code"] == "ManualAuthError"
        assert ag.security.active_controller_session_id is None

        # 2. Empty manual_password_proof
        hs2 = ag.security.initiate_handshake("apk_missing_proof", "cli_nonce_mp_2")
        r2 = _send_creds_dict(
            hs2,
            "cli_nonce_mp_2",
            {
                "manual_password_proof": "   ",
                "rotating_credential_proof": RotatingCredentialManager.compute_proof("ALPHA-111", "apk_missing_proof", hs2["session_id"], hs2["server_nonce"]),
            },
            "req_empty_pw",
        )
        assert r2["ok"] is False and r2["error"]["code"] == "ManualAuthError"
        assert ag.security.active_controller_session_id is None

        # 3. Missing rotating_credential_proof
        hs3 = ag.security.initiate_handshake("apk_missing_proof", "cli_nonce_mp_3")
        r3 = _send_creds_dict(
            hs3,
            "cli_nonce_mp_3",
            {
                "manual_password_proof": ManualPasswordAuthenticator.compute_client_proof(
                    "StrongManualPassword99!", "apk_missing_proof", hs3["session_id"], hs3["server_nonce"]
                ),
                "rotating_credential_proof": None,
            },
            "req_no_rot",
        )
        assert r3["ok"] is False and r3["error"]["code"] == "RotatingCredentialError"
        assert ag.security.active_controller_session_id is None
        assert ag.relay.get_status()["state"] == RelayState.AUTHENTICATION_REQUIRED.value
    finally:
        ag.stop("done")


def test_p1_malformed_handshake_errors_return_structured_response_and_no_stuck_state(tmp_path: Path) -> None:
    import hashlib
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    ag = _make_agent(tmp_path, auto_approve_paired=True)
    try:
        apk_priv, pub = _pair_apk(ag, "apk_malformed", "Malformed Phone")
        _inject_connect_request(
            ag,
            apk_id="apk_malformed",
            apk_name="Malformed Phone",
            apk_pub_b64=pub,
            pc_id=ag.security.pc_device_id,
            request_id="req_mal_conn",
            client_nonce="cli_nonce_mal_1",
        )
        _drain_outbound(ag)

        # 1. Invalid request_id -> structured ok=False response
        ag.relay._handle_encrypted_message(
            "apk_malformed",
            {"relay_type": "auth.handshake.complete", "request_id": "", "session_id": "s1"},
            ag.relay.connection_generation,
        )
        r_bad_req = _drain_outbound(ag)[-1]["payload"]
        assert r_bad_req["relay_type"] == "auth.handshake.complete.response"
        assert r_bad_req["ok"] is False and r_bad_req["error"]["code"] == "MalformedHandshakeError"

        # 2. Missing handshake fields / non-dict encrypted_credentials
        ag.relay._handle_encrypted_message(
            "apk_malformed",
            {"relay_type": "auth.handshake.complete", "request_id": "req_missing", "encrypted_credentials": "not-a-dict"},
            ag.relay.connection_generation,
        )
        r_missing = _drain_outbound(ag)[-1]["payload"]
        assert r_missing["ok"] is False and r_missing["request_id"] == "req_missing"
        assert r_missing["error"]["code"] == "CryptoChannelError"

        # 3. Malformed Base64 in client_signature_b64 / client_x25519_pub_b64
        hs1 = ag.security.initiate_handshake("apk_malformed", "cli_nonce_mal_b64")
        ag.relay._handle_encrypted_message(
            "apk_malformed",
            {
                "relay_type": "auth.handshake.complete",
                "request_id": "req_b64",
                "session_id": hs1["session_id"],
                "client_x25519_pub_b64": "!!!not-base64!!!",
                "client_signature_b64": "!!!not-base64!!!",
                "encrypted_credentials": {"ciphertext_b64": "AA=="},
            },
            ag.relay.connection_generation,
        )
        r_b64 = _drain_outbound(ag)[-1]["payload"]
        assert r_b64["ok"] is False and r_b64["request_id"] == "req_b64"
        assert r_b64["error"]["code"] == "AuthenticationError"

        # 4. Malformed decrypted JSON (valid AES-GCM tag over invalid JSON bytes)
        hs2 = ag.security.initiate_handshake("apk_malformed", "cli_nonce_mal_json")
        sid2 = hs2["session_id"]
        c_xpriv2 = x25519.X25519PrivateKey.generate()
        c_xpub2 = base64.b64encode(c_xpriv2.public_key().public_bytes_raw()).decode("ascii")
        sig2 = base64.b64encode(
            apk_priv.sign(
                f"REMOTE296|2.0|{sid2}|apk_malformed|{ag.security.pc_device_id}|{c_xpub2}|{hs2['server_nonce']}|cli_nonce_mal_json".encode("utf-8")
            )
        ).decode("ascii")
        shared2 = c_xpriv2.exchange(x25519.X25519PublicKey.from_public_bytes(base64.b64decode(hs2["pc_x25519_pub_b64"])))
        salt2 = hashlib.sha256((hs2["server_nonce"] + "cli_nonce_mal_json").encode("utf-8")).digest()
        th2 = compute_handshake_transcript_hash(
            sid2, ag.security.pc_device_id, "apk_malformed", hs2["pc_x25519_pub_b64"], c_xpub2, hs2["server_nonce"], "cli_nonce_mal_json"
        )
        ch2 = SessionCryptoChannel(sid2, ag.security.pc_device_id, "apk_malformed", shared2, salt2, th2, local_role="client")
        nonce2 = (1).to_bytes(3, "big") + bytes([1]) + (1).to_bytes(8, "big")
        aad2 = f"REMOTE296|2.0|{sid2}|c2p|1|1".encode("utf-8")
        bad_json_ct = AESGCM(ch2._keys.c2p_key).encrypt(nonce2, b"{not-valid-json", aad2)
        bad_json_env = {
            "protocol": "REMOTE296",
            "version": "2.0",
            "session_id": sid2,
            "direction": "c2p",
            "epoch": 1,
            "seq": 1,
            "nonce_b64": base64.b64encode(nonce2).decode("ascii"),
            "ciphertext_b64": base64.b64encode(bad_json_ct).decode("ascii"),
        }
        ag.relay._handle_encrypted_message(
            "apk_malformed",
            {
                "relay_type": "auth.handshake.complete",
                "request_id": "req_bad_json",
                "session_id": sid2,
                "client_x25519_pub_b64": c_xpub2,
                "client_signature_b64": sig2,
                "encrypted_credentials": bad_json_env,
            },
            ag.relay.connection_generation,
        )
        r_json = _drain_outbound(ag)[-1]["payload"]
        assert r_json["ok"] is False and r_json["request_id"] == "req_bad_json"
        assert r_json["error"]["code"] == "MalformedHandshakeError"

        # 5. Non-object decrypted JSON (valid JSON array instead of dict)
        hs3 = ag.security.initiate_handshake("apk_malformed", "cli_nonce_mal_list")
        sid3 = hs3["session_id"]
        c_xpriv3 = x25519.X25519PrivateKey.generate()
        c_xpub3 = base64.b64encode(c_xpriv3.public_key().public_bytes_raw()).decode("ascii")
        sig3 = base64.b64encode(
            apk_priv.sign(
                f"REMOTE296|2.0|{sid3}|apk_malformed|{ag.security.pc_device_id}|{c_xpub3}|{hs3['server_nonce']}|cli_nonce_mal_list".encode("utf-8")
            )
        ).decode("ascii")
        shared3 = c_xpriv3.exchange(x25519.X25519PublicKey.from_public_bytes(base64.b64decode(hs3["pc_x25519_pub_b64"])))
        salt3 = hashlib.sha256((hs3["server_nonce"] + "cli_nonce_mal_list").encode("utf-8")).digest()
        th3 = compute_handshake_transcript_hash(
            sid3, ag.security.pc_device_id, "apk_malformed", hs3["pc_x25519_pub_b64"], c_xpub3, hs3["server_nonce"], "cli_nonce_mal_list"
        )
        ch3 = SessionCryptoChannel(sid3, ag.security.pc_device_id, "apk_malformed", shared3, salt3, th3, local_role="client")
        list_env = ch3.encrypt_message(["not", "an", "object"])  # type: ignore[arg-type]
        ag.relay._handle_encrypted_message(
            "apk_malformed",
            {
                "relay_type": "auth.handshake.complete",
                "request_id": "req_list_json",
                "session_id": sid3,
                "client_x25519_pub_b64": c_xpub3,
                "client_signature_b64": sig3,
                "encrypted_credentials": list_env,
            },
            ag.relay.connection_generation,
        )
        r_list = _drain_outbound(ag)[-1]["payload"]
        assert r_list["ok"] is False and r_list["request_id"] == "req_list_json"
        assert r_list["error"]["code"] == "CryptoChannelError"

        # 6. Controller state is NOT stuck: a subsequent valid handshake succeeds!
        hs4 = ag.security.initiate_handshake("apk_malformed", "cli_nonce_mal_ok")
        sid4 = hs4["session_id"]
        c_xpriv4 = x25519.X25519PrivateKey.generate()
        c_xpub4 = base64.b64encode(c_xpriv4.public_key().public_bytes_raw()).decode("ascii")
        sig4 = base64.b64encode(
            apk_priv.sign(
                f"REMOTE296|2.0|{sid4}|apk_malformed|{ag.security.pc_device_id}|{c_xpub4}|{hs4['server_nonce']}|cli_nonce_mal_ok".encode("utf-8")
            )
        ).decode("ascii")
        shared4 = c_xpriv4.exchange(x25519.X25519PublicKey.from_public_bytes(base64.b64decode(hs4["pc_x25519_pub_b64"])))
        salt4 = hashlib.sha256((hs4["server_nonce"] + "cli_nonce_mal_ok").encode("utf-8")).digest()
        th4 = compute_handshake_transcript_hash(
            sid4, ag.security.pc_device_id, "apk_malformed", hs4["pc_x25519_pub_b64"], c_xpub4, hs4["server_nonce"], "cli_nonce_mal_ok"
        )
        ch4 = SessionCryptoChannel(sid4, ag.security.pc_device_id, "apk_malformed", shared4, salt4, th4, local_role="client")
        good_env = ch4.encrypt_message(
            {
                "manual_password_proof": ManualPasswordAuthenticator.compute_client_proof(
                    "StrongManualPassword99!", "apk_malformed", sid4, hs4["server_nonce"]
                ),
                "rotating_credential_proof": RotatingCredentialManager.compute_proof(
                    "ALPHA-111", "apk_malformed", sid4, hs4["server_nonce"]
                ),
            }
        )
        ag.relay._handle_encrypted_message(
            "apk_malformed",
            {
                "relay_type": "auth.handshake.complete",
                "request_id": "req_ok_after_err",
                "session_id": sid4,
                "client_x25519_pub_b64": c_xpub4,
                "client_signature_b64": sig4,
                "encrypted_credentials": good_env,
            },
            ag.relay.connection_generation,
        )
        r_ok = _drain_outbound(ag)[-1]["payload"]
        assert r_ok["ok"] is True
        assert ag.security.active_controller_session_id == sid4
        assert ag.relay.get_status()["state"] == RelayState.SESSION_ACTIVE.value
    finally:
        ag.stop("done")
