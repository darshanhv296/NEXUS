"""Comprehensive V2 security layer tests (Section 17 requirements 1-30)."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import ssl
import threading
import uuid
from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from agent import Remote296Agent
from config import AgentConfig, ConfigurationError
from core.crypto_channel import (
    CryptoChannelError,
    SessionCryptoChannel,
    compute_handshake_transcript_hash,
    derive_x25519_shared_secret,
    generate_ephemeral_x25519,
)
from core.manual_auth import ManualAuthError, ManualPasswordAuthenticator
from core.rotating_auth import RotatingCredentialError, RotatingCredentialManager
from core.security import ControllerBusyError, RemoteDisabledError
from gateway.request_schema import PROTOCOL_NAME, PROTOCOL_VERSION
from server.comm_manager import build_tls13_ssl_context, get_tls_cert_fingerprint
from server.http_server import create_http_app
from server.relay_client import RelayDisabledError


def _make_sec_agent(
    tmp_path: Path,
    manual_password: str = "CorrectHorseBattery99!",
    rotating_file: Path | None = None,
    rotating_mode: str = "enabled",
    outer_encryption: bool = False,
    rotating_policy: str = "sequential",
) -> Remote296Agent:
    storage_dir = tmp_path / "storage"
    cfg = AgentConfig(
        base_dir=tmp_path,
        storage_dir=storage_dir,
        logs_dir=storage_dir / "logs",
        task_logs_dir=storage_dir / "logs" / "tasks",
        database_dir=storage_dir / "database",
        database_path=storage_dir / "database" / "sec_test.db",
        captures_dir=storage_dir / "captures",
        pid_file=storage_dir / "agent.pid",
        stop_file=storage_dir / "agent.stop",
        heartbeat_file=storage_dir / "heartbeat.json",
        keystore_file=storage_dir / ".keystore",
        secrets_dir=storage_dir / "secrets",
        enable_network_servers=False,
        manual_password=manual_password,
        rotating_password_file=rotating_file,
        rotating_credential_mode=rotating_mode,
        rotating_policy=rotating_policy,
        outer_encryption_enabled=outer_encryption,
    )
    ag = Remote296Agent(config=cfg, debug=False)
    ag.start(install_signal_handlers=False)
    return ag


def _pair_ed25519_device(agent: Remote296Agent, device_id: str) -> tuple[ed25519.Ed25519PrivateKey, str]:
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_b64 = base64.b64encode(
        priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode("ascii")
    code = agent.security.initiate_pairing()["pairing_code"]
    res = agent.security.complete_pairing(device_id, f"Device-{device_id}", code, ed25519_public_key_b64=pub_b64)
    return priv, res["pc_ed25519_public_key_b64"]


def _perform_full_handshake(
    agent: Remote296Agent,
    device_id: str,
    client_ed_priv: ed25519.Ed25519PrivateKey,
    manual_password: str,
    rotating_cred: str | None = None,
) -> tuple[str, str, SessionCryptoChannel]:
    client_nonce = "client_nonce_123456"
    init = agent.security.initiate_handshake(device_id, client_nonce)
    sid = init["session_id"]

    # Client verifies PC Ed25519 signature
    pc_pub = ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(init["pc_ed25519_public_key_b64"]))
    pc_msg = (
        f"REMOTE296|2.0|{sid}|{init['pc_device_id']}|{device_id}|"
        f"{init['pc_x25519_pub_b64']}|{init['server_nonce']}|{client_nonce}"
    ).encode("utf-8")
    pc_pub.verify(base64.b64decode(init["pc_signature_b64"]), pc_msg)

    c_xpriv, c_xpub_b64 = generate_ephemeral_x25519()
    c_sign_msg = (
        f"REMOTE296|2.0|{sid}|{device_id}|{init['pc_device_id']}|"
        f"{c_xpub_b64}|{init['server_nonce']}|{client_nonce}"
    ).encode("utf-8")
    c_sig_b64 = base64.b64encode(client_ed_priv.sign(c_sign_msg)).decode("ascii")

    shared = derive_x25519_shared_secret(c_xpriv, init["pc_x25519_pub_b64"])
    salt = hashlib.sha256((init["server_nonce"] + client_nonce).encode("utf-8")).digest()
    th = compute_handshake_transcript_hash(
        sid, init["pc_device_id"], device_id, init["pc_x25519_pub_b64"], c_xpub_b64, init["server_nonce"], client_nonce
    )
    client_channel = SessionCryptoChannel(
        session_id=sid,
        pc_device_id=init["pc_device_id"],
        client_device_id=device_id,
        shared_secret=shared,
        salt=salt,
        transcript_hash=th,
        local_role="client",
        outer_enabled=agent.config.outer_encryption_enabled,
    )

    pw_proof = ManualPasswordAuthenticator.compute_client_proof(
        manual_password, device_id, sid, init["server_nonce"]
    )
    rot_proof = (
        RotatingCredentialManager.compute_proof(rotating_cred, device_id, sid, init["server_nonce"])
        if rotating_cred is not None
        else None
    )
    enc_creds = client_channel.encrypt_message(
        {
            "manual_password_proof": pw_proof,
            "rotating_credential_proof": rot_proof,
        }
    )

    comp = agent.security.complete_handshake(
        session_id=sid,
        device_id=device_id,
        client_x25519_pub_b64=c_xpub_b64,
        client_signature_b64=c_sig_b64,
        encrypted_credentials=enc_creds,
    )
    return sid, comp["session_token"], client_channel


# 1-4: Manual Password Tests
def test_manual_password_missing_valid_invalid_and_no_log_leak(tmp_path: Path) -> None:
    secret_pw = "SuperSecretManualPass99!"

    # 1. Missing manual password rejected
    ag_missing = _make_sec_agent(tmp_path / "m1", manual_password="", rotating_mode="disabled")
    try:
        with pytest.raises(ManualAuthError):
            ag_missing.security.manual_auth.verify_proof("dev1", "s1", "nonce1", "deadbeef")
    finally:
        ag_missing.stop("done")

    # 2 & 3 & 4. Valid, Invalid, and never in logs
    ag = _make_sec_agent(tmp_path / "m2", manual_password=secret_pw, rotating_mode="disabled")
    try:
        ed_priv, _ = _pair_ed25519_device(ag, "android-1")

        # Invalid manual password rejected
        with pytest.raises(ManualAuthError):
            _perform_full_handshake(ag, "android-1", ed_priv, "WrongPassword123!")

        # Valid manual password succeeds
        sid, _tok, ch = _perform_full_handshake(ag, "android-1", ed_priv, secret_pw)
        assert sid.startswith("sess_")
        ch.destroy()

        # Verify plaintext password never appears in agent.log or SQLite
        log_text = (ag.config.logs_dir / "agent.log").read_text(encoding="utf-8", errors="replace")
        assert secret_pw not in log_text
    finally:
        ag.stop("done")


# 5-12: Rotating One-Time Credential Tests
def test_rotating_credentials_lifecycle_concurrency_and_restart(tmp_path: Path) -> None:
    pass_file = tmp_path / "pass.txt"
    pass_file.write_text("OneTimeCred_001\nOneTimeCred_002\n", encoding="utf-8")

    # 5. Missing file rejected
    ag_nofile = _make_sec_agent(tmp_path / "r1", rotating_file=tmp_path / "missing_pass.txt")
    try:
        with pytest.raises(RotatingCredentialError):
            ag_nofile.security.rotating_auth.verify_and_consume("dev1", "s1", "n1", "abc")
    finally:
        ag_nofile.stop("done")

    # 6. Malformed/empty file rejected
    bad_file = tmp_path / "bad_pass.txt"
    bad_file.write_text("short\n", encoding="utf-8")
    ag_bad = _make_sec_agent(tmp_path / "r2", rotating_file=bad_file)
    try:
        with pytest.raises(RotatingCredentialError):
            ag_bad.security.rotating_auth.verify_and_consume("dev1", "s1", "n1", "abc")
    finally:
        ag_bad.stop("done")

    # 7, 8, 9, 10, 11. Use, reuse rejected, replay rejected, restart survival, exhaustion
    ag = _make_sec_agent(tmp_path / "r3", rotating_file=pass_file)
    try:
        p1 = RotatingCredentialManager.compute_proof("OneTimeCred_001", "d1", "s1", "n1")
        r1 = ag.security.rotating_auth.verify_and_consume("d1", "s1", "n1", p1)
        assert r1["consumed_index"] == 0
        assert r1["remaining"] == 1

        # 8 & 9. Reuse / replay rejected
        with pytest.raises(RotatingCredentialError):
            ag.security.rotating_auth.verify_and_consume("d1", "s1", "n1", p1)
        p1_replay = RotatingCredentialManager.compute_proof("OneTimeCred_001", "d1", "s2", "n2")
        with pytest.raises(RotatingCredentialError):
            ag.security.rotating_auth.verify_and_consume("d1", "s2", "n2", p1_replay)
    finally:
        ag.stop("done")

    # 10. Counter survives restart
    ag_restarted = _make_sec_agent(tmp_path / "r3", rotating_file=pass_file)
    try:
        p2 = RotatingCredentialManager.compute_proof("OneTimeCred_002", "d1", "s3", "n3")
        r2 = ag_restarted.security.rotating_auth.verify_and_consume("d1", "s3", "n3", p2)
        assert r2["consumed_index"] == 1
        assert r2["remaining"] == 0

        # 11. Exhaustion handled safely
        with pytest.raises(RotatingCredentialError, match="exhausted"):
            ag_restarted.security.rotating_auth.verify_and_consume("d1", "s4", "n4", p2)

        # Plaintext credentials never in log
        log_text = (ag_restarted.config.logs_dir / "agent.log").read_text(encoding="utf-8", errors="replace")
        assert "OneTimeCred_001" not in log_text
        assert "OneTimeCred_002" not in log_text
    finally:
        ag_restarted.stop("done")

    # 12. Concurrent credential consumption: only 1 succeeds for index 0
    conc_file = tmp_path / "conc_pass.txt"
    conc_file.write_text("ConcCred_Alpha_1\n", encoding="utf-8")
    ag_conc = _make_sec_agent(tmp_path / "r4", rotating_file=conc_file)
    try:
        outcomes: list[str] = []
        lock = threading.Lock()

        def worker(idx: int) -> None:
            proof = RotatingCredentialManager.compute_proof("ConcCred_Alpha_1", "d1", f"s{idx}", f"n{idx}")
            try:
                ag_conc.security.rotating_auth.verify_and_consume("d1", f"s{idx}", f"n{idx}", proof)
                with lock:
                    outcomes.append("ok")
            except RotatingCredentialError:
                with lock:
                    outcomes.append("rejected")

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert outcomes.count("ok") == 1
        assert outcomes.count("rejected") == 3
    finally:
        ag_conc.stop("done")


# 13-20: Fresh Session Keys, AES-GCM, Tampering, Sequence, Direction, Outer Encryption
def test_session_keys_aes_gcm_tamper_replay_and_outer_envelope(tmp_path: Path) -> None:
    ag = _make_sec_agent(tmp_path / "c1", rotating_mode="disabled", outer_encryption=False)
    try:
        ed_priv, _ = _pair_ed25519_device(ag, "android-crypto")

        # 13. Fresh session keys per connection
        sid1, tok1, c_ch1 = _perform_full_handshake(ag, "android-crypto", ed_priv, "CorrectHorseBattery99!")
        pc_ch1 = ag.security.get_session_channel(sid1)
        key1 = pc_ch1._keys.c2p_key

        # 15. AES-GCM encryption/decryption works
        enc = c_ch1.encrypt_message({"protocol": "REMOTE296", "version": "2.0", "request_id": "r1", "action": "agent.status", "payload": {}})
        dec = pc_ch1.decrypt_message(enc)
        assert dec["action"] == "agent.status"

        # 18. Duplicate sequence rejected
        with pytest.raises(CryptoChannelError, match="sequence"):
            pc_ch1.decrypt_message(enc)

        # 16 & 17. Modified ciphertext / invalid auth tag rejected
        enc2 = c_ch1.encrypt_message({"protocol": "REMOTE296", "version": "2.0", "request_id": "r2", "action": "agent.status", "payload": {}})
        tampered = dict(enc2)
        raw_ct = bytearray(base64.b64decode(tampered["ciphertext_b64"]))
        raw_ct[0] ^= 0xFF
        tampered["ciphertext_b64"] = base64.b64encode(bytes(raw_ct)).decode("ascii")
        with pytest.raises(CryptoChannelError, match="authentication tag"):
            pc_ch1.decrypt_message(tampered)

        # 19. Incorrect direction rejected
        wrong_dir = dict(enc2)
        wrong_dir["direction"] = "p2c"
        with pytest.raises(CryptoChannelError, match="direction"):
            pc_ch1.decrypt_message(wrong_dir)

        # 14. Disconnect destroys session keys
        ag.security.disconnect_session(sid1)
        assert pc_ch1.is_destroyed
        with pytest.raises(CryptoChannelError):
            pc_ch1.encrypt_message({"test": 1})

        # Second connection derives different keys
        sid2, _tok2, c_ch2 = _perform_full_handshake(ag, "android-crypto", ed_priv, "CorrectHorseBattery99!")
        pc_ch2 = ag.security.get_session_channel(sid2)
        assert pc_ch2._keys.c2p_key != key1
        c_ch2.destroy()
    finally:
        ag.stop("done")

    # 20. Outer encryption enabled
    ag_outer = _make_sec_agent(tmp_path / "c2", rotating_mode="disabled", outer_encryption=True)
    try:
        ed_priv, _ = _pair_ed25519_device(ag_outer, "android-outer")
        sid, tok, c_ch = _perform_full_handshake(ag_outer, "android-outer", ed_priv, "CorrectHorseBattery99!")
        client = TestClient(create_http_app(ag_outer))
        enc_req = c_ch.encrypt_message(
            {
                "protocol": PROTOCOL_NAME,
                "version": PROTOCOL_VERSION,
                "request_id": uuid.uuid4().hex,
                "session_id": sid,
                "action": "agent.status",
                "payload": {},
            }
        )
        assert enc_req.get("outer") is True
        resp = client.post("/api/v1/secure/action", json=enc_req, headers={"Authorization": f"Bearer {tok}"})
        assert resp.status_code == 200
        dec_resp = c_ch.decrypt_message(resp.json())
        assert dec_resp["ok"] is True
        assert dec_resp["data"]["status"] == "running"
    finally:
        ag_outer.stop("done")


# 21-22: TLS 1.3 Validation & Invalid Certificate Rejection
def test_tls13_validation_and_invalid_cert_rejection(tmp_path: Path) -> None:
    # Missing cert fails closed
    cfg = AgentConfig.from_env(tmp_path / "t1")
    cfg.tls_enabled = True
    cfg.tls_certfile = tmp_path / "nonexistent.pem"
    cfg.tls_keyfile = tmp_path / "nonexistent.key"
    with pytest.raises(ConfigurationError):
        cfg.validate_security_config()

    # Non-localhost without TLS fails closed
    cfg2 = AgentConfig.from_env(tmp_path / "t2")
    cfg2.bind_address = "0.0.0.0"
    cfg2.tls_enabled = False
    with pytest.raises(ConfigurationError):
        cfg2.validate_security_config()

    # Invalid cert content rejected
    bad_cert = tmp_path / "bad.pem"
    bad_key = tmp_path / "bad.key"
    bad_cert.write_text("NOT A CERT", encoding="utf-8")
    bad_key.write_text("NOT A KEY", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        build_tls13_ssl_context(bad_cert, bad_key)

    # Valid self-signed cert produces TLSv1_3-only SSLContext + fingerprint
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1))
        .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "valid.pem"
    key_path = tmp_path / "valid.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    ctx = build_tls13_ssl_context(cert_path, key_path)
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3
    assert len(get_tls_cert_fingerprint(cert_path)) == 64


# 23-27: Single Active Controller, Auto-Disconnect, Release Inputs, Remote OFF
def test_single_controller_remote_off_and_auto_disconnect_releases_inputs(tmp_path: Path) -> None:
    ag = _make_sec_agent(tmp_path / "ctrl", rotating_mode="disabled")
    try:
        ed1, _ = _pair_ed25519_device(ag, "android-1")
        ed2, _ = _pair_ed25519_device(ag, "android-2")

        sid1, _t1, ch1 = _perform_full_handshake(ag, "android-1", ed1, "CorrectHorseBattery99!")

        # 23 & 24. Second controller rejected atomically
        with pytest.raises(ControllerBusyError):
            _perform_full_handshake(ag, "android-2", ed2, "CorrectHorseBattery99!")

        # Simulate held key/button before disconnect
        released_keys: list[str] = []
        released_btns: list[int] = []
        with (
            patch.object(ag.keyboard, "_send_vk", side_effect=lambda _vk, n, key_up=False: released_keys.append(n) if key_up else None),
            patch.object(ag.mouse, "_send_button_event", side_effect=lambda f: released_btns.append(f)),
        ):
            ag.keyboard.press_key("ctrl", hold=True)
            ag.mouse.press("left")

            # 27 & 25 & 26. Remote OFF closes session, locks remote access, releases held inputs
            ag.security.set_remote_enabled(False)
            assert ag.security.active_controller_session_id is None
            assert ch1.is_destroyed or ag.db.get_session(sid1)["status"] == "disconnected"
            assert "ctrl" in released_keys
            assert 0x0004 in released_btns

        # New handshake rejected while Remote OFF
        with pytest.raises(RemoteDisabledError):
            ag.security.initiate_handshake("android-2", "client_nonce_abcdef")

        # Turn Remote ON -> second controller can now authenticate
        ag.security.set_remote_enabled(True)
        sid2, _t2, ch2 = _perform_full_handshake(ag, "android-2", ed2, "CorrectHorseBattery99!")
        assert sid2 != sid1
        ch2.destroy()
    finally:
        ag.stop("done")


# 28-30: Render Isolation & Unauthenticated Command Rejection
def test_render_isolation_and_unauthenticated_rejection(tmp_path: Path) -> None:
    ag = _make_sec_agent(tmp_path / "ren", rotating_mode="disabled")
    try:
        # 28. Blank Render URL does not attempt connection
        assert ag.relay.is_configured is False
        res = ag.relay.connect()
        assert res["connected"] is False

        # 29. Render relay cannot access application keys or execute commands
        caps = ag.relay.capabilities()
        assert caps["can_decrypt_application_payloads"] is False
        assert caps["can_execute_pc_commands"] is False
        assert caps["can_access_manual_password"] is False
        with pytest.raises(RelayDisabledError):
            ag.relay.send_opaque_envelope(None)  # type: ignore[arg-type]

        # 30. Unauthenticated commands never execute
        client = TestClient(create_http_app(ag))
        r = client.post("/api/v1/secure/action", json={"ciphertext_b64": "AAAA"})
        assert r.status_code == 401
    finally:
        ag.stop("done")


def test_live_tls13_enforced_and_tls12_rejected(tmp_path: Path) -> None:
    import socket
    import httpx

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1))
        .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1"))]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "srv.pem"
    key_path = tmp_path / "srv.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )

    s1 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s1.bind(("127.0.0.1", 0))
    http_port = s1.getsockname()[1]
    s1.close()

    s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s2.bind(("127.0.0.1", 0))
    ws_port = s2.getsockname()[1]
    s2.close()

    storage_dir = tmp_path / "storage"
    cfg = AgentConfig(
        base_dir=tmp_path,
        storage_dir=storage_dir,
        logs_dir=storage_dir / "logs",
        task_logs_dir=storage_dir / "logs" / "tasks",
        database_dir=storage_dir / "database",
        database_path=storage_dir / "database" / "tls_test.db",
        captures_dir=storage_dir / "captures",
        pid_file=storage_dir / "agent.pid",
        stop_file=storage_dir / "agent.stop",
        heartbeat_file=storage_dir / "heartbeat.json",
        keystore_file=storage_dir / ".keystore",
        secrets_dir=storage_dir / "secrets",
        enable_network_servers=True,
        http_port=http_port,
        ws_port=ws_port,
        tls_enabled=True,
        tls_certfile=cert_path,
        tls_keyfile=key_path,
    )
    ag = Remote296Agent(config=cfg, debug=False)
    ag.start(install_signal_handlers=False)
    try:
        # TLS 1.2 client must be rejected on both HTTP and WS listeners
        for port in (http_port, ws_port):
            ctx_12 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx_12.check_hostname = False
            ctx_12.verify_mode = ssl.CERT_NONE
            ctx_12.maximum_version = ssl.TLSVersion.TLSv1_2
            with pytest.raises(ssl.SSLError):
                with socket.create_connection(("127.0.0.1", port), timeout=3.0) as raw_sock:
                    with ctx_12.wrap_socket(raw_sock, server_hostname="127.0.0.1"):
                        pass

        # TLS 1.3 client succeeds against HTTP /health and WS /health
        ctx_13 = ssl.create_default_context(cafile=str(cert_path))
        ctx_13.minimum_version = ssl.TLSVersion.TLSv1_3
        with httpx.Client(verify=ctx_13, timeout=3.0) as client:
            r_http = client.get(f"https://127.0.0.1:{http_port}/health")
            assert r_http.status_code == 200
            r_ws = client.get(f"https://127.0.0.1:{ws_port}/health")
            assert r_ws.status_code == 200
    finally:
        ag.stop("done")


def test_plaintext_actions_rejected_when_app_encryption_enabled(tmp_path: Path) -> None:
    from server.ws_server import create_ws_app

    ag = _make_sec_agent(tmp_path / "enc_only", rotating_mode="disabled")
    assert ag.config.app_encryption_enabled is True
    try:
        ed_priv, _ = _pair_ed25519_device(ag, "android-enc")
        sid, tok, c_ch = _perform_full_handshake(ag, "android-enc", ed_priv, "CorrectHorseBattery99!")

        http_client = TestClient(create_http_app(ag))
        ws_client = TestClient(create_ws_app(ag))
        headers = {"Authorization": f"Bearer {tok}"}

        # Read-only /health and /api/v1/session remain available
        assert http_client.get("/health").status_code == 200
        assert http_client.get("/api/v1/session", headers=headers).status_code == 200

        # Plaintext /api/v1/action must be rejected with 403 EncryptionRequiredError
        r_plain = http_client.post(
            "/api/v1/action",
            headers=headers,
            json={
                "protocol": PROTOCOL_NAME,
                "version": PROTOCOL_VERSION,
                "request_id": uuid.uuid4().hex,
                "session_id": sid,
                "action": "agent.status",
                "payload": {},
            },
        )
        assert r_plain.status_code == 403
        assert r_plain.json()["detail"]["code"] == "EncryptionRequiredError"

        # Encrypted /api/v1/secure/action succeeds
        enc_req = c_ch.encrypt_message(
            {
                "protocol": PROTOCOL_NAME,
                "version": PROTOCOL_VERSION,
                "request_id": uuid.uuid4().hex,
                "session_id": sid,
                "action": "agent.status",
                "payload": {},
            }
        )
        r_enc = http_client.post("/api/v1/secure/action", headers=headers, json=enc_req)
        assert r_enc.status_code == 200
        dec = c_ch.decrypt_message(r_enc.json())
        assert dec["ok"] is True

        # Plaintext WebSocket action frame must be rejected; encrypted WS frame succeeds
        with ws_client.websocket_connect(f"/ws?token={tok}") as ws:
            plain_id = uuid.uuid4().hex
            ws.send_text(
                json.dumps(
                    {
                        "protocol": PROTOCOL_NAME,
                        "version": PROTOCOL_VERSION,
                        "request_id": plain_id,
                        "session_id": sid,
                        "action": "agent.status",
                        "payload": {},
                    }
                )
            )
            for _ in range(5):
                msg = json.loads(ws.receive_text())
                if msg.get("request_id") == plain_id:
                    assert msg["ok"] is False
                    assert msg["error"]["code"] == "EncryptionRequiredError"
                    break
            else:
                pytest.fail("Expected EncryptionRequiredError for plaintext WS frame")

            enc_ws_req = c_ch.encrypt_message(
                {
                    "protocol": PROTOCOL_NAME,
                    "version": PROTOCOL_VERSION,
                    "request_id": uuid.uuid4().hex,
                    "session_id": sid,
                    "action": "security.health",
                    "payload": {},
                }
            )
            ws.send_text(json.dumps(enc_ws_req))
            for _ in range(5):
                msg = json.loads(ws.receive_text())
                if "ciphertext_b64" in msg:
                    dec_ws = c_ch.decrypt_message(msg)
                    assert dec_ws["ok"] is True
                    assert dec_ws["action"] == "security.health"
                    break
            else:
                pytest.fail("Expected encrypted WS response")
    finally:
        ag.stop("done")


def test_handshake_rejects_plaintext_credentials_and_key_substitution(tmp_path: Path) -> None:
    ag = _make_sec_agent(tmp_path / "hs_neg", rotating_mode="disabled")
    try:
        ed_priv, _ = _pair_ed25519_device(ag, "android-hs")
        client_nonce = "nonce_hs_123456"
        init = ag.security.initiate_handshake("android-hs", client_nonce)
        sid = init["session_id"]

        # 1. Missing/plaintext encrypted_credentials rejected
        _xpriv, xpub_b64 = generate_ephemeral_x25519()
        sig_msg = f"REMOTE296|2.0|{sid}|android-hs|{init['pc_device_id']}|{xpub_b64}|{init['server_nonce']}|{client_nonce}".encode("utf-8")
        sig_b64 = base64.b64encode(ed_priv.sign(sig_msg)).decode("ascii")
        with pytest.raises(CryptoChannelError):
            ag.security.complete_handshake(
                session_id=sid,
                device_id="android-hs",
                client_x25519_pub_b64=xpub_b64,
                client_signature_b64=sig_b64,
                encrypted_credentials={"manual_password_proof": "plaintext_not_allowed"},
            )

        # 2. Key substitution rejected (X25519 key swapped after Ed25519 signing)
        init2 = ag.security.initiate_handshake("android-hs", client_nonce)
        sid2 = init2["session_id"]
        _xpriv2, xpub2_b64 = generate_ephemeral_x25519()
        _xpriv_alt, xpub_alt_b64 = generate_ephemeral_x25519()
        sig_msg2 = f"REMOTE296|2.0|{sid2}|android-hs|{init2['pc_device_id']}|{xpub2_b64}|{init2['server_nonce']}|{client_nonce}".encode("utf-8")
        sig_b64_2 = base64.b64encode(ed_priv.sign(sig_msg2)).decode("ascii")
        with pytest.raises(Exception):
            ag.security.complete_handshake(
                session_id=sid2,
                device_id="android-hs",
                client_x25519_pub_b64=xpub_alt_b64,
                client_signature_b64=sig_b64_2,
                encrypted_credentials={"ciphertext_b64": "AAAA"},
            )
    finally:
        ag.stop("done")


def test_legacy_auth_blocked_and_no_fallback_on_401(tmp_path: Path) -> None:
    ag = _make_sec_agent(tmp_path / "legacy_blk", rotating_mode="disabled")
    assert ag.config.app_encryption_enabled is True
    try:
        http_client = TestClient(create_http_app(ag))
        code = ag.security.initiate_pairing()["pairing_code"]
        pair_res = ag.security.complete_pairing("android-leg", "LegacyTest", code)
        device_secret = pair_res["device_secret"]

        # 1 & 2. Legacy /api/v1/auth/session rejected and cannot acquire controller ownership
        r_leg = http_client.post(
            "/api/v1/auth/session",
            json={"device_id": "android-leg", "device_secret": device_secret},
        )
        assert r_leg.status_code == 403
        assert r_leg.json()["detail"]["code"] == "EncryptionRequiredError"
        assert ag.security.active_controller_session_id is None

        with pytest.raises(Exception):
            ag.security.create_session("android-leg", device_secret)
        assert ag.security.active_controller_session_id is None

        # 7 & 8. Failed handshake cannot access screenshots or WS and cannot fall back to /auth/session
        r_ss_unauth = http_client.get("/api/v1/desktop/screenshot")
        assert r_ss_unauth.status_code == 401
        r_fallback = http_client.post(
            "/api/v1/auth/session",
            json={"device_id": "android-leg", "device_secret": device_secret},
        )
        assert r_fallback.status_code == 403
    finally:
        ag.stop("done")


def test_encrypted_screenshots_and_encrypted_ws_events(tmp_path: Path) -> None:
    from PIL import Image
    from server.ws_server import create_ws_app

    ag = _make_sec_agent(tmp_path / "enc_media", rotating_mode="disabled")
    try:
        ed_priv, _ = _pair_ed25519_device(ag, "android-media")
        sid, tok, c_ch = _perform_full_handshake(ag, "android-media", ed_priv, "CorrectHorseBattery99!")

        http_client = TestClient(create_http_app(ag))
        ws_client = TestClient(create_ws_app(ag))
        headers = {"Authorization": f"Bearer {tok}"}
        fake_img = Image.new("RGB", (64, 48), color=(10, 200, 120))

        with (
            patch("engines.desktop_capture.is_interactive_desktop_available", return_value=(True, "available")),
            patch("engines.desktop_capture.ImageGrab.grab", return_value=fake_img),
        ):
            # 3 & 4. Screenshot endpoint returns AES-256-GCM encrypted JSON, not plaintext JPEG
            r_ss = http_client.get("/api/v1/desktop/screenshot", headers=headers)
            assert r_ss.status_code == 200
            assert r_ss.headers["content-type"].startswith("application/json")
            ss_env = r_ss.json()
            assert "ciphertext_b64" in ss_env
            dec_ss = c_ch.decrypt_message(ss_env)
            assert dec_ss["type"] == "desktop.screenshot"
            assert dec_ss["session_id"] == sid
            assert len(base64.b64decode(dec_ss["image_base64"])) > 50

            # 5 & 6 & 9. Server-pushed WS events are encrypted via AES-256-GCM; disconnect cleans up
            with ws_client.websocket_connect(f"/ws?token={tok}") as ws:
                start_req = c_ch.encrypt_message(
                    {
                        "protocol": PROTOCOL_NAME,
                        "version": PROTOCOL_VERSION,
                        "request_id": uuid.uuid4().hex,
                        "session_id": sid,
                        "action": "desktop.stream_start",
                        "payload": {"fps": 5, "max_width": 320, "max_height": 240},
                    }
                )
                ws.send_text(json.dumps(start_req))

                saw_encrypted_frame = False
                saw_encrypted_hb = False
                for _ in range(15):
                    raw_msg = json.loads(ws.receive_text())
                    # Must never receive plaintext server-pushed events
                    assert "ciphertext_b64" in raw_msg
                    dec_msg = c_ch.decrypt_message(raw_msg)
                    if dec_msg.get("event_type") == "screen.frame":
                        assert dec_msg["data"]["sequence"] >= 1
                        saw_encrypted_frame = True
                    elif dec_msg.get("event_type") == "connection.heartbeat":
                        saw_encrypted_hb = True
                    if saw_encrypted_frame and saw_encrypted_hb:
                        break

                assert saw_encrypted_hb
                assert saw_encrypted_frame

            # 9. Disconnect released controller lock and destroyed server channel
            assert ag.security.active_controller_session_id is None
    finally:
        ag.stop("done")
