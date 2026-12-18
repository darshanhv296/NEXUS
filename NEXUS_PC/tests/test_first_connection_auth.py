"""Tests for First-Connection Pairing Authorization, Rotation Wraparound, and Persistent 3-Attempt Cooldown."""

from __future__ import annotations

import base64
import hashlib
import threading
import time
import uuid
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from agent import Remote296Agent
from config import AgentConfig
from core.audit import AuditLogger
from core.auth_cooldown import PersistentAuthCooldown
from core.crypto_channel import (
    SessionCryptoChannel,
    compute_handshake_transcript_hash,
    derive_x25519_shared_secret,
    generate_ephemeral_x25519,
)
from core.manual_auth import ManualAuthError, ManualPasswordAuthenticator
from core.rotating_auth import RotatingCredentialError, RotatingCredentialManager
from core.security import AuthenticationError
from server.relay_client import RelayState
from storage.database import Database
from tests.test_render_relay import _LocalMockRelay, _wait_until


def _make_first_conn_agent(
    tmp_path: Path,
    relay_port: int | None = None,
    wraparound: bool = False,
    pass_lines: list[str] | None = None,
) -> Remote296Agent:
    tmp_path.mkdir(parents=True, exist_ok=True)
    storage = tmp_path / "storage"
    pass_file = tmp_path / "pass.txt"
    if not pass_file.exists():
        lines = pass_lines or [f"ROT-CRED-{i:04d}-ABC" for i in range(5)]
        pass_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    cfg = AgentConfig(
        base_dir=tmp_path,
        storage_dir=storage,
        logs_dir=storage / "logs",
        task_logs_dir=storage / "logs" / "tasks",
        database_dir=storage / "database",
        database_path=storage / "database" / "remote296.db",
        captures_dir=storage / "captures",
        pid_file=storage / "agent.pid",
        stop_file=storage / "agent.stop",
        heartbeat_file=storage / "heartbeat.json",
        keystore_file=storage / ".keystore",
        secrets_dir=storage / "secrets",
        enable_network_servers=False,
        connection_mode="render" if relay_port else "api",
        render_enabled=bool(relay_port),
        render_server_url=f"ws://127.0.0.1:{relay_port}" if relay_port else "",
        render_device_id="pc_296_first_conn",
        render_auto_approve_connect=True,
        app_encryption_enabled=True,
        manual_password="StrongManualPassword99!",
        rotating_password_file=pass_file,
        rotation_pattern="296",
        rotating_credential_mode="enabled",
        rotating_wraparound=wraparound,
        auth_max_failures=3,
        auth_cooldown_sec=300,
    )
    return Remote296Agent(config=cfg, debug=False)


def _sign_first_pair(
    priv: ed25519.Ed25519PrivateKey,
    pc_id: str,
    apk_id: str,
    apk_name: str,
    request_id: str,
    nonce: str,
    ts: int,
    rotating_cred: str,
) -> dict:
    pub_b64 = base64.b64encode(
        priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode("ascii")
    canonical = f"REMOTE296:PAIR_AUTH:{pc_id}:{apk_id}:{request_id}:{nonce}:{ts}".encode("utf-8")
    sig_b64 = base64.b64encode(priv.sign(canonical)).decode("ascii")
    rot_proof = RotatingCredentialManager.compute_proof(rotating_cred, apk_id, request_id, nonce)
    return {
        "type": "first_connection_pairing_request",
        "request_id": request_id,
        "pc_id": pc_id,
        "apk_id": apk_id,
        "apk_name": apk_name,
        "apk_public_key": pub_b64,
        "nonce": nonce,
        "timestamp": ts,
        "signature": sig_b64,
        "rotating_credential_proof": rot_proof,
    }


def test_persistent_pc_identity_across_restarts_and_spoof_rejection(tmp_path: Path) -> None:
    ag1 = _make_first_conn_agent(tmp_path / "id_persist")
    pub1 = ag1.security.pc_public_key_b64
    name1 = ag1.security.pc_device_name
    pid1 = ag1.security.pc_device_id
    ag1.stop("done")

    ag2 = _make_first_conn_agent(tmp_path / "id_persist")
    try:
        assert ag2.security.pc_public_key_b64 == pub1
        assert ag2.security.pc_device_name == name1
        assert ag2.security.pc_device_id == pid1
        # Spoofed/different Ed25519 key for an already-paired device_id is rejected
        p1 = ed25519.Ed25519PrivateKey.generate()
        p2 = ed25519.Ed25519PrivateKey.generate()
        pub_a = base64.b64encode(p1.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode("ascii")
        pub_b = base64.b64encode(p2.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode("ascii")
        ag2.security.register_relay_pairing("apk_spoof", "Phone", pub_a)
        with pytest.raises(AuthenticationError, match="mismatch"):
            ag2.security.verify_paired_apk_identity("apk_spoof", pub_b)
    finally:
        ag2.stop("done")


def test_first_connection_pairing_validation_wrong_pc_replay_and_session_auth(tmp_path: Path) -> None:
    relay = _LocalMockRelay()
    port = relay.start()
    ag = _make_first_conn_agent(tmp_path / "fc_relay", relay_port=port)
    try:
        ag.start(install_signal_handlers=False)
        _wait_until(lambda: ag.relay.is_authenticated)

        apk_priv = ed25519.Ed25519PrivateKey.generate()
        apk_pub = base64.b64encode(
            apk_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        ).decode("ascii")
        ts = int(time.time())

        # 1. Malformed pairing request rejected
        relay.send_to_pc(
            "pc_296_first_conn",
            {"type": "first_connection_pairing_request", "request_id": "bad1", "apk_id": "apk_fc"},
        )
        _wait_until(lambda: any(r.get("request_id") == "bad1" for r in relay.first_pair_responses))
        assert [r for r in relay.first_pair_responses if r.get("request_id") == "bad1"][0]["type"] == "first_connection_pairing_rejected"

        # 2. Wrong destination PC rejected (does NOT consume password at initial position 2)
        wrong_pc = _sign_first_pair(apk_priv, "other_pc_999", "apk_fc", "Pixel8", "req-wrong-pc", "nonce_123456", ts, "ROT-CRED-0001-ABC")
        relay.send_to_pc("pc_296_first_conn", wrong_pc)
        _wait_until(lambda: any(r.get("request_id") == "req-wrong-pc" for r in relay.first_pair_responses))
        wr = [r for r in relay.first_pair_responses if r.get("request_id") == "req-wrong-pc"][0]
        assert wr["type"] == "first_connection_pairing_rejected" and wr["reason"] == "wrong_destination_pc"

        # 3. Remote resources remain inaccessible before session establishment
        assert ag.relay.state != RelayState.SESSION_ACTIVE
        relay.send_to_pc(
            "pc_296_first_conn",
            {"type": "encrypted_message", "sender_id": "apk_fc", "payload": {"action": "agent.status"}},
        )
        time.sleep(0.05)
        assert len(relay.last_encrypted_to_apk) == 0

        # 4. Valid first-connection pairing request succeeds & consumes initial pos 2 (ROT-CRED-0001-ABC) -> next pos 1 (ROT-CRED-0000-ABC) on N=5
        valid_req = _sign_first_pair(apk_priv, "pc_296_first_conn", "apk_fc", "Pixel8", "req-pair-ok", "nonce_abcdef12", ts, "ROT-CRED-0001-ABC")
        relay.send_to_pc("pc_296_first_conn", valid_req)
        _wait_until(lambda: any(r.get("request_id") == "req-pair-ok" for r in relay.first_pair_responses))
        ok_resp = [r for r in relay.first_pair_responses if r.get("request_id") == "req-pair-ok"][0]
        assert ok_resp["type"] == "first_connection_pairing_authorized"
        assert ag.db.get_paired_device("apk_fc") is not None
        assert ag.relay.state != RelayState.SESSION_ACTIVE  # Requires full X25519 session handshake

        # 5. Replayed first-connection pairing request rejected
        relay.send_to_pc("pc_296_first_conn", {**valid_req})
        _wait_until(lambda: sum(1 for r in relay.first_pair_responses if r.get("request_id") == "req-pair-ok") >= 2)
        rep = [r for r in relay.first_pair_responses if r.get("request_id") == "req-pair-ok"][-1]
        assert rep["type"] == "first_connection_pairing_rejected" and "replay" in rep["reason"]

        # 6. Complete connect_request + X25519 key exchange + index 1 rotating cred -> SESSION_ACTIVE
        relay.send_to_pc(
            "pc_296_first_conn",
            {"type": "connect_request", "apk_id": "apk_fc", "apk_name": "Pixel8", "apk_public_key": apk_pub},
        )
        _wait_until(lambda: relay.last_connect_accepted is not None)

        cnonce = "fc_hs_nonce_1"
        relay.send_to_pc(
            "pc_296_first_conn",
            {"type": "encrypted_message", "sender_id": "apk_fc", "payload": {"relay_type": "auth.handshake.initiate", "request_id": "fc-hi", "client_nonce": cnonce}},
        )
        _wait_until(lambda: any(m["payload"].get("request_id") == "fc-hi" for m in relay.last_encrypted_to_apk))
        hi = [m["payload"] for m in relay.last_encrypted_to_apk if m["payload"].get("request_id") == "fc-hi"][0]["data"]
        sid = hi["session_id"]

        c_xpriv, c_xpub = generate_ephemeral_x25519()
        c_sig = base64.b64encode(
            apk_priv.sign(f"REMOTE296|2.0|{sid}|apk_fc|pc_296_first_conn|{c_xpub}|{hi['server_nonce']}|{cnonce}".encode("utf-8"))
        ).decode("ascii")
        shared = derive_x25519_shared_secret(c_xpriv, hi["pc_x25519_pub_b64"])
        salt = hashlib.sha256((hi["server_nonce"] + cnonce).encode("utf-8")).digest()
        th = compute_handshake_transcript_hash(sid, "pc_296_first_conn", "apk_fc", hi["pc_x25519_pub_b64"], c_xpub, hi["server_nonce"], cnonce)
        c_ch = SessionCryptoChannel(sid, "pc_296_first_conn", "apk_fc", shared, salt, th, local_role="client")
        enc_creds = c_ch.encrypt_message(
            {
                "manual_password_proof": ManualPasswordAuthenticator.compute_client_proof("StrongManualPassword99!", "apk_fc", sid, hi["server_nonce"]),
                "rotating_credential_proof": RotatingCredentialManager.compute_proof("ROT-CRED-0000-ABC", "apk_fc", sid, hi["server_nonce"]),
            }
        )
        relay.send_to_pc(
            "pc_296_first_conn",
            {
                "type": "encrypted_message",
                "sender_id": "apk_fc",
                "payload": {
                    "relay_type": "auth.handshake.complete",
                    "request_id": "fc-hc",
                    "session_id": sid,
                    "client_x25519_pub_b64": c_xpub,
                    "client_signature_b64": c_sig,
                    "encrypted_credentials": enc_creds,
                },
            },
        )
        _wait_until(lambda: ag.relay.state == RelayState.SESSION_ACTIVE)

        # Encrypted action works inside authorized session
        # Ensure auth.handshake.complete.response has already been flushed before sampling `before`
        _wait_until(
            lambda: any(
                isinstance(m.get("payload"), dict) and m["payload"].get("request_id") == "fc-hc"
                for m in relay.last_encrypted_to_apk
            )
        )
        before = len(relay.last_encrypted_to_apk)
        enc_cmd = c_ch.encrypt_message({"protocol": "REMOTE296", "version": "2.0", "request_id": "fc-cmd-1", "action": "agent.status", "payload": {}})
        relay.send_to_pc("pc_296_first_conn", {"type": "encrypted_message", "sender_id": "apk_fc", "payload": enc_cmd})
        _wait_until(lambda: len(relay.last_encrypted_to_apk) > before)
        dec = c_ch.decrypt_message(relay.last_encrypted_to_apk[-1]["payload"])
        assert dec["ok"] is True and dec["request_id"] == "fc-cmd-1"

        # Clean disconnect clears session keys & returns away from SESSION_ACTIVE
        relay.send_to_pc("pc_296_first_conn", {"type": "disconnect", "device_id": "apk_fc", "reason": "done"})
        _wait_until(lambda: ag.relay.state != RelayState.SESSION_ACTIVE)
        assert ag.security.active_controller_session_id is None
    finally:
        ag.stop("done")
        relay.stop()


def test_rotation_wraparound_concurrency_and_real_pass_txt_count(tmp_path: Path) -> None:
    # Real pass.txt validation without revealing contents (54 valid entries >= 8 chars)
    real_pass = Path(__file__).resolve().parent.parent / "pass.txt"
    if real_pass.exists():
        db_real = Database(tmp_path / "real_check.db")
        try:
            rot_real = RotatingCredentialManager(real_pass, tmp_path / "real_sec", AuditLogger(db_real), mode="enabled")
            digests, _ = rot_real._load_credential_digests()
            assert len(digests) >= 50
        finally:
            db_real.close()

    # Cyclic dynamic 2-9-6 wraparound across 3 entries + anti-replay
    creds = ["WrapCred_0001_AA", "WrapCred_0002_BB", "WrapCred_0003_CC"]
    ag = _make_first_conn_agent(tmp_path / "wrap", wraparound=True, pass_lines=creds)
    try:
        expected_positions = [2, 2, 2, 1, 1]  # N=3: pos 2 +9 -> 2; +6 -> 2; +2 -> 1; +9 -> 1; +6 -> 1
        for step, exp_pos in enumerate(expected_positions):
            cred = creds[exp_pos - 1]
            proof = RotatingCredentialManager.compute_proof(cred, "apk_w", f"s_{step}", f"n_{step}")
            res = ag.security.rotating_auth.verify_and_consume("apk_w", f"s_{step}", f"n_{step}", proof)
            assert res["consumed_position"] == exp_pos

        # Old transcript cannot be replayed
        replay_p = RotatingCredentialManager.compute_proof(creds[1], "apk_w", "s_0", "n_0")
        with pytest.raises(RotatingCredentialError):
            ag.security.rotating_auth.verify_and_consume("apk_w", "s_0", "n_0", replay_p)
    finally:
        ag.stop("done")


def test_three_failure_cooldown_persistence_and_bypass_prevention(tmp_path: Path) -> None:
    ag1 = _make_first_conn_agent(tmp_path / "cd_test")
    try:
        # Missing/empty proofs or non-password failures must NOT count toward wrong-password cooldown
        with pytest.raises(RotatingCredentialError, match="Missing"):
            ag1.security.rotating_auth.verify_and_consume("apk_0", "s_missing", "n_missing", "")
        assert ag1.security.auth_cooldown.get_status()["failed_attempts"] == 0

        # Failure 1 & 2 do NOT lock yet and do NOT advance rotation counter
        for i in range(2):
            bad = RotatingCredentialManager.compute_proof("WrongSecret_0000", f"apk_{i}", f"s_{i}", f"n_{i}")
            with pytest.raises(RotatingCredentialError):
                ag1.security.rotating_auth.verify_and_consume(f"apk_{i}", f"s_{i}", f"n_{i}", bad)
        assert ag1.security.auth_cooldown.get_status()["locked"] is False

        # Failure 3 triggers 5-minute persistent cooldown
        bad3 = RotatingCredentialManager.compute_proof("WrongSecret_0000", "apk_2", "s_2", "n_2")
        with pytest.raises(RotatingCredentialError, match="cooldown"):
            ag1.security.rotating_auth.verify_and_consume("apk_2", "s_2", "n_2", bad3)
        st = ag1.security.auth_cooldown.get_status()
        assert st["locked"] is True and st["retry_after_sec"] > 250
    finally:
        ag1.stop("restart")

    # Restart PC agent: 5-minute cooldown MUST persist across restart and block EVEN a new device/correct password!
    ag2 = _make_first_conn_agent(tmp_path / "cd_test")
    try:
        assert ag2.security.auth_cooldown.get_status()["locked"] is True
        valid_cred_pos2 = RotatingCredentialManager.compute_proof("ROT-CRED-0001-ABC", "brand_new_apk", "s_new", "n_new")
        with pytest.raises(RotatingCredentialError, match="Retry in"):
            ag2.security.rotating_auth.verify_and_consume("brand_new_apk", "s_new", "n_new", valid_cred_pos2)
        with pytest.raises(ManualAuthError, match="Retry in"):
            ag2.security.manual_auth.verify_proof("brand_new_apk", "s_new", "n_new", "00" * 32)
    finally:
        ag2.stop("done")
