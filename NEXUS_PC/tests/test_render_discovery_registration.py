"""Phase 4 verification tests for PC-side Render authentication, registration, heartbeat, PAIRING_REQUIRED, and reconnect."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from pathlib import Path
from typing import Any

import websockets
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from agent import Remote296Agent
from config import AgentConfig
from core.crypto_channel import (
    SessionCryptoChannel,
    compute_handshake_transcript_hash,
)
from core.manual_auth import ManualPasswordAuthenticator
from core.rotating_auth import RotatingCredentialManager
from server.relay_client import RelayState


class _InspectableMockRelay:
    """In-process mock Render WebSocket server recording full challenge/register/heartbeat traffic."""

    def __init__(
        self,
        *,
        challenge_override: dict[str, Any] | None = None,
        register_status_override: str = "authenticated",
        send_error_on_register: bool = False,
        heartbeat_interval: float = 0.3,
        heartbeat_timeout: float = 1.2,
    ) -> None:
        self.port: int = 0
        self.challenge_override = challenge_override
        self.register_status_override = register_status_override
        self.send_error_on_register = send_error_on_register
        self.heartbeat_interval = heartbeat_interval
        self.heartbeat_timeout = heartbeat_timeout

        self.connections: list[Any] = []
        self.register_messages: list[dict[str, Any]] = []
        self.heartbeats_received: list[dict[str, Any]] = []
        self.pcs: dict[str, Any] = {}
        self.disconnect_messages: list[dict[str, Any]] = []
        self.first_pair_responses: list[dict[str, Any]] = []
        self.device_status_messages: list[dict[str, Any]] = []

        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._stop_ev: asyncio.Event | None = None

    def start(self) -> int:
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        assert self._ready.wait(timeout=5.0)
        return self.port

    def stop(self) -> None:
        if self._loop and self._stop_ev and not self._loop.is_closed():
            try:
                self._loop.call_soon_threadsafe(self._stop_ev.set)
            except RuntimeError:
                pass
        if self._thread:
            self._thread.join(timeout=5.0)

    def _run(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        self._stop_ev = asyncio.Event()
        loop.run_until_complete(self._serve())
        loop.close()

    async def _serve(self) -> None:
        server = await websockets.serve(self._handler, "127.0.0.1", 0)
        self.port = server.sockets[0].getsockname()[1]
        self._ready.set()
        assert self._stop_ev is not None
        await self._stop_ev.wait()
        server.close()
        await server.wait_closed()

    async def _handler(self, ws: Any) -> None:
        self.connections.append(ws)
        nonce = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
        challenge = (
            dict(self.challenge_override)
            if self.challenge_override is not None
            else {
                "type": "auth_challenge",
                "nonce": nonce,
                "server_time": int(time.time()),
                "heartbeat_interval": self.heartbeat_interval,
                "heartbeat_timeout": self.heartbeat_timeout,
            }
        )
        await ws.send(json.dumps(challenge))
        device_id: str | None = None
        try:
            async for raw in ws:
                msg = json.loads(raw)
                mtype = msg.get("type")
                if mtype == "register_pc":
                    self.register_messages.append(msg)
                    if self.send_error_on_register:
                        await ws.send(json.dumps({"type": "error", "code": "invalid_signature", "message": "rejected"}))
                        await ws.close(code=4001)
                        return

                    did = msg["device_id"]
                    pub_b64 = msg["public_key"]
                    ts = int(msg["timestamp"])
                    sig_b64 = msg["signature"]
                    transcript = f"REMOTE296:REGISTER:pc:{did}:{msg['nonce']}:{ts}".encode("utf-8")
                    pub = ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64))
                    pub.verify(base64.b64decode(sig_b64), transcript)

                    device_id = did
                    if self.register_status_override == "authenticated":
                        self.pcs[did] = ws
                    await ws.send(
                        json.dumps(
                            {
                                "type": "register_pc",
                                "status": self.register_status_override,
                                "device_id": did,
                                "device_name": msg.get("device_name"),
                            }
                        )
                    )
                elif mtype == "heartbeat":
                    self.heartbeats_received.append(msg)
                    await ws.send(json.dumps({"type": "heartbeat", "server_time": int(time.time())}))
                elif mtype == "disconnect":
                    self.disconnect_messages.append(msg)
                elif mtype in ("first_connection_pairing_authorized", "first_connection_pairing_rejected"):
                    self.first_pair_responses.append(msg)
                elif mtype == "device_status":
                    self.device_status_messages.append(msg)
        except websockets.exceptions.ConnectionClosed:
            pass
        finally:
            if device_id and self.pcs.get(device_id) is ws:
                self.pcs.pop(device_id, None)

    def send_to_pc(self, device_id: str, msg: dict[str, Any]) -> None:
        assert self._loop is not None
        ws = self.pcs.get(device_id)
        assert ws is not None, f"PC {device_id} not connected"
        asyncio.run_coroutine_threadsafe(ws.send(json.dumps(msg)), self._loop).result(timeout=3.0)

    def drop_pc(self, device_id: str) -> None:
        assert self._loop is not None
        ws = self.pcs.get(device_id)
        if ws is not None:
            asyncio.run_coroutine_threadsafe(ws.close(code=1011, reason="network_drop"), self._loop).result(timeout=3.0)


def _make_agent(
    tmp_path: Path,
    relay_port: int,
    *,
    device_id: str = "pc_296_DESKTOP-T58I1VV",
) -> Remote296Agent:
    tmp_path.mkdir(parents=True, exist_ok=True)
    storage = tmp_path / "storage"
    pass_file = tmp_path / "pass.txt"
    pass_file.write_text("ONE-TIME-PASS-111\nONE-TIME-PASS-222\nONE-TIME-PASS-333\n", encoding="utf-8")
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
        connection_mode="render",
        render_enabled=True,
        render_server_url=f"ws://127.0.0.1:{relay_port}",
        render_device_id=device_id,
        manual_password="StrongManualPassword99!",
        rotating_password_file=pass_file,
        rotating_credential_mode="enabled",
        rotating_policy="dynamic_296",
        app_encryption_enabled=True,
    )
    return Remote296Agent(config=cfg, debug=False)


def _wait_until(pred, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return
        time.sleep(0.05)
    raise AssertionError("Condition timed out")


def test_challenge_registration_state_pairing_required_and_heartbeat(tmp_path: Path) -> None:
    """Verify tests 1, 2, 3, 5, 6, 7, and 10: challenge -> signed register_pc -> authenticated PAIRING_REQUIRED -> heartbeats."""
    relay = _InspectableMockRelay(heartbeat_interval=0.25, heartbeat_timeout=1.5)
    port = relay.start()
    ag = _make_agent(tmp_path / "ag_main", port)
    try:
        ag.start(install_signal_handlers=False)
        _wait_until(lambda: ag.relay.is_authenticated and "pc_296_DESKTOP-T58I1VV" in relay.pcs)

        # (2, 5) Exactly one register_pc with full expected fields and valid Ed25519 signature
        assert len(relay.register_messages) == 1
        reg = relay.register_messages[0]
        assert reg["type"] == "register_pc"
        assert reg["device_id"] == "pc_296_DESKTOP-T58I1VV"
        assert reg["device_name"] == ag.security.pc_device_name
        assert reg["public_key"] == ag.security.pc_public_key_b64
        assert reg["remote_enabled"] is True
        assert reg["busy"] is False

        # (1, 2) Authenticated with 0 paired devices -> WAITING_FOR_DEVICE & discoverable=True
        st = ag.relay.get_status()
        assert st["connected"] is True
        assert st["authenticated"] is True
        assert st["discoverable"] is True
        assert st["paired_devices_count"] == 0
        assert st["state"] == RelayState.WAITING_FOR_DEVICE.value
        assert st["last_error"] is None
        _wait_until(lambda: any(a["operation"] == "relay.registered" and a["status"] == "ok" for a in ag.audit.recent(20)))

        # (2, 6, 10) Heartbeats sent on interval, acks advance last_heartbeat_at without losing online/discoverable state
        first_hb_at = st["last_heartbeat_at"]
        _wait_until(lambda: len(relay.heartbeats_received) >= 2, timeout=3.0)
        _wait_until(lambda: (ag.relay.get_status()["last_heartbeat_at"] or 0.0) > (first_hb_at or 0.0), timeout=3.0)
        assert ag.relay.is_authenticated is True
        assert ag.relay.is_connected is True
        assert ag.relay.get_status()["discoverable"] is True
        assert ag.relay.state == RelayState.WAITING_FOR_DEVICE

        # (7) Manual pairing_complete queues for explicit approval (PAIRING_REQUIRED), never auto-approves
        apk_pub = base64.b64encode(
            ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw()
        ).decode("ascii")
        relay.send_to_pc(
            "pc_296_DESKTOP-T58I1VV",
            {"type": "pairing_challenge", "challenge_id": "ch_1", "code": "123456"},
        )
        _wait_until(lambda: ag.relay.get_latest_pairing_challenge() is not None)
        relay.send_to_pc(
            "pc_296_DESKTOP-T58I1VV",
            {"type": "pairing_complete", "apk_id": "apk_p1", "apk_name": "Pixel", "apk_public_key": apk_pub},
        )
        _wait_until(lambda: "apk_p1" in ag.relay.get_status()["pending_pairings"])
        assert ag.relay.state == RelayState.PAIRING_REQUIRED
        assert ag.relay.get_status()["paired_devices_count"] == 0
        ag.relay.approve_pairing("apk_p1")
        assert ag.relay.state == RelayState.WAITING_FOR_DEVICE
        assert ag.relay.get_status()["paired_devices_count"] == 1
        assert ag.relay.is_authenticated is True
    finally:
        # (9) Connection cleanup on relay stop & agent stop
        ag.relay.stop()
        st_stopped = ag.relay.get_status()
        assert st_stopped["state"] == RelayState.STOPPED.value
        assert st_stopped["connected"] is False
        assert st_stopped["authenticated"] is False
        assert st_stopped["pending_pairings"] == []
        assert st_stopped["pending_connects"] == []
        assert ag.relay.get_latest_pairing_challenge() is None
        assert len(ag.event_bus._subscribers.get("*", [])) == 0
        ag.stop("test_done")
        relay.stop()


def test_identity_preservation_and_reconnect_across_drop_and_restart(tmp_path: Path) -> None:
    """Verify tests 4, 8, 9, 10: PC identity preserved and state stays authenticated after drop & agent restart."""
    relay = _InspectableMockRelay(heartbeat_interval=0.4, heartbeat_timeout=2.0)
    port = relay.start()
    ag_dir = tmp_path / "ag_persist"

    ag1 = _make_agent(ag_dir, port)
    try:
        ag1.start(install_signal_handlers=False)
        _wait_until(lambda: ag1.relay.is_authenticated and "pc_296_DESKTOP-T58I1VV" in relay.pcs)
        pub1 = ag1.security.pc_public_key_b64
        gen1 = ag1.relay.connection_generation
        old_ws = relay.pcs["pc_296_DESKTOP-T58I1VV"]

        # (8) Temporary network drop forces clean cleanup & automatic reconnect + re-registration
        relay.drop_pc("pc_296_DESKTOP-T58I1VV")
        _wait_until(
            lambda: ag1.relay.is_authenticated
            and ag1.relay.connection_generation > gen1
            and relay.pcs.get("pc_296_DESKTOP-T58I1VV") not in (None, old_ws),
            timeout=6.0,
        )
        assert len(relay.register_messages) == 2
        assert relay.register_messages[1]["public_key"] == pub1
        assert relay.register_messages[1]["device_id"] == "pc_296_DESKTOP-T58I1VV"

        # Pair an APK so restart verifies WAITING_FOR_DEVICE (no accidental loss of paired/identity state)
        apk_priv = ed25519.Ed25519PrivateKey.generate()
        apk_pub = base64.b64encode(
            apk_priv.public_key().public_bytes_raw()
        ).decode("ascii")
        ag1.security.register_relay_pairing("apk_saved", "Pixel-8", apk_pub)
    finally:
        ag1.stop("restart_test")

    assert relay.disconnect_messages, "Expected graceful disconnect frame on agent stop"

    # (4) Full PC agent restart reuses the exact same DPAPI Ed25519 key & ID and enters WAITING_FOR_DEVICE
    ag2 = _make_agent(ag_dir, port)
    try:
        ag2.start(install_signal_handlers=False)
        _wait_until(lambda: ag2.relay.is_authenticated and "pc_296_DESKTOP-T58I1VV" in relay.pcs)
        assert ag2.security.pc_public_key_b64 == pub1
        assert ag2.security.pc_device_id == "pc_296_DESKTOP-T58I1VV"
        assert ag2.relay.state == RelayState.WAITING_FOR_DEVICE
    finally:
        ag2.stop("done")
        relay.stop()


def test_errors_never_swallowed_or_reported_as_authenticated(tmp_path: Path) -> None:
    """Verify tests 1, 3, 11: bad auth_challenge or rejected register_pc never sets authenticated=True."""
    # Case A: invalid short nonce in auth_challenge
    relay_bad_ch = _InspectableMockRelay(
        challenge_override={"type": "auth_challenge", "nonce": "short", "heartbeat_interval": 1}
    )
    port_a = relay_bad_ch.start()
    ag_a = _make_agent(tmp_path / "ag_bad_ch", port_a)
    try:
        ag_a.start(install_signal_handlers=False)
        _wait_until(lambda: len(relay_bad_ch.connections) >= 1 and ag_a.relay.get_status()["last_error"] is not None, timeout=4.0)
        assert ag_a.relay.is_authenticated is False
        assert "nonce" in str(ag_a.relay.get_status()["last_error"]).lower()
    finally:
        ag_a.stop("done")
        relay_bad_ch.stop()

    # Case B: register_pc rejected with error frame
    relay_rej = _InspectableMockRelay(send_error_on_register=True)
    port_b = relay_rej.start()
    ag_b = _make_agent(tmp_path / "ag_rej", port_b)
    try:
        ag_b.start(install_signal_handlers=False)
        _wait_until(lambda: len(relay_rej.register_messages) >= 1 and ag_b.relay.get_status()["last_error"] is not None, timeout=4.0)
        assert ag_b.relay.is_authenticated is False
        assert "failed" in str(ag_b.relay.get_status()["last_error"]).lower()
    finally:
        ag_b.stop("done")
        relay_rej.stop()


def test_first_connection_pairing_authorization_and_rejections(tmp_path: Path) -> None:
    """Verify Section 5 items 1-8: discoverable at 0 paired devices, rejects bad sig/cred/revoked, approves valid, preserves auth."""
    relay = _InspectableMockRelay(heartbeat_interval=0.4, heartbeat_timeout=2.0)
    port = relay.start()
    ag = _make_agent(tmp_path / "ag_fc", port)
    try:
        ag.start(install_signal_handlers=False)
        _wait_until(lambda: ag.relay.is_authenticated and "pc_296_DESKTOP-T58I1VV" in relay.pcs)
        assert ag.relay.state == RelayState.WAITING_FOR_DEVICE
        assert ag.relay.get_status()["paired_devices_count"] == 0
        assert ag.relay.get_status()["discoverable"] is True

        apk_priv = ed25519.Ed25519PrivateKey.generate()
        apk_pub = base64.b64encode(apk_priv.public_key().public_bytes_raw()).decode("ascii")
        wrong_priv = ed25519.Ed25519PrivateKey.generate()
        ts = int(time.time())

        def _build_req(
            *,
            signer: ed25519.Ed25519PrivateKey,
            apk_id: str,
            req_id: str,
            nonce: str,
            cred: str,
        ) -> dict[str, Any]:
            canonical = f"REMOTE296:PAIR_AUTH:pc_296_DESKTOP-T58I1VV:{apk_id}:{req_id}:{nonce}:{ts}".encode("utf-8")
            sig = base64.b64encode(signer.sign(canonical)).decode("ascii")
            return {
                "type": "first_connection_pairing_request",
                "request_id": req_id,
                "pc_id": "pc_296_DESKTOP-T58I1VV",
                "apk_id": apk_id,
                "apk_name": f"Pixel-{apk_id}",
                "apk_public_key": apk_pub,
                "nonce": nonce,
                "timestamp": ts,
                "signature": sig,
                "rotating_credential_proof": RotatingCredentialManager.compute_proof(cred, apk_id, req_id, nonce),
            }

        # (4, 8) Invalid Android signature rejected; Render remains authenticated & discoverable
        bad_sig = _build_req(signer=wrong_priv, apk_id="apk_bad_sig", req_id="r-badsig", nonce="nonce_badsig_1", cred="ONE-TIME-PASS-111")
        relay.send_to_pc("pc_296_DESKTOP-T58I1VV", bad_sig)
        _wait_until(lambda: any(r.get("request_id") == "r-badsig" for r in relay.first_pair_responses))
        r1 = [r for r in relay.first_pair_responses if r.get("request_id") == "r-badsig"][0]
        assert r1["type"] == "first_connection_pairing_rejected" and r1["reason"] == "invalid_device_signature"
        assert ag.relay.is_authenticated is True
        assert ag.relay.get_status()["discoverable"] is True
        assert ag.relay.state == RelayState.WAITING_FOR_DEVICE
        assert ag.security.rotating_auth.get_state_summary()["current_position"] == 1

        # (5, 8) Invalid rotating credential rejected without advancing dynamic 2-9-6 position
        bad_rot = _build_req(signer=apk_priv, apk_id="apk_bad_rot", req_id="r-badrot", nonce="nonce_badrot_1", cred="WRONG-PASS-9999")
        relay.send_to_pc("pc_296_DESKTOP-T58I1VV", bad_rot)
        _wait_until(lambda: any(r.get("request_id") == "r-badrot" for r in relay.first_pair_responses))
        r2 = [r for r in relay.first_pair_responses if r.get("request_id") == "r-badrot"][0]
        assert r2["type"] == "first_connection_pairing_rejected"
        assert ag.relay.is_authenticated is True
        assert ag.relay.get_status()["paired_devices_count"] == 0
        assert ag.security.rotating_auth.get_state_summary()["current_position"] == 1

        # (6, 8) Revoked device rejected; Render connection stays authenticated
        rev_priv = ed25519.Ed25519PrivateKey.generate()
        rev_pub = base64.b64encode(rev_priv.public_key().public_bytes_raw()).decode("ascii")
        ag.security.register_relay_pairing("apk_revoked", "RevokedPhone", rev_pub)
        assert ag.security.revoke_device("apk_revoked") is True
        rev_canonical = f"REMOTE296:PAIR_AUTH:pc_296_DESKTOP-T58I1VV:apk_revoked:r-rev:nonce_rev_1234:{ts}".encode("utf-8")
        relay.send_to_pc(
            "pc_296_DESKTOP-T58I1VV",
            {
                "type": "first_connection_pairing_request",
                "request_id": "r-rev",
                "pc_id": "pc_296_DESKTOP-T58I1VV",
                "apk_id": "apk_revoked",
                "apk_name": "RevokedPhone",
                "apk_public_key": rev_pub,
                "nonce": "nonce_rev_1234",
                "timestamp": ts,
                "signature": base64.b64encode(rev_priv.sign(rev_canonical)).decode("ascii"),
                "rotating_credential_proof": RotatingCredentialManager.compute_proof("ONE-TIME-PASS-111", "apk_revoked", "r-rev", "nonce_rev_1234"),
            },
        )
        _wait_until(lambda: any(r.get("request_id") == "r-rev" for r in relay.first_pair_responses))
        r3 = [r for r in relay.first_pair_responses if r.get("request_id") == "r-rev"][0]
        assert r3["type"] == "first_connection_pairing_rejected" and r3["reason"] == "device_revoked"
        assert ag.relay.is_authenticated is True

        # (3, 7) Valid signature + dynamic pos 2 password succeeds and updates local paired state
        ok_req = _build_req(signer=apk_priv, apk_id="apk_good", req_id="r-good", nonce="nonce_good_123", cred="ONE-TIME-PASS-111")
        relay.send_to_pc("pc_296_DESKTOP-T58I1VV", ok_req)
        _wait_until(lambda: any(r.get("request_id") == "r-good" for r in relay.first_pair_responses))
        r4 = [r for r in relay.first_pair_responses if r.get("request_id") == "r-good"][0]
        assert r4["type"] == "first_connection_pairing_authorized"
        assert r4["status"] == "authorized"
        assert ag.relay.get_status()["paired_devices_count"] == 1
        dev = ag.db.get_paired_device("apk_good")
        assert dev is not None and dev["is_revoked"] == 0
        assert ag.relay.is_authenticated is True
    finally:
        ag.stop("done")
        relay.stop()


def test_remote_enabled_status_publication_and_protocol_vectors(tmp_path: Path) -> None:
    """Verify BUG-06 device_status publication on toggle and deterministic REMOTE296 v2.0 crypto test vectors."""
    relay = _InspectableMockRelay(heartbeat_interval=0.5, heartbeat_timeout=2.5)
    port = relay.start()
    ag = _make_agent(tmp_path / "ag_vec", port)
    try:
        ag.start(install_signal_handlers=False)
        _wait_until(lambda: ag.relay.is_authenticated and "pc_296_DESKTOP-T58I1VV" in relay.pcs)
        gen_before = ag.relay.connection_generation

        # Disable remote -> immediate device_status(remote_enabled=False) without reconnect
        ag.security.set_remote_enabled(False)
        _wait_until(lambda: any(m.get("remote_enabled") is False for m in relay.device_status_messages))
        assert ag.relay.connection_generation == gen_before

        # Enable remote -> immediate device_status(remote_enabled=True) without reconnect
        ag.security.set_remote_enabled(True)
        _wait_until(lambda: any(m.get("remote_enabled") is True for m in relay.device_status_messages))
        assert ag.relay.connection_generation == gen_before
    finally:
        ag.stop("done")
        relay.stop()

    # Deterministic REMOTE296 v2.0 reference vectors for Android client cross-verification
    apk_priv = ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex("01" * 32))
    apk_pub_b64 = base64.b64encode(apk_priv.public_key().public_bytes_raw()).decode("ascii")
    assert len(base64.b64decode(apk_pub_b64)) == 32

    reg_transcript = b"REMOTE296:REGISTER:apk:apk_vec_1:nonce_vec_12345678:1700000000"
    reg_sig_b64 = base64.b64encode(apk_priv.sign(reg_transcript)).decode("ascii")
    apk_priv.public_key().verify(base64.b64decode(reg_sig_b64), reg_transcript)

    pair_transcript = b"REMOTE296:PAIR_AUTH:pc_296_DESKTOP-T58I1VV:apk_vec_1:req_vec_1:nonce_vec_1:1700000000"
    pair_sig_b64 = base64.b64encode(apk_priv.sign(pair_transcript)).decode("ascii")
    apk_priv.public_key().verify(base64.b64decode(pair_sig_b64), pair_transcript)

    # Dynamic 2-9-6 rotating credential proof vector
    cred = "ONE-TIME-PASS-111"
    cred_key = hashlib.sha256(cred.strip().encode("utf-8")).hexdigest().encode("utf-8")
    expected_rot_proof = hmac.new(
        cred_key, b"REMOTE296-ROT|2.0|apk_vec_1|req_vec_1|nonce_vec_1", hashlib.sha256
    ).hexdigest()
    assert RotatingCredentialManager.compute_proof(cred, "apk_vec_1", "req_vec_1", "nonce_vec_1") == expected_rot_proof

    # Manual password proof vector (120,000 PBKDF2-HMAC-SHA256 iterations)
    verifier_key = hashlib.pbkdf2_hmac(
        "sha256", b"StrongManualPassword99!", b"REMOTE296-MANUAL-AUTH-VERIFIER-V2", 120_000
    )
    expected_manual_proof = hmac.new(
        verifier_key, b"REMOTE296|2.0|apk_vec_1|sess_vec_1|srv_nonce_1", hashlib.sha256
    ).hexdigest()
    assert ManualPasswordAuthenticator.compute_client_proof(
        "StrongManualPassword99!", "apk_vec_1", "sess_vec_1", "srv_nonce_1"
    ) == expected_manual_proof

    # X25519 + HKDF-SHA256 + SessionCryptoChannel exact byte vector (nonce = 3B_epoch || 1B_dir || 8B_seq)
    pc_xpriv = x25519.X25519PrivateKey.from_private_bytes(bytes.fromhex("11" * 32))
    c_xpriv = x25519.X25519PrivateKey.from_private_bytes(bytes.fromhex("22" * 32))
    pc_xpub_b64 = base64.b64encode(pc_xpriv.public_key().public_bytes_raw()).decode("ascii")
    c_xpub_b64 = base64.b64encode(c_xpriv.public_key().public_bytes_raw()).decode("ascii")
    shared = c_xpriv.exchange(pc_xpriv.public_key())
    assert shared == pc_xpriv.exchange(c_xpriv.public_key())

    salt = hashlib.sha256(b"srv_nonce_1" + b"cli_nonce_1").digest()
    th = compute_handshake_transcript_hash(
        "sess_vec_1", "pc_296_DESKTOP-T58I1VV", "apk_vec_1", pc_xpub_b64, c_xpub_b64, "srv_nonce_1", "cli_nonce_1"
    )
    c_ch = SessionCryptoChannel(
        "sess_vec_1", "pc_296_DESKTOP-T58I1VV", "apk_vec_1", shared, salt, th, local_role="client"
    )
    pc_ch = SessionCryptoChannel(
        "sess_vec_1", "pc_296_DESKTOP-T58I1VV", "apk_vec_1", shared, salt, th, local_role="pc"
    )

    sample_msg = {"protocol": "REMOTE296", "version": "2.0", "request_id": "req_1", "action": "agent.status", "payload": {}}
    env = c_ch.encrypt_message(sample_msg)
    assert env["direction"] == "c2p" and env["epoch"] == 1 and env["seq"] == 1
    assert base64.b64decode(env["nonce_b64"]) == (1).to_bytes(3, "big") + b"\x01" + (1).to_bytes(8, "big")

    # Verify independent raw HKDF + AESGCM decrypt matches SessionCryptoChannel byte-for-byte
    ctx_prefix = b"REMOTE296|2.0|sess_vec_1|pc_296_DESKTOP-T58I1VV|apk_vec_1|epoch=1|" + th
    c2p_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=ctx_prefix + b"|c2p").derive(shared)
    raw_pt = AESGCM(c2p_key).decrypt(
        base64.b64decode(env["nonce_b64"]),
        base64.b64decode(env["ciphertext_b64"]),
        b"REMOTE296|2.0|sess_vec_1|c2p|1|1",
    )
    assert json.loads(raw_pt.decode("utf-8")) == sample_msg
    assert pc_ch.decrypt_message(env) == sample_msg


def test_video_stream_active_prevents_idle_disconnect(tmp_path: Path) -> None:
    """Passive H.264 video streaming must keep session alive during idle checks."""
    agent = _make_agent(tmp_path, relay_port=0)
    agent.config.session_idle_timeout_sec = 5
    agent.security._active_controller_session_id = "sess_h264_idle_1"
    agent.security._last_activity_mono = time.monotonic() - 120.0

    # Active H.264 video stream prevents premature idle disconnect
    agent.video_stream._running = True
    assert agent.check_idle_session() is False
    assert agent.security.active_controller_session_id == "sess_h264_idle_1"

    # Once H.264 stream stops and session stays idle beyond timeout, lock & disconnect fires
    agent.video_stream._running = False
    agent.security._last_activity_mono = time.monotonic() - 120.0
    assert agent.check_idle_session() is True
    assert agent.security.active_controller_session_id is None
