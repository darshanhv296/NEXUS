from __future__ import annotations

import asyncio
import base64
import json
import os
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)
from fastapi.testclient import TestClient

# Ensure parent directory (REMOTE_296_RELAY) is importable
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from server import (  # noqa: E402
    ConnectionContext,
    RelayConfig,
    RelayManager,
    SQLiteStorage,
    build_registration_signing_payload,
    create_app,
    extract_trusted_client_ip,
)


def safe_close(ws_ctx) -> None:
    try:
        ws_ctx.__exit__(None, None, None)
    except Exception:
        pass


def make_identity(device_id: str) -> tuple[Ed25519PrivateKey, str]:
    priv = Ed25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return priv, base64.b64encode(pub_bytes).decode("ascii")


def sign_registration(
    priv: Ed25519PrivateKey,
    device_type: str,
    device_id: str,
    nonce: str,
    timestamp: int,
) -> str:
    payload = build_registration_signing_payload(
        device_type=device_type,  # type: ignore[arg-type]
        device_id=device_id,
        nonce=nonce,
        timestamp=timestamp,
    )
    return base64.b64encode(priv.sign(payload)).decode("ascii")


def auth_pc(
    client: TestClient,
    device_id: str,
    device_name: str,
    priv: Ed25519PrivateKey,
    pub_b64: str,
    remote_enabled: bool = True,
    busy: bool = False,
):
    ws_ctx = client.websocket_connect("/ws")
    ws = ws_ctx.__enter__()
    challenge = ws.receive_json()
    assert challenge["type"] == "auth_challenge"
    ts = int(time.time())
    sig = sign_registration(priv, "pc", device_id, challenge["nonce"], ts)
    ws.send_json(
        {
            "type": "register_pc",
            "device_id": device_id,
            "device_name": device_name,
            "public_key": pub_b64,
            "nonce": challenge["nonce"],
            "timestamp": ts,
            "signature": sig,
            "remote_enabled": remote_enabled,
            "busy": busy,
        }
    )
    reg = ws.receive_json()
    return ws_ctx, ws, reg


def auth_apk(
    client: TestClient,
    device_id: str,
    device_name: str,
    priv: Ed25519PrivateKey,
    pub_b64: str,
):
    ws_ctx = client.websocket_connect("/ws")
    ws = ws_ctx.__enter__()
    challenge = ws.receive_json()
    assert challenge["type"] == "auth_challenge"
    ts = int(time.time())
    sig = sign_registration(priv, "apk", device_id, challenge["nonce"], ts)
    ws.send_json(
        {
            "type": "register_apk",
            "device_id": device_id,
            "device_name": device_name,
            "public_key": pub_b64,
            "nonce": challenge["nonce"],
            "timestamp": ts,
            "signature": sig,
        }
    )
    reg = ws.receive_json()
    return ws_ctx, ws, reg


class TestRemote296Relay(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test_relay.db")
        self.config = RelayConfig(
            render_env="test",
            database_path=self.db_path,
            heartbeat_interval=1,
            heartbeat_timeout=2,
            pairing_code_ttl=10,
            pairing_max_attempts=3,
            max_message_bytes=4096,
            render_auth_required=True,
        )
        self.app = create_app(self.config)
        self.client_ctx = TestClient(self.app)
        self.client = self.client_ctx.__enter__()

    def tearDown(self) -> None:
        self.client_ctx.__exit__(None, None, None)
        self.tmpdir.cleanup()

    def _pair_devices(
        self,
        pc_ws,
        apk_ws,
        pc_id: str = "pc_296_001",
    ) -> None:
        pc_ws.send_json({"type": "pairing_request"})
        ch = pc_ws.receive_json()
        self.assertEqual(ch["type"], "pairing_challenge")
        apk_ws.send_json(
            {
                "type": "pairing_complete",
                "pairing_code": ch["pairing_code"],
                "pc_id": pc_id,
            }
        )
        apk_done = apk_ws.receive_json()
        self.assertEqual(apk_done["type"], "pairing_complete")
        apk_list = apk_ws.receive_json()
        self.assertEqual(apk_list["type"], "device_list")
        pc_done = pc_ws.receive_json()
        self.assertEqual(pc_done["type"], "pairing_complete")

    def test_01_health_endpoint(self) -> None:
        resp = self.client.get("/health")
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body["status"], "ok")
        self.assertNotIn("devices", body)
        self.assertNotIn("pairing", body)

    def test_02_pc_and_apk_registration_and_identity_verification(self) -> None:
        pc_priv, pc_pub = make_identity("pc_296_001")
        pc_ctx, pc_ws, pc_reg = auth_pc(
            self.client, "pc_296_001", "DESKTOP-296", pc_priv, pc_pub
        )
        self.assertEqual(pc_reg["type"], "register_pc")
        self.assertEqual(pc_reg["status"], "authenticated")
        safe_close(pc_ctx)

        apk_priv, apk_pub = make_identity("apk_296_001")
        apk_ctx, apk_ws, apk_reg = auth_apk(
            self.client, "apk_296_001", "Pixel-8", apk_priv, apk_pub
        )
        self.assertEqual(apk_reg["type"], "register_apk")
        self.assertEqual(apk_reg["status"], "authenticated")
        dev_list = apk_ws.receive_json()
        self.assertEqual(dev_list, {"type": "device_list", "devices": []})
        safe_close(apk_ctx)

    def test_03_identity_impersonation_and_bad_signature_rejected(self) -> None:
        pc_priv, pc_pub = make_identity("pc_296_001")
        pc_ctx, _, pc_reg = auth_pc(
            self.client, "pc_296_001", "DESKTOP-296", pc_priv, pc_pub
        )
        self.assertEqual(pc_reg["status"], "authenticated")
        safe_close(pc_ctx)

        # Attacker tries to claim pc_296_001 with a different keypair
        evil_priv, evil_pub = make_identity("pc_296_001")
        evil_ctx, _, evil_reg = auth_pc(
            self.client, "pc_296_001", "EVIL-PC", evil_priv, evil_pub
        )
        self.assertEqual(evil_reg["type"], "error")
        self.assertEqual(evil_reg["code"], "public_key_mismatch")
        safe_close(evil_ctx)

        # Invalid signature rejected
        bad_ctx = self.client.websocket_connect("/ws")
        ws = bad_ctx.__enter__()
        if True:
            ch = ws.receive_json()
            ws.send_json(
                {
                    "type": "register_apk",
                    "device_id": "apk_bad_sig",
                    "device_name": "BadSig",
                    "public_key": evil_pub,
                    "nonce": ch["nonce"],
                    "timestamp": int(time.time()),
                    "signature": base64.b64encode(b"\x00" * 64).decode("ascii"),
                }
            )
            err = ws.receive_json()
            self.assertEqual(err["type"], "error")
            self.assertEqual(err["code"], "invalid_signature")
        safe_close(bad_ctx)

    def test_04_pairing_challenge_single_use_and_invalid_attempts(self) -> None:
        pc_priv, pc_pub = make_identity("pc_296_001")
        apk1_priv, apk1_pub = make_identity("apk_296_001")
        apk2_priv, apk2_pub = make_identity("apk_296_002")

        pc_ctx, pc_ws, _ = auth_pc(self.client, "pc_296_001", "DESKTOP-296", pc_priv, pc_pub)
        apk1_ctx, apk1_ws, _ = auth_apk(self.client, "apk_296_001", "Pixel-1", apk1_priv, apk1_pub)
        apk1_ws.receive_json()
        apk2_ctx, apk2_ws, _ = auth_apk(self.client, "apk_296_002", "Pixel-2", apk2_priv, apk2_pub)
        apk2_ws.receive_json()

        pc_ws.send_json({"type": "pairing_request"})
        ch = pc_ws.receive_json()
        self.assertEqual(ch["type"], "pairing_challenge")
        self.assertIn("qr_payload", ch)
        code = ch["pairing_code"]

        # APK1 pairs successfully
        apk1_ws.send_json({"type": "pairing_complete", "pairing_code": code, "pc_id": "pc_296_001"})
        self.assertEqual(apk1_ws.receive_json()["type"], "pairing_complete")
        self.assertEqual(apk1_ws.receive_json()["type"], "device_list")
        self.assertEqual(pc_ws.receive_json()["type"], "pairing_complete")

        # Single-use: APK2 cannot replay the same pairing code
        apk2_ws.send_json({"type": "pairing_complete", "pairing_code": code, "pc_id": "pc_296_001"})
        rej = apk2_ws.receive_json()
        self.assertEqual(rej["type"], "pairing_rejected")
        self.assertEqual(rej["reason"], "invalid_pairing_code")

        # Rate limit after max failed attempts
        apk2_ws.send_json({"type": "pairing_complete", "pairing_code": "XXXX-YYYY"})
        self.assertEqual(apk2_ws.receive_json()["reason"], "invalid_pairing_code")
        apk2_ws.send_json({"type": "pairing_complete", "pairing_code": "XXXX-ZZZZ"})
        self.assertEqual(apk2_ws.receive_json()["reason"], "invalid_pairing_code")
        apk2_ws.send_json({"type": "pairing_complete", "pairing_code": "AAAA-BBBB"})
        self.assertEqual(apk2_ws.receive_json()["reason"], "rate_limited")

        apk2_ctx.__exit__(None, None, None)
        apk1_ctx.__exit__(None, None, None)
        safe_close(pc_ctx)

    def test_05_pairing_expiry(self) -> None:
        pc_priv, pc_pub = make_identity("pc_296_001")
        apk_priv, apk_pub = make_identity("apk_296_001")

        pc_ctx, pc_ws, _ = auth_pc(self.client, "pc_296_001", "DESKTOP-296", pc_priv, pc_pub)
        apk_ctx, apk_ws, _ = auth_apk(self.client, "apk_296_001", "Pixel-1", apk_priv, apk_pub)
        apk_ws.receive_json()

        pc_ws.send_json({"type": "pairing_request"})
        ch = pc_ws.receive_json()
        code_norm = ch["pairing_code"].replace("-", "")
        # Force challenge expiration
        self.app.state.manager.pairing_by_code[code_norm].expires_at = time.time() - 1

        apk_ws.send_json({"type": "pairing_complete", "pairing_code": ch["pairing_code"]})
        rej = apk_ws.receive_json()
        self.assertEqual(rej["type"], "pairing_rejected")
        self.assertEqual(rej["reason"], "pairing_code_expired")

        safe_close(apk_ctx)
        safe_close(pc_ctx)

    def test_06_device_list_filtering_and_live_status_updates(self) -> None:
        pc1_priv, pc1_pub = make_identity("pc_296_001")
        pc2_priv, pc2_pub = make_identity("pc_296_002")
        pc3_priv, pc3_pub = make_identity("pc_296_003")
        apk1_priv, apk1_pub = make_identity("apk_296_001")
        apk2_priv, apk2_pub = make_identity("apk_296_002")

        pc1_ctx, pc1_ws, _ = auth_pc(self.client, "pc_296_001", "PC-ONE", pc1_priv, pc1_pub)
        pc2_ctx, pc2_ws, _ = auth_pc(self.client, "pc_296_002", "PC-TWO", pc2_priv, pc2_pub)
        pc3_ctx, _, _ = auth_pc(self.client, "pc_296_003", "PC-THREE", pc3_priv, pc3_pub)
        apk1_ctx, apk1_ws, _ = auth_apk(self.client, "apk_296_001", "APK-ONE", apk1_priv, apk1_pub)
        apk1_ws.receive_json()
        apk2_ctx, apk2_ws, _ = auth_apk(self.client, "apk_296_002", "APK-TWO", apk2_priv, apk2_pub)
        apk2_ws.receive_json()

        # Pair APK1->PC1 and APK2->PC2; leave PC3 unpaired
        self._pair_devices(pc1_ws, apk1_ws, "pc_296_001")
        self._pair_devices(pc2_ws, apk2_ws, "pc_296_002")

        # APK1 sees PC1 (paired=True) and online unpaired PC3 (paired=False),
        # while already-paired PC2 (owned by APK2) remains isolated and hidden.
        apk1_ws.send_json({"type": "subscribe_devices"})
        list1 = apk1_ws.receive_json()
        by_id = {d["device_id"]: d for d in list1["devices"]}
        self.assertEqual(set(by_id.keys()), {"pc_296_001", "pc_296_003"})
        self.assertTrue(by_id["pc_296_001"]["paired"])
        self.assertFalse(by_id["pc_296_003"]["paired"])
        self.assertEqual(by_id["pc_296_001"]["status"], "available")

        # PC1 disables remote -> live update pushed to APK1
        pc1_ws.send_json({"type": "device_status", "remote_enabled": False})
        st = apk1_ws.receive_json()
        self.assertEqual(st["type"], "device_status")
        self.assertEqual(st["status"], "remote_disabled")
        self.assertFalse(st["remote_enabled"])

        # PC1 enables remote and sets busy -> live update pushed to APK1
        pc1_ws.send_json({"type": "device_status", "remote_enabled": True, "busy": True})
        st = apk1_ws.receive_json()
        self.assertEqual(st["status"], "busy")
        self.assertTrue(st["busy"])

        # PC1 disconnects -> live offline update pushed to APK1
        pc1_ctx.__exit__(None, None, None)
        st_off = apk1_ws.receive_json()
        self.assertEqual(st_off["type"], "device_status")
        self.assertFalse(st_off["online"])
        self.assertEqual(st_off["status"], "offline")

        pc1_reconnected_ctx, _, reconnect_reg = auth_pc(
            self.client, "pc_296_001", "PC-ONE", pc1_priv, pc1_pub
        )
        self.assertEqual(reconnect_reg["status"], "authenticated")
        st_online = apk1_ws.receive_json()
        self.assertTrue(st_online["online"])
        self.assertEqual(st_online["reason"], "pc_online")
        safe_close(pc1_reconnected_ctx)
        st_off_again = apk1_ws.receive_json()
        self.assertFalse(st_off_again["online"])

        safe_close(pc3_ctx)
        apk2_ctx.__exit__(None, None, None)
        apk1_ctx.__exit__(None, None, None)
        pc2_ctx.__exit__(None, None, None)

    def test_07_selected_device_pc_approval_routing_and_duplicate_controller(self) -> None:
        pc_priv, pc_pub = make_identity("pc_296_001")
        apk1_priv, apk1_pub = make_identity("apk_296_001")
        apk2_priv, apk2_pub = make_identity("apk_296_002")
        apk3_priv, apk3_pub = make_identity("apk_296_003")  # Unpaired

        pc_ctx, pc_ws, _ = auth_pc(self.client, "pc_296_001", "DESKTOP-296", pc_priv, pc_pub)
        apk1_ctx, apk1_ws, _ = auth_apk(self.client, "apk_296_001", "APK-1", apk1_priv, apk1_pub)
        apk1_ws.receive_json()
        apk2_ctx, apk2_ws, _ = auth_apk(self.client, "apk_296_002", "APK-2", apk2_priv, apk2_pub)
        apk2_ws.receive_json()
        apk3_ctx, apk3_ws, _ = auth_apk(self.client, "apk_296_003", "APK-3", apk3_priv, apk3_pub)
        apk3_ws.receive_json()

        self._pair_devices(pc_ws, apk1_ws, "pc_296_001")
        self._pair_devices(pc_ws, apk2_ws, "pc_296_001")
        # Drain live status from pairing
        # Unpaired APK3 cannot select or route
        apk3_ws.send_json({"type": "select_device", "pc_id": "pc_296_001"})
        rej3 = apk3_ws.receive_json()
        self.assertEqual(rej3["type"], "connect_rejected")
        self.assertEqual(rej3["reason"], "not_paired")

        apk3_ws.send_json(
            {"type": "encrypted_message", "target_id": "pc_296_001", "payload": {"ct": "abc"}}
        )
        err3 = apk3_ws.receive_json()
        self.assertEqual(err3["code"], "unauthorized_routing")

        # Paired APK1 cannot route encrypted_message before PC approves connect_request
        apk1_ws.send_json(
            {"type": "encrypted_message", "target_id": "pc_296_001", "payload": {"ct": "early"}}
        )
        self.assertEqual(apk1_ws.receive_json()["code"], "unauthorized_routing")

        # APK1 requests connection -> forwarded to PC
        apk1_ws.send_json(
            {
                "type": "connect_request",
                "pc_id": "pc_296_001",
                "payload": {"eph": "apk_eph_1"},
            }
        )
        pc_req = pc_ws.receive_json()
        self.assertEqual(pc_req["type"], "connect_request")
        self.assertEqual(pc_req["apk_id"], "apk_296_001")
        self.assertEqual(pc_req["payload"], {"eph": "apk_eph_1"})

        # PC approves
        pc_ws.send_json(
            {
                "type": "connect_accepted",
                "apk_id": "apk_296_001",
                "payload": {"eph": "pc_eph_1"},
            }
        )
        apk1_acc = apk1_ws.receive_json()
        self.assertEqual(apk1_acc["type"], "connect_accepted")
        self.assertEqual(apk1_acc["payload"], {"eph": "pc_eph_1"})
        # Both APKs receive busy status
        self.assertEqual(apk1_ws.receive_json()["status"], "busy")
        self.assertEqual(apk2_ws.receive_json()["status"], "busy")

        # Duplicate controller APK2 is rejected
        apk2_ws.send_json({"type": "connect_request", "pc_id": "pc_296_001"})
        dup_rej = apk2_ws.receive_json()
        self.assertEqual(dup_rej["type"], "connect_rejected")
        self.assertEqual(dup_rej["reason"], "pc_already_controlled")

        # Encrypted message forwarded unchanged in both directions
        cipher_payload = {"nonce": "n1", "ciphertext": "opaque_cipher_blob=="}
        apk1_ws.send_json(
            {
                "type": "encrypted_message",
                "target_id": "pc_296_001",
                "payload": cipher_payload,
            }
        )
        pc_msg = pc_ws.receive_json()
        self.assertEqual(pc_msg["type"], "encrypted_message")
        self.assertEqual(pc_msg["sender_id"], "apk_296_001")
        self.assertEqual(pc_msg["payload"], cipher_payload)

        pc_ws.send_json(
            {
                "type": "encrypted_message",
                "target_id": "apk_296_001",
                "payload": {"nonce": "n2", "ciphertext": "screen_frame=="},
            }
        )
        apk_msg = apk1_ws.receive_json()
        self.assertEqual(apk_msg["sender_id"], "pc_296_001")
        self.assertEqual(apk_msg["payload"]["ciphertext"], "screen_frame==")

        # Disconnect cleanup: APK1 disconnects -> PC notified and becomes available
        apk1_ctx.__exit__(None, None, None)
        pc_disc = pc_ws.receive_json()
        self.assertEqual(pc_disc["type"], "disconnect")
        self.assertEqual(pc_disc["device_id"], "apk_296_001")
        apk2_avail = apk2_ws.receive_json()
        self.assertEqual(apk2_avail["status"], "available")

        apk3_ctx.__exit__(None, None, None)
        apk2_ctx.__exit__(None, None, None)
        safe_close(pc_ctx)

    def test_08_unpair_and_revoke_device(self) -> None:
        pc_priv, pc_pub = make_identity("pc_296_001")
        apk_priv, apk_pub = make_identity("apk_296_001")

        pc_ctx, pc_ws, _ = auth_pc(self.client, "pc_296_001", "DESKTOP-296", pc_priv, pc_pub)
        apk_ctx, apk_ws, _ = auth_apk(self.client, "apk_296_001", "Pixel-1", apk_priv, apk_pub)
        apk_ws.receive_json()

        self._pair_devices(pc_ws, apk_ws, "pc_296_001")

        # Unpair -> device_list still discovers online pc_296_001 with paired=False
        apk_ws.send_json({"type": "unpair_device", "pc_id": "pc_296_001"})
        self.assertEqual(apk_ws.receive_json()["type"], "unpair_device")
        post_unpair = apk_ws.receive_json()["devices"]
        self.assertEqual(len(post_unpair), 1)
        self.assertEqual(post_unpair[0]["device_id"], "pc_296_001")
        self.assertFalse(post_unpair[0]["paired"])
        self.assertEqual(pc_ws.receive_json()["type"], "unpair_device")

        # Revoke APK
        apk_ws.send_json({"type": "revoke_device", "device_id": "apk_296_001"})
        rev = apk_ws.receive_json()
        self.assertEqual(rev["type"], "revoke_device")
        self.assertEqual(rev["status"], "revoked")
        safe_close(apk_ctx)

        # Revoked APK cannot reconnect
        apk_ctx2, _, err = auth_apk(self.client, "apk_296_001", "Pixel-1", apk_priv, apk_pub)
        self.assertEqual(err["code"], "device_revoked")
        safe_close(apk_ctx2)
        safe_close(pc_ctx)

    def test_09_malformed_oversized_and_heartbeat_timeout(self) -> None:
        pc_priv, pc_pub = make_identity("pc_296_001")
        pc_ctx, pc_ws, _ = auth_pc(self.client, "pc_296_001", "DESKTOP-296", pc_priv, pc_pub)

        # Malformed JSON
        pc_ws.send_text("{not-json")
        err = pc_ws.receive_json()
        self.assertEqual(err["code"], "malformed_json")

        # Heartbeat works
        pc_ws.send_json({"type": "heartbeat", "timestamp": int(time.time())})
        hb = pc_ws.receive_json()
        self.assertEqual(hb["type"], "heartbeat")

        # Oversized message closes connection
        pc_ws.send_text(json.dumps({"type": "heartbeat", "pad": "x" * 5000}))
        big_err = pc_ws.receive_json()
        self.assertEqual(big_err["code"], "message_too_large")
        safe_close(pc_ctx)

        # Heartbeat timeout clears stale online presence
        pc_ctx2, pc_ws2, _ = auth_pc(self.client, "pc_296_001", "DESKTOP-296", pc_priv, pc_pub)
        self.assertIn("pc_296_001", self.app.state.manager.pcs)
        time.sleep(3.2)
        timeout_msg = pc_ws2.receive_json()
        self.assertEqual(timeout_msg["code"], "heartbeat_timeout")
        safe_close(pc_ctx2)
        self.assertNotIn("pc_296_001", self.app.state.manager.pcs)

    def test_11_pydantic_validation_regressions(self) -> None:
        pc_priv, pc_pub = make_identity("pc_296_001")
        pc_ctx, pc_ws, pc_reg = auth_pc(
            self.client, "pc_296_001", "DESKTOP-296", pc_priv, pc_pub
        )
        self.assertEqual(pc_reg["status"], "authenticated")

        pc_ws.send_json({"type": "heartbeat", "timestamp": int(time.time())})
        self.assertEqual(pc_ws.receive_json()["type"], "heartbeat")

        pc_ws.send_json({"type": "heartbeat", "timestamp": "not-an-integer"})
        invalid_heartbeat = pc_ws.receive_json()
        self.assertEqual(invalid_heartbeat["code"], "invalid_schema")

        pc_ws.send_json({"type": "future_message"})
        unknown_type = pc_ws.receive_json()
        self.assertEqual(unknown_type["code"], "unknown_message_type")

        pc_ws.send_json(["not", "an", "object"])
        malformed_payload = pc_ws.receive_json()
        self.assertEqual(malformed_payload["code"], "invalid_schema")
        safe_close(pc_ctx)

    def test_12_invalid_registration_and_pairing_payloads(self) -> None:
        invalid_priv, invalid_pub = make_identity("bad_device")
        invalid_ctx, _, invalid_reg = auth_pc(
            self.client, "bad device", "Invalid", invalid_priv, invalid_pub
        )
        self.assertEqual(invalid_reg["code"], "invalid_device_id")
        safe_close(invalid_ctx)

        malformed_ctx = self.client.websocket_connect("/ws")
        malformed_ws = malformed_ctx.__enter__()
        malformed_ws.receive_json()
        malformed_ws.send_json(
            {
                "type": "register_pc",
                "device_id": "pc_296_001",
                "device_name": "DESKTOP-296",
            }
        )
        malformed_reg = malformed_ws.receive_json()
        self.assertEqual(malformed_reg["code"], "invalid_schema")
        safe_close(malformed_ctx)

        pc_priv, pc_pub = make_identity("pc_296_001")
        apk_priv, apk_pub = make_identity("apk_296_001")
        pc_ctx, pc_ws, _ = auth_pc(
            self.client, "pc_296_001", "DESKTOP-296", pc_priv, pc_pub
        )
        apk_ctx, apk_ws, _ = auth_apk(
            self.client, "apk_296_001", "Pixel-8", apk_priv, apk_pub
        )
        apk_ws.receive_json()

        pc_ws.send_json({"type": "pairing_request", "ttl_seconds": 301})
        invalid_request = pc_ws.receive_json()
        self.assertEqual(invalid_request["code"], "invalid_schema")

        pc_ws.send_json({"type": "pairing_request", "ttl_seconds": 30})
        challenge = pc_ws.receive_json()
        self.assertEqual(challenge["type"], "pairing_challenge")

        apk_ws.send_json(
            {"type": "pairing_complete", "pairing_code": "", "pc_id": "pc_296_001"}
        )
        invalid_pairing = apk_ws.receive_json()
        self.assertEqual(invalid_pairing["code"], "invalid_schema")

        apk_ws.send_json(
            {
                "type": "pairing_complete",
                "pairing_code": challenge["pairing_code"],
                "pc_id": "pc_296_001",
            }
        )
        self.assertEqual(apk_ws.receive_json()["type"], "pairing_complete")
        self.assertEqual(apk_ws.receive_json()["type"], "device_list")
        self.assertEqual(pc_ws.receive_json()["type"], "pairing_complete")

        safe_close(apk_ctx)
        safe_close(pc_ctx)

    def test_13_render_startup_uses_bounded_config_and_render_port(self) -> None:
        import render_start

        with patch.dict(
            os.environ,
            {"PORT": "29432"},
            clear=True,
        ):
            config = RelayConfig.from_env()
            self.assertEqual(config.port, 29432)
            self.assertEqual(config.max_message_bytes, 65536)

            with patch.object(render_start.app.state, "config", config):
                with patch("render_start.uvicorn.run") as run:
                    render_start.main()

        run.assert_called_once()
        self.assertEqual(run.call_args.kwargs["port"], 29432)
        self.assertEqual(run.call_args.kwargs["ws_max_size"], 65536)
        self.assertEqual(run.call_args.kwargs["host"], "0.0.0.0")

        with patch.dict(
            os.environ,
            {"MAX_MESSAGE_BYTES": "not-an-integer"},
            clear=True,
        ):
            self.assertEqual(RelayConfig.from_env().max_message_bytes, 65536)

        with patch.dict(
            os.environ,
            {"MAX_MESSAGE_BYTES": "999999999"},
            clear=True,
        ):
            self.assertEqual(RelayConfig.from_env().max_message_bytes, 1048576)

        with patch.dict(
            os.environ,
            {"RENDER_AUTH_REQUIRED": "not-a-boolean"},
            clear=True,
        ):
            self.assertTrue(RelayConfig.from_env().render_auth_required)

    def test_14_selected_device_is_required_for_apk_routing(self) -> None:
        pc1_priv, pc1_pub = make_identity("pc_296_001")
        pc2_priv, pc2_pub = make_identity("pc_296_002")
        apk_priv, apk_pub = make_identity("apk_296_001")

        pc1_ctx, pc1_ws, _ = auth_pc(
            self.client, "pc_296_001", "PC-ONE", pc1_priv, pc1_pub
        )
        pc2_ctx, pc2_ws, _ = auth_pc(
            self.client, "pc_296_002", "PC-TWO", pc2_priv, pc2_pub
        )
        apk_ctx, apk_ws, _ = auth_apk(
            self.client, "apk_296_001", "APK-ONE", apk_priv, apk_pub
        )
        apk_ws.receive_json()
        self._pair_devices(pc1_ws, apk_ws, "pc_296_001")
        self._pair_devices(pc2_ws, apk_ws, "pc_296_002")

        apk_ws.send_json({"type": "connect_request", "pc_id": "pc_296_001"})
        self.assertEqual(pc1_ws.receive_json()["type"], "connect_request")
        pc1_ws.send_json({"type": "connect_accepted", "apk_id": "apk_296_001"})
        self.assertEqual(apk_ws.receive_json()["type"], "connect_accepted")
        self.assertEqual(apk_ws.receive_json()["type"], "device_status")

        apk_ws.send_json({"type": "select_device", "pc_id": "pc_296_002"})
        self.assertEqual(apk_ws.receive_json()["status"], "selected")
        apk_ws.send_json(
            {
                "type": "encrypted_message",
                "target_id": "pc_296_001",
                "payload": {"ciphertext": "must-not-route"},
            }
        )
        self.assertEqual(apk_ws.receive_json()["code"], "unauthorized_routing")

        safe_close(apk_ctx)
        safe_close(pc2_ctx)
        safe_close(pc1_ctx)

    def test_10_server_restart_preserves_pairings_clears_online_and_sessions(self) -> None:
        pc_priv, pc_pub = make_identity("pc_296_001")
        apk_priv, apk_pub = make_identity("apk_296_001")

        pc_ctx, pc_ws, _ = auth_pc(self.client, "pc_296_001", "DESKTOP-296", pc_priv, pc_pub)
        apk_ctx, apk_ws, _ = auth_apk(self.client, "apk_296_001", "Pixel-1", apk_priv, apk_pub)
        apk_ws.receive_json()
        self._pair_devices(pc_ws, apk_ws, "pc_296_001")

        # Start an active session
        apk_ws.send_json({"type": "connect_request", "pc_id": "pc_296_001"})
        pc_ws.receive_json()
        pc_ws.send_json({"type": "connect_accepted", "apk_id": "apk_296_001"})
        apk_ws.receive_json()
        apk_ws.receive_json()

        safe_close(apk_ctx)
        safe_close(pc_ctx)
        self.client_ctx.__exit__(None, None, None)

        # Simulate server restart with same SQLite database
        new_app = create_app(self.config)
        with TestClient(new_app) as new_client:
            self.assertEqual(new_app.state.manager.pcs, {})
            self.assertEqual(new_app.state.manager.active_sessions, {})

            apk_ctx2, apk_ws2, _ = auth_apk(
                new_client, "apk_296_001", "Pixel-1", apk_priv, apk_pub
            )
            dev_list = apk_ws2.receive_json()
            self.assertEqual(len(dev_list["devices"]), 1)
            self.assertEqual(dev_list["devices"][0]["device_id"], "pc_296_001")
            self.assertFalse(dev_list["devices"][0]["online"])
            self.assertEqual(dev_list["devices"][0]["status"], "offline")

            # Cannot route encrypted message after restart without new PC-approved session
            apk_ws2.send_json(
                {"type": "encrypted_message", "target_id": "pc_296_001", "payload": {"a": 1}}
            )
            self.assertEqual(apk_ws2.receive_json()["code"], "unauthorized_routing")
            safe_close(apk_ctx2)

    def test_15_unregistered_android_temporary_transport_and_sandbox(self) -> None:
        temp_ctx = self.client.websocket_connect("/ws")
        temp_ws = temp_ctx.__enter__()
        challenge = temp_ws.receive_json()
        self.assertEqual(challenge["type"], "auth_challenge")
        conn_id = challenge.get("connection_id")
        self.assertIsInstance(conn_id, str)
        self.assertTrue(conn_id.startswith("temp_"))
        self.assertIsInstance(challenge.get("connection_expires_at"), int)
        self.assertIn(conn_id, self.app.state.manager.temp_connections)

        # Temporary connection cannot subscribe_devices, select, connect, or send encrypted commands before register_apk
        for blocked in (
            {"type": "subscribe_devices"},
            {"type": "select_device", "pc_id": "pc_296_001"},
            {"type": "connect_request", "pc_id": "pc_296_001"},
            {"type": "encrypted_message", "target_id": "pc_296_001", "payload": {"x": 1}},
        ):
            temp_ws.send_json(blocked)
            err = temp_ws.receive_json()
            self.assertEqual(err["code"], "unauthenticated")

        safe_close(temp_ctx)
        self.assertNotIn(conn_id, self.app.state.manager.temp_connections)

    def test_16_multiple_android_temp_connections_and_expiration_cleanup(self) -> None:
        temp1_ctx = self.client.websocket_connect("/ws")
        temp1_ws = temp1_ctx.__enter__()
        ch1 = temp1_ws.receive_json()

        temp2_ctx = self.client.websocket_connect("/ws")
        temp2_ws = temp2_ctx.__enter__()
        ch2 = temp2_ws.receive_json()

        self.assertNotEqual(ch1["connection_id"], ch2["connection_id"])
        self.assertIn(ch1["connection_id"], self.app.state.manager.temp_connections)
        self.assertIn(ch2["connection_id"], self.app.state.manager.temp_connections)

        # Expire temp1 and verify watchdog sweep_stale_connections closes and cleans it up
        ctx1 = self.app.state.manager.temp_connections[ch1["connection_id"]]
        ctx1.temp_expires_at = self.app.state.manager.now() - 1

        exp_msg = temp1_ws.receive_json()
        self.assertEqual(exp_msg["code"], "temp_connection_expired")
        safe_close(temp1_ctx)
        self.assertNotIn(ch1["connection_id"], self.app.state.manager.temp_connections)
        self.assertIn(ch2["connection_id"], self.app.state.manager.temp_connections)

        # Upgrading temp2 to authenticated APK removes it from temp_connections
        apk_priv, apk_pub = make_identity("apk_296_temp2")
        ts = int(time.time())
        sig = sign_registration(apk_priv, "apk", "apk_296_temp2", ch2["nonce"], ts)
        temp2_ws.send_json(
            {
                "type": "register_apk",
                "device_id": "apk_296_temp2",
                "device_name": "Pixel-Temp2",
                "public_key": apk_pub,
                "nonce": ch2["nonce"],
                "timestamp": ts,
                "signature": sig,
            }
        )
        self.assertEqual(temp2_ws.receive_json()["status"], "authenticated")
        self.assertEqual(temp2_ws.receive_json()["type"], "device_list")
        self.assertNotIn(ch2["connection_id"], self.app.state.manager.temp_connections)
        self.assertIn("apk_296_temp2", self.app.state.manager.apks)

        safe_close(temp2_ctx)

    def test_17_android_cannot_register_as_pc_or_claim_pc_id(self) -> None:
        pc_priv, pc_pub = make_identity("pc_296_001")
        apk_priv, apk_pub = make_identity("apk_296_001")

        pc_ctx, _, pc_reg = auth_pc(self.client, "pc_296_001", "DESKTOP-296", pc_priv, pc_pub)
        self.assertEqual(pc_reg["status"], "authenticated")

        # 1. Authenticated APK connection cannot switch role to PC
        apk_ctx, apk_ws, apk_reg = auth_apk(
            self.client, "apk_296_001", "Pixel-1", apk_priv, apk_pub
        )
        self.assertEqual(apk_reg["status"], "authenticated")
        apk_ws.receive_json()  # device_list
        apk_ws.send_json(
            {
                "type": "register_pc",
                "device_id": "pc_296_spoof",
                "device_name": "SPOOF",
                "public_key": apk_pub,
                "nonce": "n" * 16,
                "timestamp": int(time.time()),
                "signature": "s" * 80,
            }
        )
        self.assertEqual(apk_ws.receive_json()["code"], "device_type_mismatch")
        safe_close(apk_ctx)

        # 2. Android key cannot register as PC using its own registered APK device_id
        apk_as_pc_ctx, _, apk_as_pc_err = auth_pc(
            self.client, "apk_296_001", "SPOOF-PC", apk_priv, apk_pub
        )
        self.assertEqual(apk_as_pc_err["code"], "device_type_mismatch")
        safe_close(apk_as_pc_ctx)

        # 3. Android key cannot claim an existing PC's device_id
        claim_ctx, _, claim_err = auth_pc(
            self.client, "pc_296_001", "SPOOF-PC", apk_priv, apk_pub
        )
        self.assertEqual(claim_err["code"], "public_key_mismatch")
        safe_close(claim_ctx)
        safe_close(pc_ctx)

    def test_18_unknown_disconnected_pc_rejected_and_cross_android_isolation(self) -> None:
        pc_priv, pc_pub = make_identity("pc_296_001")
        apk1_priv, apk1_pub = make_identity("apk_296_001")
        apk2_priv, apk2_pub = make_identity("apk_296_002")

        pc_ctx, pc_ws, _ = auth_pc(self.client, "pc_296_001", "DESKTOP-296", pc_priv, pc_pub)
        apk1_ctx, apk1_ws, _ = auth_apk(self.client, "apk_296_001", "Pixel-1", apk1_priv, apk1_pub)
        apk1_ws.receive_json()
        apk2_ctx, apk2_ws, _ = auth_apk(self.client, "apk_296_002", "Pixel-2", apk2_priv, apk2_pub)
        apk2_ws.receive_json()

        self._pair_devices(pc_ws, apk1_ws, "pc_296_001")
        self._pair_devices(pc_ws, apk2_ws, "pc_296_001")

        # Unknown PC rejected
        apk1_ws.send_json({"type": "select_device", "pc_id": "pc_unknown_999"})
        self.assertEqual(apk1_ws.receive_json()["reason"], "pc_not_found_or_revoked")
        apk1_ws.send_json({"type": "connect_request", "pc_id": "pc_unknown_999"})
        self.assertEqual(apk1_ws.receive_json()["reason"], "pc_not_found_or_revoked")

        # apk1 connects to pc_296_001; apk2 must not receive connect_accepted or encrypted traffic
        apk1_ws.send_json({"type": "connect_request", "pc_id": "pc_296_001"})
        req = pc_ws.receive_json()
        self.assertEqual(req["apk_id"], "apk_296_001")
        pc_ws.send_json({"type": "connect_accepted", "apk_id": "apk_296_001"})
        self.assertEqual(apk1_ws.receive_json()["type"], "connect_accepted")
        self.assertEqual(apk1_ws.receive_json()["type"], "device_status")
        self.assertEqual(apk2_ws.receive_json()["type"], "device_status")

        opaque_payload = {
            "epoch": 1,
            "seq": 42,
            "ciphertext": "opaque-base64-payload-unchanged",
            "tag": "gcm-tag",
        }
        apk1_ws.send_json(
            {
                "type": "encrypted_message",
                "target_id": "pc_296_001",
                "payload": opaque_payload,
            }
        )
        forwarded = pc_ws.receive_json()
        self.assertEqual(forwarded["type"], "encrypted_message")
        self.assertEqual(forwarded["sender_id"], "apk_296_001")
        self.assertEqual(forwarded["payload"], opaque_payload)

        # Disconnect PC and verify paired APK cannot select/connect/route to disconnected PC
        safe_close(pc_ctx)
        self.assertEqual(apk1_ws.receive_json()["type"], "disconnect")
        self.assertEqual(apk1_ws.receive_json()["status"], "offline")
        self.assertEqual(apk2_ws.receive_json()["status"], "offline")

        apk1_ws.send_json({"type": "select_device", "pc_id": "pc_296_001"})
        self.assertEqual(apk1_ws.receive_json()["reason"], "pc_offline")
        apk1_ws.send_json({"type": "connect_request", "pc_id": "pc_296_001"})
        self.assertEqual(apk1_ws.receive_json()["reason"], "pc_offline")

        safe_close(apk2_ctx)
        safe_close(apk1_ctx)

    def test_19_rate_limit_enforced_on_temporary_connections(self) -> None:
        self.app.state.manager.config = RelayConfig(
            render_env="test",
            database_path=self.db_path,
            rate_limit_window_sec=10,
            rate_limit_max_msgs=10,
            max_message_bytes=4096,
            render_auth_required=True,
        )
        temp_ctx = self.client.websocket_connect("/ws")
        temp_ws = temp_ctx.__enter__()
        temp_ws.receive_json()

        for i in range(10):
            temp_ws.send_json({"type": "heartbeat", "timestamp": i})
            self.assertEqual(temp_ws.receive_json()["type"], "heartbeat")

        temp_ws.send_json({"type": "heartbeat", "timestamp": 10})
        limited = temp_ws.receive_json()
        self.assertEqual(limited["code"], "rate_limited")
        safe_close(temp_ctx)

    def test_20_android_discovery_of_authenticated_pcs_only(self) -> None:
        # Unauthenticated socket cannot list devices and does not appear in discovery
        unauth_ctx = self.client.websocket_connect("/ws")
        unauth_ws = unauth_ctx.__enter__()
        unauth_ws.receive_json()
        unauth_ws.send_json({"type": "subscribe_devices"})
        self.assertEqual(unauth_ws.receive_json()["code"], "unauthenticated")

        apk_priv, apk_pub = make_identity("apk_296_disc_01")
        apk_ctx, apk_ws, apk_reg = auth_apk(
            self.client, "apk_296_disc_01", "Pixel-Disc", apk_priv, apk_pub
        )
        self.assertEqual(apk_reg["status"], "authenticated")
        init_list = apk_ws.receive_json()
        self.assertEqual(init_list, {"type": "device_list", "devices": []})

        # One authenticated unpaired PC appears with exact device_id/device_name and no secrets
        pc1_priv, pc1_pub = make_identity("pc_296_001")
        pc1_ctx, _, _ = auth_pc(self.client, "pc_296_001", "DESKTOP-ONE", pc1_priv, pc1_pub)
        apk_ws.send_json({"type": "subscribe_devices"})
        d1 = apk_ws.receive_json()["devices"]
        self.assertEqual(len(d1), 1)
        self.assertEqual(d1[0]["device_id"], "pc_296_001")
        self.assertEqual(d1[0]["device_name"], "DESKTOP-ONE")
        self.assertTrue(d1[0]["online"])
        self.assertFalse(d1[0]["paired"])
        self.assertNotIn("public_key", d1[0])

        # Second authenticated unpaired PC appears
        pc2_priv, pc2_pub = make_identity("pc_296_002")
        pc2_ctx, _, _ = auth_pc(self.client, "pc_296_002", "DESKTOP-TWO", pc2_priv, pc2_pub)
        apk_ws.send_json({"type": "subscribe_devices"})
        d2 = apk_ws.receive_json()["devices"]
        self.assertEqual([d["device_id"] for d in d2], ["pc_296_001", "pc_296_002"])

        # Disconnected unpaired PC is removed from discovery
        safe_close(pc1_ctx)
        apk_ws.send_json({"type": "subscribe_devices"})
        d3 = apk_ws.receive_json()["devices"]
        self.assertEqual([d["device_id"] for d in d3], ["pc_296_002"])

        safe_close(pc2_ctx)
        safe_close(apk_ctx)
        safe_close(unauth_ctx)

    def test_21_first_connection_pairing_routing_and_pc_authorization(self) -> None:
        pc_priv, pc_pub = make_identity("pc_296_001")
        pc_ctx, pc_ws, _ = auth_pc(self.client, "pc_296_001", "DESKTOP-296", pc_priv, pc_pub)

        temp_ctx = self.client.websocket_connect("/ws")
        temp_ws = temp_ctx.__enter__()
        ch = temp_ws.receive_json()
        self.assertTrue(ch["connection_id"].startswith("temp_"))

        # Unknown PC destination rejected
        apk_priv, apk_pub = make_identity("apk_fc_001")
        ts = int(time.time())
        canonical_unknown = f"REMOTE296:PAIR_AUTH:pc_unknown:apk_fc_001:req_unk:nonce_123456:{ts}".encode("utf-8")
        sig_unknown = base64.b64encode(apk_priv.sign(canonical_unknown)).decode("ascii")
        temp_ws.send_json(
            {
                "type": "first_connection_pairing_request",
                "request_id": "req_unk",
                "pc_id": "pc_unknown",
                "apk_id": "apk_fc_001",
                "apk_name": "Pixel-FC",
                "apk_public_key": apk_pub,
                "nonce": "nonce_123456",
                "timestamp": ts,
                "signature": sig_unknown,
                "rotating_credential_proof": "deadbeef",
            }
        )
        unk_resp = temp_ws.receive_json()
        self.assertEqual(unk_resp["type"], "first_connection_pairing_rejected")
        self.assertEqual(unk_resp["reason"], "pc_offline_or_unknown")

        # Valid first-connection pairing request routed to intended PC
        canonical = f"REMOTE296:PAIR_AUTH:pc_296_001:apk_fc_001:req_ok_1:nonce_abcdef12:{ts}".encode("utf-8")
        sig = base64.b64encode(apk_priv.sign(canonical)).decode("ascii")
        req_msg = {
            "type": "first_connection_pairing_request",
            "request_id": "req_ok_1",
            "pc_id": "pc_296_001",
            "apk_id": "apk_fc_001",
            "apk_name": "Pixel-FC",
            "apk_public_key": apk_pub,
            "nonce": "nonce_abcdef12",
            "timestamp": ts,
            "signature": sig,
            "rotating_credential_proof": "cafebabe1234",
        }
        temp_ws.send_json(req_msg)
        forwarded_pc = pc_ws.receive_json()
        self.assertEqual(forwarded_pc["type"], "first_connection_pairing_request")
        self.assertEqual(forwarded_pc["request_id"], "req_ok_1")
        self.assertEqual(forwarded_pc["apk_id"], "apk_fc_001")
        self.assertEqual(forwarded_pc["rotating_credential_proof"], "cafebabe1234")

        # Duplicate pending request_id rejected
        temp_ws.send_json(req_msg)
        dup_resp = temp_ws.receive_json()
        self.assertEqual(dup_resp["type"], "first_connection_pairing_rejected")
        self.assertEqual(dup_resp["reason"], "duplicate_request_id")

        # PC authorizes pairing -> Render forwards to originating Android and upgrades connection
        pc_ws.send_json(
            {
                "type": "first_connection_pairing_authorized",
                "request_id": "req_ok_1",
                "apk_id": "apk_fc_001",
                "pc_device_id": "pc_296_001",
                "pc_public_key": pc_pub,
                "status": "authorized",
            }
        )
        auth_resp = temp_ws.receive_json()
        self.assertEqual(auth_resp["type"], "first_connection_pairing_authorized")
        self.assertEqual(auth_resp["status"], "authorized")
        dev_list = temp_ws.receive_json()
        self.assertEqual(dev_list["type"], "device_list")
        self.assertEqual(dev_list["devices"][0]["device_id"], "pc_296_001")

        # Proceeds into connect_request -> connect_accepted -> encrypted_message
        temp_ws.send_json({"type": "select_device", "pc_id": "pc_296_001"})
        self.assertEqual(temp_ws.receive_json()["status"], "selected")
        temp_ws.send_json({"type": "connect_request", "pc_id": "pc_296_001"})
        self.assertEqual(pc_ws.receive_json()["type"], "connect_request")
        pc_ws.send_json({"type": "connect_accepted", "apk_id": "apk_fc_001"})
        self.assertEqual(temp_ws.receive_json()["type"], "connect_accepted")
        self.assertEqual(temp_ws.receive_json()["type"], "device_status")

        payload = {"relay_type": "auth.handshake.initiate", "request_id": "hs1", "client_nonce": "abcd1234"}
        temp_ws.send_json({"type": "encrypted_message", "target_id": "pc_296_001", "payload": payload})
        pc_enc = pc_ws.receive_json()
        self.assertEqual(pc_enc["type"], "encrypted_message")
        self.assertEqual(pc_enc["payload"], payload)

        safe_close(temp_ctx)
        safe_close(pc_ctx)

    def test_22_first_connection_rejection_and_cross_android_isolation(self) -> None:
        pc_priv, pc_pub = make_identity("pc_296_001")
        pc_ctx, pc_ws, _ = auth_pc(self.client, "pc_296_001", "DESKTOP-296", pc_priv, pc_pub)

        t1_ctx = self.client.websocket_connect("/ws")
        t1_ws = t1_ctx.__enter__()
        t1_ws.receive_json()

        t2_ctx = self.client.websocket_connect("/ws")
        t2_ws = t2_ctx.__enter__()
        t2_ws.receive_json()

        apk1_priv, apk1_pub = make_identity("apk_fc_1")
        ts = int(time.time())
        sig1 = base64.b64encode(
            apk1_priv.sign(f"REMOTE296:PAIR_AUTH:pc_296_001:apk_fc_1:req_rej:nonce_111111:{ts}".encode("utf-8"))
        ).decode("ascii")
        t1_ws.send_json(
            {
                "type": "first_connection_pairing_request",
                "request_id": "req_rej",
                "pc_id": "pc_296_001",
                "apk_id": "apk_fc_1",
                "apk_name": "Pixel-1",
                "apk_public_key": apk1_pub,
                "nonce": "nonce_111111",
                "timestamp": ts,
                "signature": sig1,
                "rotating_credential_proof": "wrong",
            }
        )
        self.assertEqual(pc_ws.receive_json()["request_id"], "req_rej")

        # PC rejects request (e.g. invalid signature / replay / expired / wrong rotating cred / cooldown)
        pc_ws.send_json(
            {
                "type": "first_connection_pairing_rejected",
                "request_id": "req_rej",
                "apk_id": "apk_fc_1",
                "pc_device_id": "pc_296_001",
                "reason": "invalid_rotating_credential",
            }
        )
        rej = t1_ws.receive_json()
        self.assertEqual(rej["type"], "first_connection_pairing_rejected")
        self.assertEqual(rej["reason"], "invalid_rotating_credential")

        # t1 remains unauthenticated and cannot access commands/files; t2 did not receive t1's rejection
        t1_ws.send_json({"type": "encrypted_message", "target_id": "pc_296_001", "payload": {"cmd": "ls"}})
        self.assertEqual(t1_ws.receive_json()["code"], "unauthenticated")

        t2_ws.send_json({"type": "heartbeat", "timestamp": ts})
        self.assertEqual(t2_ws.receive_json()["type"], "heartbeat")

        # Unsolicited PC authorization without pending request is rejected
        pc_ws.send_json(
            {
                "type": "first_connection_pairing_authorized",
                "request_id": "req_rej",
                "apk_id": "apk_fc_1",
                "pc_device_id": "pc_296_001",
                "pc_public_key": pc_pub,
                "status": "authorized",
            }
        )
        self.assertEqual(pc_ws.receive_json()["code"], "no_matching_pairing_request")

        safe_close(t2_ctx)
        safe_close(t1_ctx)
        safe_close(pc_ctx)

    def test_23_pc_cannot_impersonate_apk_and_unauthorized_android_blocked(self) -> None:
        pc_priv, pc_pub = make_identity("pc_296_001")
        pc_ctx, pc_ws, _ = auth_pc(self.client, "pc_296_001", "DESKTOP-296", pc_priv, pc_pub)

        # Authenticated PC connection cannot register_apk
        pc_ws.send_json(
            {
                "type": "register_apk",
                "device_id": "apk_spoof_pc",
                "device_name": "SPOOF",
                "public_key": pc_pub,
                "nonce": "n" * 16,
                "timestamp": int(time.time()),
                "signature": "s" * 80,
            }
        )
        self.assertEqual(pc_ws.receive_json()["code"], "device_type_mismatch")
        safe_close(pc_ctx)

        # Registered PC device_id cannot be used in register_apk
        pc_as_apk_ctx, _, pc_as_apk_err = auth_apk(
            self.client, "pc_296_001", "SPOOF-APK", pc_priv, pc_pub
        )
        self.assertEqual(pc_as_apk_err["code"], "device_type_mismatch")
        safe_close(pc_as_apk_ctx)

    def test_24_first_connection_pc_pubkey_mismatch_expired_and_duplicate_auth(self) -> None:
        pc_priv, pc_pub = make_identity("pc_296_001")
        _, wrong_pc_pub = make_identity("wrong_pc")
        pc_ctx, pc_ws, _ = auth_pc(self.client, "pc_296_001", "DESKTOP-296", pc_priv, pc_pub)

        temp_ctx = self.client.websocket_connect("/ws")
        temp_ws = temp_ctx.__enter__()
        temp_ws.receive_json()

        apk_priv, apk_pub = make_identity("apk_fc_sec")
        ts = int(time.time())
        sig = base64.b64encode(
            apk_priv.sign(f"REMOTE296:PAIR_AUTH:pc_296_001:apk_fc_sec:req_sec_1:nonce_sec1:{ts}".encode("utf-8"))
        ).decode("ascii")
        temp_ws.send_json(
            {
                "type": "first_connection_pairing_request",
                "request_id": "req_sec_1",
                "pc_id": "pc_296_001",
                "apk_id": "apk_fc_sec",
                "apk_name": "Pixel-Sec",
                "apk_public_key": apk_pub,
                "nonce": "nonce_sec1",
                "timestamp": ts,
                "signature": sig,
            }
        )
        self.assertEqual(pc_ws.receive_json()["request_id"], "req_sec_1")

        # 1. PC public-key mismatch rejected without persisting pairing
        pc_ws.send_json(
            {
                "type": "first_connection_pairing_authorized",
                "request_id": "req_sec_1",
                "apk_id": "apk_fc_sec",
                "pc_device_id": "pc_296_001",
                "pc_public_key": wrong_pc_pub,
                "status": "authorized",
            }
        )
        self.assertEqual(pc_ws.receive_json()["code"], "pc_public_key_mismatch")
        self.assertFalse(self.app.state.storage.is_paired("pc_296_001", "apk_fc_sec"))

        # 2. Valid authenticated PC public key succeeds and forwards registered key
        pc_ws.send_json(
            {
                "type": "first_connection_pairing_authorized",
                "request_id": "req_sec_1",
                "apk_id": "apk_fc_sec",
                "pc_device_id": "pc_296_001",
                "pc_public_key": pc_pub,
                "status": "authorized",
            }
        )
        auth_resp = temp_ws.receive_json()
        self.assertEqual(auth_resp["type"], "first_connection_pairing_authorized")
        self.assertEqual(auth_resp["pc_public_key"], pc_pub)
        self.assertEqual(temp_ws.receive_json()["type"], "device_list")
        self.assertTrue(self.app.state.storage.is_paired("pc_296_001", "apk_fc_sec"))

        # 3. Duplicate authorization response rejected
        pc_ws.send_json(
            {
                "type": "first_connection_pairing_authorized",
                "request_id": "req_sec_1",
                "apk_id": "apk_fc_sec",
                "pc_device_id": "pc_296_001",
                "pc_public_key": pc_pub,
                "status": "authorized",
            }
        )
        self.assertEqual(pc_ws.receive_json()["code"], "no_matching_pairing_request")
        safe_close(temp_ctx)

        # 4. Expired pairing request rejected without persisting pairing
        temp2_ctx = self.client.websocket_connect("/ws")
        temp2_ws = temp2_ctx.__enter__()
        temp2_ws.receive_json()
        apk2_priv, apk2_pub = make_identity("apk_fc_exp")
        sig2 = base64.b64encode(
            apk2_priv.sign(f"REMOTE296:PAIR_AUTH:pc_296_001:apk_fc_exp:req_exp_1:nonce_exp1:{ts}".encode("utf-8"))
        ).decode("ascii")
        temp2_ws.send_json(
            {
                "type": "first_connection_pairing_request",
                "request_id": "req_exp_1",
                "pc_id": "pc_296_001",
                "apk_id": "apk_fc_exp",
                "apk_name": "Pixel-Exp",
                "apk_public_key": apk2_pub,
                "nonce": "nonce_exp1",
                "timestamp": ts,
                "signature": sig2,
            }
        )
        self.assertEqual(pc_ws.receive_json()["request_id"], "req_exp_1")
        self.app.state.manager.pending_first_pairings[("pc_296_001", "req_exp_1")].expires_at = (
            self.app.state.manager.now() - 1
        )
        pc_ws.send_json(
            {
                "type": "first_connection_pairing_authorized",
                "request_id": "req_exp_1",
                "apk_id": "apk_fc_exp",
                "pc_device_id": "pc_296_001",
                "pc_public_key": pc_pub,
                "status": "authorized",
            }
        )
        self.assertEqual(pc_ws.receive_json()["code"], "no_matching_pairing_request")
        self.assertFalse(self.app.state.storage.is_paired("pc_296_001", "apk_fc_exp"))
        self.assertIsNone(self.app.state.storage.get_device("apk_fc_exp"))

        safe_close(temp2_ctx)
        safe_close(pc_ctx)

    def test_25_first_connection_disconnect_and_already_authenticated_guards(self) -> None:
        pc_priv, pc_pub = make_identity("pc_296_001")
        pc_ctx, pc_ws, _ = auth_pc(self.client, "pc_296_001", "DESKTOP-296", pc_priv, pc_pub)

        # 1. Android disconnects before PC approval -> no stale pairing persisted
        t1_ctx = self.client.websocket_connect("/ws")
        t1_ws = t1_ctx.__enter__()
        t1_ws.receive_json()
        apk1_priv, apk1_pub = make_identity("apk_fc_disc")
        ts = int(time.time())
        sig1 = base64.b64encode(
            apk1_priv.sign(f"REMOTE296:PAIR_AUTH:pc_296_001:apk_fc_disc:req_disc_1:nonce_d1:{ts}".encode("utf-8"))
        ).decode("ascii")
        t1_ws.send_json(
            {
                "type": "first_connection_pairing_request",
                "request_id": "req_disc_1",
                "pc_id": "pc_296_001",
                "apk_id": "apk_fc_disc",
                "apk_name": "Pixel-Disc",
                "apk_public_key": apk1_pub,
                "nonce": "nonce_d1",
                "timestamp": ts,
                "signature": sig1,
            }
        )
        self.assertEqual(pc_ws.receive_json()["request_id"], "req_disc_1")
        safe_close(t1_ctx)

        pc_ws.send_json(
            {
                "type": "first_connection_pairing_authorized",
                "request_id": "req_disc_1",
                "apk_id": "apk_fc_disc",
                "pc_device_id": "pc_296_001",
                "pc_public_key": pc_pub,
                "status": "authorized",
            }
        )
        self.assertEqual(pc_ws.receive_json()["code"], "no_matching_pairing_request")
        self.assertFalse(self.app.state.storage.is_paired("pc_296_001", "apk_fc_disc"))
        self.assertIsNone(self.app.state.storage.get_device("apk_fc_disc"))

        # 2. Android already authenticated via register_apk before PC approval -> rejected without pairing
        t2_ctx = self.client.websocket_connect("/ws")
        t2_ws = t2_ctx.__enter__()
        ch2 = t2_ws.receive_json()
        apk2_priv, apk2_pub = make_identity("apk_fc_dupauth")
        sig2 = base64.b64encode(
            apk2_priv.sign(f"REMOTE296:PAIR_AUTH:pc_296_001:apk_fc_dupauth:req_dup_1:nonce_d2:{ts}".encode("utf-8"))
        ).decode("ascii")
        t2_ws.send_json(
            {
                "type": "first_connection_pairing_request",
                "request_id": "req_dup_1",
                "pc_id": "pc_296_001",
                "apk_id": "apk_fc_dupauth",
                "apk_name": "Pixel-DupAuth",
                "apk_public_key": apk2_pub,
                "nonce": "nonce_d2",
                "timestamp": ts,
                "signature": sig2,
            }
        )
        self.assertEqual(pc_ws.receive_json()["request_id"], "req_dup_1")
        reg_sig = sign_registration(apk2_priv, "apk", "apk_fc_dupauth", ch2["nonce"], ts)
        t2_ws.send_json(
            {
                "type": "register_apk",
                "device_id": "apk_fc_dupauth",
                "device_name": "Pixel-DupAuth",
                "public_key": apk2_pub,
                "nonce": ch2["nonce"],
                "timestamp": ts,
                "signature": reg_sig,
            }
        )
        self.assertEqual(t2_ws.receive_json()["status"], "authenticated")
        self.assertEqual(t2_ws.receive_json()["type"], "device_list")

        pc_ws.send_json(
            {
                "type": "first_connection_pairing_authorized",
                "request_id": "req_dup_1",
                "apk_id": "apk_fc_dupauth",
                "pc_device_id": "pc_296_001",
                "pc_public_key": pc_pub,
                "status": "authorized",
            }
        )
        self.assertEqual(pc_ws.receive_json()["code"], "apk_unavailable_or_already_authenticated")
        self.assertFalse(self.app.state.storage.is_paired("pc_296_001", "apk_fc_dupauth"))
        safe_close(t2_ctx)

        # 3. PC disconnects before authorization -> pending request cleaned up; reconnect cannot authorize it
        t3_ctx = self.client.websocket_connect("/ws")
        t3_ws = t3_ctx.__enter__()
        t3_ws.receive_json()
        apk3_priv, apk3_pub = make_identity("apk_fc_pcdisc")
        sig3 = base64.b64encode(
            apk3_priv.sign(f"REMOTE296:PAIR_AUTH:pc_296_001:apk_fc_pcdisc:req_pcd_1:nonce_d3:{ts}".encode("utf-8"))
        ).decode("ascii")
        t3_ws.send_json(
            {
                "type": "first_connection_pairing_request",
                "request_id": "req_pcd_1",
                "pc_id": "pc_296_001",
                "apk_id": "apk_fc_pcdisc",
                "apk_name": "Pixel-PcDisc",
                "apk_public_key": apk3_pub,
                "nonce": "nonce_d3",
                "timestamp": ts,
                "signature": sig3,
            }
        )
        self.assertEqual(pc_ws.receive_json()["request_id"], "req_pcd_1")
        safe_close(pc_ctx)
        self.assertNotIn(("pc_296_001", "req_pcd_1"), self.app.state.manager.pending_first_pairings)

        pc2_ctx, pc2_ws, _ = auth_pc(self.client, "pc_296_001", "DESKTOP-296", pc_priv, pc_pub)
        pc2_ws.send_json(
            {
                "type": "first_connection_pairing_authorized",
                "request_id": "req_pcd_1",
                "apk_id": "apk_fc_pcdisc",
                "pc_device_id": "pc_296_001",
                "pc_public_key": pc_pub,
                "status": "authorized",
            }
        )
        self.assertEqual(pc2_ws.receive_json()["code"], "no_matching_pairing_request")
        self.assertFalse(self.app.state.storage.is_paired("pc_296_001", "apk_fc_pcdisc"))

        safe_close(t3_ctx)
        safe_close(pc2_ctx)

    def test_26_authenticated_apk_discovery_paired_flags_and_second_pc_pairing(self) -> None:
        pc1_priv, pc1_pub = make_identity("pc_296_101")
        pc2_priv, pc2_pub = make_identity("pc_296_102")
        apk_priv, apk_pub = make_identity("apk_296_multi")

        pc1_ctx, pc1_ws, _ = auth_pc(self.client, "pc_296_101", "PC-101", pc1_priv, pc1_pub)
        pc2_ctx, pc2_ws, _ = auth_pc(self.client, "pc_296_102", "PC-102", pc2_priv, pc2_pub)

        # 1. Fresh APK authenticates with register_apk first, discovers unpaired PCs, and pairs with PC-101
        t_ctx, t_ws, t_reg = auth_apk(self.client, "apk_296_multi", "MultiPhone", apk_priv, apk_pub)
        self.assertEqual(t_reg["status"], "authenticated")
        temp_list = t_ws.receive_json()
        self.assertEqual([d["device_id"] for d in temp_list["devices"]], ["pc_296_101", "pc_296_102"])
        self.assertTrue(all(d["paired"] is False for d in temp_list["devices"]))

        ts = int(time.time())
        sig1 = base64.b64encode(
            apk_priv.sign(f"REMOTE296:PAIR_AUTH:pc_296_101:apk_296_multi:req_m1:nonce_m1:{ts}".encode("utf-8"))
        ).decode("ascii")
        t_ws.send_json(
            {
                "type": "first_connection_pairing_request",
                "request_id": "req_m1",
                "pc_id": "pc_296_101",
                "apk_id": "apk_296_multi",
                "apk_name": "MultiPhone",
                "apk_public_key": apk_pub,
                "nonce": "nonce_m1",
                "timestamp": ts,
                "signature": sig1,
            }
        )
        self.assertEqual(pc1_ws.receive_json()["request_id"], "req_m1")
        pc1_ws.send_json(
            {
                "type": "first_connection_pairing_authorized",
                "request_id": "req_m1",
                "apk_id": "apk_296_multi",
                "pc_device_id": "pc_296_101",
                "pc_public_key": pc1_pub,
                "status": "authorized",
            }
        )
        self.assertEqual(t_ws.receive_json()["type"], "first_connection_pairing_authorized")
        post_pair_list = t_ws.receive_json()
        by_id = {d["device_id"]: d for d in post_pair_list["devices"]}
        self.assertTrue(by_id["pc_296_101"]["paired"])
        self.assertFalse(by_id["pc_296_102"]["paired"])
        safe_close(t_ctx)

        # 2. Returning APK connects, authenticates with register_apk, discovers paired PC-101 + unpaired PC-102
        apk_ctx, apk_ws, _ = auth_apk(self.client, "apk_296_multi", "MultiPhone", apk_priv, apk_pub)
        ret_list = apk_ws.receive_json()
        ret_by_id = {d["device_id"]: d for d in ret_list["devices"]}
        self.assertEqual(set(ret_by_id.keys()), {"pc_296_101", "pc_296_102"})
        self.assertTrue(ret_by_id["pc_296_101"]["paired"])
        self.assertFalse(ret_by_id["pc_296_102"]["paired"])

        # Unpaired PC-102 still cannot be selected/connected before pairing
        apk_ws.send_json({"type": "select_device", "pc_id": "pc_296_102"})
        self.assertEqual(apk_ws.receive_json()["reason"], "not_paired")

        # 3. Authenticated APK requests first-connection pairing with PC-102 -> rejected once, then authorized
        sig2 = base64.b64encode(
            apk_priv.sign(f"REMOTE296:PAIR_AUTH:pc_296_102:apk_296_multi:req_m2:nonce_m2:{ts}".encode("utf-8"))
        ).decode("ascii")
        apk_ws.send_json(
            {
                "type": "first_connection_pairing_request",
                "request_id": "req_m2",
                "pc_id": "pc_296_102",
                "apk_id": "apk_296_multi",
                "apk_name": "MultiPhone",
                "apk_public_key": apk_pub,
                "nonce": "nonce_m2",
                "timestamp": ts,
                "signature": sig2,
            }
        )
        self.assertEqual(pc2_ws.receive_json()["request_id"], "req_m2")
        pc2_ws.send_json(
            {
                "type": "first_connection_pairing_rejected",
                "request_id": "req_m2",
                "apk_id": "apk_296_multi",
                "pc_device_id": "pc_296_102",
                "reason": "invalid_rotating_credential",
            }
        )
        rej = apk_ws.receive_json()
        self.assertEqual(rej["type"], "first_connection_pairing_rejected")
        self.assertFalse(self.app.state.storage.is_paired("pc_296_102", "apk_296_multi"))

        sig3 = base64.b64encode(
            apk_priv.sign(f"REMOTE296:PAIR_AUTH:pc_296_102:apk_296_multi:req_m3:nonce_m3:{ts}".encode("utf-8"))
        ).decode("ascii")
        apk_ws.send_json(
            {
                "type": "first_connection_pairing_request",
                "request_id": "req_m3",
                "pc_id": "pc_296_102",
                "apk_id": "apk_296_multi",
                "apk_name": "MultiPhone",
                "apk_public_key": apk_pub,
                "nonce": "nonce_m3",
                "timestamp": ts,
                "signature": sig3,
            }
        )
        self.assertEqual(pc2_ws.receive_json()["request_id"], "req_m3")
        pc2_ws.send_json(
            {
                "type": "first_connection_pairing_authorized",
                "request_id": "req_m3",
                "apk_id": "apk_296_multi",
                "pc_device_id": "pc_296_102",
                "pc_public_key": pc2_pub,
                "status": "authorized",
            }
        )
        auth2 = apk_ws.receive_json()
        self.assertEqual(auth2["type"], "first_connection_pairing_authorized")
        self.assertEqual(auth2["pc_device_id"], "pc_296_102")
        updated_list = apk_ws.receive_json()
        upd_by_id = {d["device_id"]: d for d in updated_list["devices"]}
        self.assertTrue(upd_by_id["pc_296_101"]["paired"])
        self.assertTrue(upd_by_id["pc_296_102"]["paired"])
        self.assertTrue(self.app.state.storage.is_paired("pc_296_102", "apk_296_multi"))

        safe_close(apk_ctx)
        safe_close(pc2_ctx)
        safe_close(pc1_ctx)

    def test_27_fail_closed_security_across_non_dev_env_and_proxy_ip_extraction(self) -> None:
        with self.assertRaises(RuntimeError):
            RelayConfig(render_env="python-3", render_auth_required=False).validate_security()
        with self.assertRaises(RuntimeError):
            RelayConfig(render_env="production", render_auth_required=False).validate_security()
        # Local test/dev still allowed when configured explicitly
        RelayConfig(render_env="test", render_auth_required=False).validate_security()

        class DummyClient:
            host = "10.0.0.1"

        class DummyWs:
            client = DummyClient()
            headers = {"x-forwarded-for": "198.51.100.77, 10.20.30.40, 127.0.0.1"}

        cfg = RelayConfig(render_env="test", trust_proxy_headers=True, trusted_proxy_hops=1)
        self.assertEqual(extract_trusted_client_ip(DummyWs(), cfg), "198.51.100.77")

    def test_28_open_first_pairing_and_multi_user_isolation(self) -> None:
        pc_a_priv, pc_a_pub = make_identity("pc_296_iso_a")
        pc_b_priv, pc_b_pub = make_identity("pc_296_iso_b")
        apk_a_priv, apk_a_pub = make_identity("apk_296_iso_a")
        apk_b_priv, apk_b_pub = make_identity("apk_296_iso_b")

        pc_a_ctx, pc_a_ws, _ = auth_pc(self.client, "pc_296_iso_a", "PC-A", pc_a_priv, pc_a_pub)
        pc_b_ctx, _, _ = auth_pc(self.client, "pc_296_iso_b", "PC-B", pc_b_priv, pc_b_pub)
        apk_a_ctx, apk_a_ws, _ = auth_apk(self.client, "apk_296_iso_a", "Phone-A", apk_a_priv, apk_a_pub)
        apk_b_ctx, apk_b_ws, _ = auth_apk(self.client, "apk_296_iso_b", "Phone-B", apk_b_priv, apk_b_pub)
        try:
            init_a = apk_a_ws.receive_json()
            init_b = apk_b_ws.receive_json()

            # Before pairing, both User A and User B can discover unpaired PC-A and PC-B
            self.assertEqual([d["device_id"] for d in init_a["devices"]], ["pc_296_iso_a", "pc_296_iso_b"])
            self.assertEqual([d["device_id"] for d in init_b["devices"]], ["pc_296_iso_a", "pc_296_iso_b"])

            # User A pairs with PC-A via first_connection_pairing
            ts = int(time.time())
            sig = base64.b64encode(
                apk_a_priv.sign(f"REMOTE296:PAIR_AUTH:pc_296_iso_a:apk_296_iso_a:req_iso_a:nonce_iso_a:{ts}".encode("utf-8"))
            ).decode("ascii")
            apk_a_ws.send_json(
                {
                    "type": "first_connection_pairing_request",
                    "request_id": "req_iso_a",
                    "pc_id": "pc_296_iso_a",
                    "apk_id": "apk_296_iso_a",
                    "apk_name": "Phone-A",
                    "apk_public_key": apk_a_pub,
                    "nonce": "nonce_iso_a",
                    "timestamp": ts,
                    "signature": sig,
                }
            )
            self.assertEqual(pc_a_ws.receive_json()["request_id"], "req_iso_a")
            pc_a_ws.send_json(
                {
                    "type": "first_connection_pairing_authorized",
                    "request_id": "req_iso_a",
                    "apk_id": "apk_296_iso_a",
                    "pc_device_id": "pc_296_iso_a",
                    "pc_public_key": pc_a_pub,
                    "status": "authorized",
                }
            )
            self.assertEqual(apk_a_ws.receive_json()["type"], "first_connection_pairing_authorized")
            list_a = apk_a_ws.receive_json()
            by_a = {d["device_id"]: d for d in list_a["devices"]}
            self.assertTrue(by_a["pc_296_iso_a"]["paired"])
            self.assertFalse(by_a["pc_296_iso_b"]["paired"])

            # User B refreshes device list: paired PC-A is now locked/hidden from User B; only unpaired PC-B remains visible
            apk_b_ws.send_json({"type": "subscribe_devices"})
            list_b = apk_b_ws.receive_json()
            self.assertEqual([d["device_id"] for d in list_b["devices"]], ["pc_296_iso_b"])

            # User B is blocked from selecting or connecting to User A's PC-A
            apk_b_ws.send_json({"type": "select_device", "pc_id": "pc_296_iso_a"})
            self.assertEqual(apk_b_ws.receive_json()["reason"], "not_paired")
            apk_b_ws.send_json({"type": "connect_request", "pc_id": "pc_296_iso_a"})
            self.assertEqual(apk_b_ws.receive_json()["reason"], "not_paired")
        finally:
            safe_close(apk_b_ctx)
            safe_close(apk_a_ctx)
            safe_close(pc_b_ctx)
            safe_close(pc_a_ctx)

    def test_29_pc_reconnect_notifies_paired_apk_and_revoked_apk_does_not_hide_pc(self) -> None:
        pc_priv, pc_pub = make_identity("pc_296_rec")
        apk1_priv, apk1_pub = make_identity("apk_296_rec1")
        apk2_priv, apk2_pub = make_identity("apk_296_rec2")

        pc_ctx1, pc_ws1, _ = auth_pc(self.client, "pc_296_rec", "DESKTOP-REC", pc_priv, pc_pub)
        apk1_ctx, apk1_ws, _ = auth_apk(self.client, "apk_296_rec1", "Phone-1", apk1_priv, apk1_pub)
        apk1_ws.receive_json()  # initial device_list
        self._pair_devices(pc_ws1, apk1_ws, "pc_296_rec")

        # Start an active session, then reconnect PC on a second socket while old socket is open
        apk1_ws.send_json({"type": "connect_request", "pc_id": "pc_296_rec"})
        self.assertEqual(pc_ws1.receive_json()["type"], "connect_request")
        pc_ws1.send_json({"type": "connect_accepted", "apk_id": "apk_296_rec1"})
        self.assertEqual(apk1_ws.receive_json()["type"], "connect_accepted")
        self.assertEqual(apk1_ws.receive_json()["type"], "device_status")

        pc_ctx2, pc_ws2, reg2 = auth_pc(self.client, "pc_296_rec", "DESKTOP-REC", pc_priv, pc_pub)
        try:
            self.assertEqual(reg2["status"], "authenticated")
            # Paired APK gets live pc_online status and disconnect for replaced active session
            ev1 = apk1_ws.receive_json()
            ev2 = apk1_ws.receive_json()
            ev_types = {ev1["type"], ev2["type"]}
            self.assertEqual(ev_types, {"device_status", "disconnect"})
            st_msg = ev1 if ev1["type"] == "device_status" else ev2
            self.assertTrue(st_msg["online"])
            self.assertEqual(st_msg["reason"], "pc_online")

            # Verify APK2 cannot see paired PC before APK1 revocation
            apk2_ctx, apk2_ws, _ = auth_apk(self.client, "apk_296_rec2", "Phone-2", apk2_priv, apk2_pub)
            try:
                init_list2 = apk2_ws.receive_json()
                self.assertEqual(init_list2["devices"], [])

                # Simulate revoked APK with stale pairing row: list_paired_pc_ids must exclude revoked APKs
                conn = self.app.state.storage._db()
                conn.execute("UPDATE devices SET revoked = 1 WHERE device_id = ?", ("apk_296_rec1",))
                conn.commit()
                self.assertNotIn("pc_296_rec", self.app.state.storage.list_paired_pc_ids())

                apk2_ws.send_json({"type": "subscribe_devices"})
                refreshed2 = apk2_ws.receive_json()
                self.assertEqual([d["device_id"] for d in refreshed2["devices"]], ["pc_296_rec"])
                self.assertTrue(refreshed2["devices"][0]["online"])
                self.assertFalse(refreshed2["devices"][0]["paired"])
            finally:
                safe_close(apk2_ctx)
        finally:
            safe_close(pc_ctx2)
            safe_close(apk1_ctx)
            safe_close(pc_ctx1)

    def test_30_authenticated_heartbeat_keeps_pc_online_past_timeout(self) -> None:
        pc_priv, pc_pub = make_identity("pc_296_hb_alive")
        apk_priv, apk_pub = make_identity("apk_296_hb_alive")
        pc_ctx, pc_ws, _ = auth_pc(self.client, "pc_296_hb_alive", "DESKTOP-HB", pc_priv, pc_pub)
        apk_ctx, apk_ws, _ = auth_apk(self.client, "apk_296_hb_alive", "Phone-HB", apk_priv, apk_pub)
        try:
            apk_ws.receive_json()
            self._pair_devices(pc_ws, apk_ws, "pc_296_hb_alive")

            # Heartbeat every 0.8s across >3.2s (exceeds test heartbeat_timeout=3s if not refreshed)
            for idx in range(4):
                time.sleep(0.8)
                pc_ws.send_json({"type": "heartbeat", "timestamp": int(time.time()) + idx})
                self.assertEqual(pc_ws.receive_json()["type"], "heartbeat")
                apk_ws.send_json({"type": "heartbeat", "timestamp": int(time.time()) + idx})
                self.assertEqual(apk_ws.receive_json()["type"], "heartbeat")

            self.assertIn("pc_296_hb_alive", self.app.state.manager.pcs)
            apk_ws.send_json({"type": "subscribe_devices"})
            dl = apk_ws.receive_json()
            self.assertEqual(len(dl["devices"]), 1)
            self.assertTrue(dl["devices"][0]["online"])
            self.assertEqual(dl["devices"][0]["status"], "available")
        finally:
            safe_close(apk_ctx)
            safe_close(pc_ctx)


class FakeWebSocket:
    def __init__(
        self, *, block_sends: bool = False, fail_on_send: bool = False
    ) -> None:
        self.sent: list[dict[str, object]] = []
        self.closed = asyncio.Event()
        self.send_started = asyncio.Event()
        self.release_send = asyncio.Event()
        self.fail_on_send = fail_on_send
        self.close_code: int | None = None
        self.close_reason: str | None = None
        if not block_sends:
            self.release_send.set()

    async def send_text(self, text: str) -> None:
        self.send_started.set()
        await self.release_send.wait()
        if self.fail_on_send:
            raise RuntimeError("receiver disconnected")
        self.sent.append(json.loads(text))

    async def close(self, code: int = 1000, reason: str = "") -> None:
        self.close_code = code
        self.close_reason = reason
        self.closed.set()


class TestRelaySendQueue(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.config = RelayConfig(
            database_path=":memory:",
            send_queue_maxsize=16,
        )
        self.storage = SQLiteStorage(":memory:")
        self.storage.init()
        self.manager = RelayManager(self.config, self.storage)

    def tearDown(self) -> None:
        self.storage.close()

    def _context(
        self, websocket: FakeWebSocket, device_type: str, device_id: str
    ) -> ConnectionContext:
        return ConnectionContext(
            websocket=websocket,  # type: ignore[arg-type]
            auth_nonce="",
            connected_at=0,
            last_seen=0,
            send_queue=asyncio.Queue(maxsize=self.config.send_queue_maxsize),
            device_type=device_type,  # type: ignore[arg-type]
            device_id=device_id,
        )

    async def test_sender_worker_delivers_messages_in_fifo_order(self) -> None:
        ws = FakeWebSocket()
        ctx = self._context(ws, "apk", "apk_296_001")
        ctx.sender_task = asyncio.create_task(self.manager.sender_worker(ctx))

        for sequence in range(5):
            await self.manager.send_json(ctx, {"type": "ordered", "sequence": sequence})

        async def wait_for_all_messages() -> None:
            while len(ws.sent) < 5:
                await asyncio.sleep(0)

        await asyncio.wait_for(wait_for_all_messages(), timeout=1)
        self.assertEqual([msg["sequence"] for msg in ws.sent], list(range(5)))

        ctx.sender_task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await ctx.sender_task

    async def test_fifo_order_and_critical_messages_survive_queue_saturation(self) -> None:
        ws = FakeWebSocket(block_sends=True)
        pc_ctx = self._context(ws, "pc", "pc_296_001")
        apk_ctx = self._context(FakeWebSocket(), "apk", "apk_296_001")
        pc_ctx.sender_task = asyncio.create_task(self.manager.sender_worker(pc_ctx))
        self.manager.connections.update({pc_ctx, apk_ctx})
        self.manager.pcs[pc_ctx.device_id] = pc_ctx
        self.manager.apks[apk_ctx.device_id] = apk_ctx
        self.manager.active_sessions[pc_ctx.device_id] = apk_ctx.device_id
        self.manager.SEND_QUEUE_PUT_TIMEOUT_SEC = 0.01

        await self.manager.send_json(pc_ctx, {"type": "first", "sequence": 0})
        await asyncio.wait_for(ws.send_started.wait(), timeout=1)

        queued_messages = [
            {"type": "encrypted_message", "sequence": 1},
            *(
                {"type": "status_update", "sequence": sequence}
                for sequence in range(2, 15)
            ),
            {"type": "pairing_complete", "sequence": 15},
            {"type": "disconnect", "sequence": 16},
        ]
        for message in queued_messages:
            await self.manager.send_json(pc_ctx, message)

        await self.manager.send_json(
            pc_ctx, {"type": "revoke_device", "sequence": 17}
        )
        self.assertIsNotNone(pc_ctx.disconnect_task)
        await asyncio.wait_for(pc_ctx.disconnect_task, timeout=1)

        remaining = list(pc_ctx.send_queue._queue)
        self.assertEqual(remaining, queued_messages)
        self.assertEqual(apk_ctx.send_queue.get_nowait()["type"], "disconnect")
        self.assertEqual(ws.close_code, 1013)
        self.assertNotIn(pc_ctx.device_id, self.manager.pcs)

    async def test_disconnected_receiver_is_cleaned_up_and_peer_is_notified(self) -> None:
        pc_ws = FakeWebSocket(fail_on_send=True)
        pc_ctx = self._context(pc_ws, "pc", "pc_296_001")
        apk_ctx = self._context(FakeWebSocket(), "apk", "apk_296_001")
        pc_ctx.sender_task = asyncio.create_task(self.manager.sender_worker(pc_ctx))
        self.manager.connections.update({pc_ctx, apk_ctx})
        self.manager.pcs[pc_ctx.device_id] = pc_ctx
        self.manager.apks[apk_ctx.device_id] = apk_ctx
        self.manager.active_sessions[pc_ctx.device_id] = apk_ctx.device_id

        await self.manager.send_json(
            pc_ctx, {"type": "encrypted_message", "payload": {"ciphertext": "opaque"}}
        )
        await asyncio.wait_for(pc_ws.closed.wait(), timeout=1)
        self.assertIsNotNone(pc_ctx.disconnect_task)
        await asyncio.wait_for(pc_ctx.disconnect_task, timeout=1)

        self.assertNotIn(pc_ctx.device_id, self.manager.pcs)
        self.assertEqual(apk_ctx.send_queue.get_nowait()["type"], "disconnect")

    async def test_pc_replacement_does_not_block_on_hung_old_socket_or_wipe_pending(self) -> None:
        self.manager.WEBSOCKET_CLOSE_TIMEOUT_SEC = 0.05

        class HungCloseWebSocket(FakeWebSocket):
            async def close(self, code: int = 1000, reason: str = "") -> None:
                await asyncio.sleep(5.0)

        pc_priv, pc_pub = make_identity("pc_296_rep")
        apk_priv, apk_pub = make_identity("apk_296_rep")
        ts = int(time.time())

        old_ws = HungCloseWebSocket()
        old_ctx = ConnectionContext(
            websocket=old_ws,  # type: ignore[arg-type]
            auth_nonce="nonce_old_1234567890",
            connected_at=ts,
            last_seen=ts,
            send_queue=asyncio.Queue(maxsize=16),
            temp_connection_id="temp_old",
        )
        old_ctx.sender_task = asyncio.create_task(self.manager.sender_worker(old_ctx))
        self.manager.connections.add(old_ctx)

        ok_old = await self.manager._on_register_pc(
            old_ctx,
            {
                "type": "register_pc",
                "device_id": "pc_296_rep",
                "device_name": "DESKTOP-REP",
                "public_key": pc_pub,
                "nonce": old_ctx.auth_nonce,
                "timestamp": ts,
                "signature": sign_registration(pc_priv, "pc", "pc_296_rep", old_ctx.auth_nonce, ts),
                "remote_enabled": True,
                "busy": False,
            },
        )
        self.assertTrue(ok_old)

        new_ws = FakeWebSocket()
        new_ctx = ConnectionContext(
            websocket=new_ws,  # type: ignore[arg-type]
            auth_nonce="nonce_new_1234567890",
            connected_at=ts,
            last_seen=ts,
            send_queue=asyncio.Queue(maxsize=16),
            temp_connection_id="temp_new",
        )
        new_ctx.sender_task = asyncio.create_task(self.manager.sender_worker(new_ctx))
        self.manager.connections.add(new_ctx)

        # Registering new connection completes fast despite hung old socket close
        t0 = time.monotonic()
        ok_new = await self.manager._on_register_pc(
            new_ctx,
            {
                "type": "register_pc",
                "device_id": "pc_296_rep",
                "device_name": "DESKTOP-REP",
                "public_key": pc_pub,
                "nonce": new_ctx.auth_nonce,
                "timestamp": ts,
                "signature": sign_registration(pc_priv, "pc", "pc_296_rep", new_ctx.auth_nonce, ts),
                "remote_enabled": True,
                "busy": False,
            },
        )
        elapsed = time.monotonic() - t0
        self.assertTrue(ok_new)
        self.assertLess(elapsed, 0.5)
        self.assertIs(self.manager.pcs["pc_296_rep"], new_ctx)

        # Add pending_first_pairing on live new_ctx, then fire stale handle_disconnect(old_ctx)
        apk_ws = FakeWebSocket()
        apk_ctx = self._context(apk_ws, "apk", "apk_296_rep")
        apk_ctx.authenticated = True
        apk_ctx.public_key = apk_pub
        apk_ctx.device_name = "Phone-Rep"
        self.manager.connections.add(apk_ctx)

        sig_fp = base64.b64encode(
            apk_priv.sign(f"REMOTE296:PAIR_AUTH:pc_296_rep:apk_296_rep:req_fp1:nonce_fp1:{ts}".encode("utf-8"))
        ).decode("ascii")
        await self.manager._on_first_connection_pairing_request(
            apk_ctx,
            {
                "type": "first_connection_pairing_request",
                "request_id": "req_fp1",
                "pc_id": "pc_296_rep",
                "apk_id": "apk_296_rep",
                "apk_name": "Phone-Rep",
                "apk_public_key": apk_pub,
                "nonce": "nonce_fp1",
                "timestamp": ts,
                "signature": sig_fp,
            },
        )
        self.assertIn(("pc_296_rep", "req_fp1"), self.manager.pending_first_pairings)

        # Stale disconnect of old_ctx must NOT wipe live new_ctx's pending pairing or pcs entry
        await self.manager.handle_disconnect(old_ctx, reason="stale_old_close")
        self.assertIs(self.manager.pcs.get("pc_296_rep"), new_ctx)
        self.assertIn(("pc_296_rep", "req_fp1"), self.manager.pending_first_pairings)

        new_ctx.sender_task.cancel()
        try:
            await new_ctx.sender_task
        except asyncio.CancelledError:
            pass


if __name__ == "__main__":
    unittest.main(verbosity=2)
