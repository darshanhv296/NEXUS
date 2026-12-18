from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import unittest

from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from server import (  # noqa: E402
    ConnectionContext,
    RelayConfig,
    RelayManager,
    SQLiteStorage,
    create_app,
)
from test_server import FakeWebSocket, auth_apk, auth_pc, make_identity, safe_close  # noqa: E402


class TestHighFpsRelay(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test_high_fps_relay.db")
        self.config = RelayConfig(
            render_env="test",
            database_path=self.db_path,
            heartbeat_interval=5,
            heartbeat_timeout=30,
            max_message_bytes=65536,
            render_auth_required=True,
            rate_limit_window_sec=10,
            rate_limit_max_msgs=120,
            rate_limit_encrypted_max_msgs=2400,
            rate_limit_heartbeat_max_msgs=60,
            rate_limit_control_max_msgs=300,
            send_queue_maxsize=512,
            control_queue_maxsize=256,
        )
        self.app = create_app(self.config)
        self.client_ctx = TestClient(self.app)
        self.client = self.client_ctx.__enter__()

    def tearDown(self) -> None:
        self.client_ctx.__exit__(None, None, None)
        self.tmpdir.cleanup()

    def _pair_and_connect(
        self,
        pc_id: str,
        apk_id: str,
    ):
        pc_priv, pc_pub = make_identity(pc_id)
        apk_priv, apk_pub = make_identity(apk_id)
        pc_ctx, pc_ws, pc_reg = auth_pc(self.client, pc_id, f"PC {pc_id}", pc_priv, pc_pub, remote_enabled=True)
        self.assertEqual(pc_reg["status"], "authenticated")
        apk_ctx, apk_ws, apk_reg = auth_apk(self.client, apk_id, f"APK {apk_id}", apk_priv, apk_pub)
        self.assertEqual(apk_reg["status"], "authenticated")
        self.assertEqual(apk_ws.receive_json()["type"], "device_list")

        pc_ws.send_json({"type": "pairing_request"})
        ch = pc_ws.receive_json()
        apk_ws.send_json({"type": "pairing_complete", "pairing_code": ch["pairing_code"], "pc_id": pc_id})
        self.assertEqual(apk_ws.receive_json()["type"], "pairing_complete")
        self.assertEqual(apk_ws.receive_json()["type"], "device_list")
        self.assertEqual(pc_ws.receive_json()["type"], "pairing_complete")

        apk_ws.send_json({"type": "select_device", "pc_id": pc_id})
        self.assertEqual(apk_ws.receive_json()["type"], "select_device")
        apk_ws.send_json({"type": "connect_request", "pc_id": pc_id, "payload": {"nonce": "n1"}})
        self.assertEqual(pc_ws.receive_json()["type"], "connect_request")
        pc_ws.send_json({"type": "connect_accepted", "apk_id": apk_id, "payload": {"ok": True}})
        self.assertEqual(apk_ws.receive_json()["type"], "connect_accepted")
        # Both PC-status notifications (session_started)
        self.assertEqual(apk_ws.receive_json()["type"], "device_status")
        return (pc_ctx, pc_ws, pc_priv, pc_pub), (apk_ctx, apk_ws, apk_priv, apk_pub)

    def test_01_high_frequency_60hz_input_and_stream_chunks_and_file_integrity(self) -> None:
        (pc_ctx, pc_ws, _, _), (apk_ctx, apk_ws, _, _) = self._pair_and_connect("pc_hf_1", "apk_hf_1")
        try:
            # 600 encrypted_message frames from APK (simulating 60 Hz x 10s input burst)
            for i in range(600):
                apk_ws.send_json({"type": "encrypted_message", "target_id": "pc_hf_1", "payload": {"seq": i, "kind": "move"}})
            for i in range(600):
                msg = pc_ws.receive_json()
                self.assertEqual(msg["type"], "encrypted_message")
                self.assertEqual(msg["payload"]["seq"], i)

            # 600 encrypted_message frames from PC (stream chunks + file chunks in strict FIFO order)
            for j in range(600):
                kind = "file" if j % 20 == 0 else "chunk"
                pc_ws.send_json({"type": "encrypted_message", "target_id": "apk_hf_1", "payload": {"seq": j, "kind": kind}})
            for j in range(600):
                msg = apk_ws.receive_json()
                self.assertEqual(msg["type"], "encrypted_message")
                self.assertEqual(msg["payload"]["seq"], j)
                self.assertEqual(msg["payload"]["kind"], "file" if j % 20 == 0 else "chunk")

            # Heartbeat still responds immediately after heavy encrypted traffic
            apk_ws.send_json({"type": "heartbeat", "timestamp": 123})
            self.assertEqual(apk_ws.receive_json()["type"], "heartbeat")
        finally:
            safe_close(apk_ctx)
            safe_close(pc_ctx)

    def test_02_apk_replacement_clears_active_session_and_busy_and_ignores_stale_disconnect(self) -> None:
        (pc_ctx, pc_ws, _, _), (old_apk_ctx, _old_apk_ws, apk_priv, apk_pub) = self._pair_and_connect("pc_rep_1", "apk_rep_1")
        try:
            self.assertEqual(self.app.state.manager.active_sessions.get("pc_rep_1"), "apk_rep_1")

            # New APK connection registers WITHOUT closing the old socket first
            new_apk_ctx, new_apk_ws, reg = auth_apk(self.client, "apk_rep_1", "APK Rep New", apk_priv, apk_pub)
            self.assertEqual(reg["status"], "authenticated")

            # New APK receives device_list with pc_rep_1 available (busy=False!)
            dev_list = new_apk_ws.receive_json()
            self.assertEqual(dev_list["type"], "device_list")
            pc_entry = [d for d in dev_list["devices"] if d["device_id"] == "pc_rep_1"][0]
            self.assertFalse(pc_entry["busy"])
            self.assertEqual(pc_entry["status"], "available")

            # Drain optional device_status notification from replaced_by_new_connection
            dev_status = new_apk_ws.receive_json()
            self.assertEqual(dev_status["type"], "device_status")
            self.assertFalse(dev_status["busy"])

            # PC receives disconnect notification for replaced_by_new_connection
            pc_disc = pc_ws.receive_json()
            self.assertEqual(pc_disc["type"], "disconnect")
            self.assertEqual(pc_disc["device_id"], "apk_rep_1")
            self.assertEqual(pc_disc["reason"], "replaced_by_new_connection")
            self.assertNotIn("pc_rep_1", self.app.state.manager.active_sessions)

            # New APK can immediately select and reconnect to pc_rep_1
            new_apk_ws.send_json({"type": "select_device", "pc_id": "pc_rep_1"})
            self.assertEqual(new_apk_ws.receive_json()["type"], "select_device")
            new_apk_ws.send_json({"type": "connect_request", "pc_id": "pc_rep_1"})
            self.assertEqual(pc_ws.receive_json()["type"], "connect_request")

            # Closing old_apk_ctx later (stale disconnect) must NOT remove new_apk_ctx from manager.apks
            safe_close(old_apk_ctx)
            self.assertIn("apk_rep_1", self.app.state.manager.apks)
            new_apk_ws.send_json({"type": "heartbeat", "timestamp": 999})
            self.assertEqual(new_apk_ws.receive_json()["type"], "heartbeat")
            safe_close(new_apk_ctx)
        finally:
            safe_close(old_apk_ctx)
            safe_close(pc_ctx)

    def test_03_category_rate_limit_encrypted_vs_heartbeat_and_multiple_sessions(self) -> None:
        # Lower encrypted limit to 50 for deterministic verification while heartbeat remains independent
        self.app.state.manager.config = RelayConfig(
            render_env="test",
            database_path=self.db_path,
            rate_limit_window_sec=10,
            rate_limit_max_msgs=10,
            rate_limit_encrypted_max_msgs=50,
            rate_limit_heartbeat_max_msgs=10,
            rate_limit_control_max_msgs=30,
            max_message_bytes=65536,
            render_auth_required=True,
        )
        (pc1_ctx, pc1_ws, _, _), (apk1_ctx, apk1_ws, _, _) = self._pair_and_connect("pc_m1", "apk_m1")
        (pc2_ctx, pc2_ws, _, _), (apk2_ctx, apk2_ws, _, _) = self._pair_and_connect("pc_m2", "apk_m2")
        try:
            # Simultaneous session 2 routes cleanly while session 1 hits encrypted rate limit
            for i in range(50):
                apk1_ws.send_json({"type": "encrypted_message", "target_id": "pc_m1", "payload": {"i": i}})
                self.assertEqual(pc1_ws.receive_json()["payload"]["i"], i)

            apk1_ws.send_json({"type": "encrypted_message", "target_id": "pc_m1", "payload": {"i": 50}})
            err = apk1_ws.receive_json()
            self.assertEqual(err["type"], "error")
            self.assertEqual(err["code"], "rate_limited")

            # Heartbeat on apk1 still works (separate budget) and session 2 is unaffected
            apk1_ws.send_json({"type": "heartbeat", "timestamp": 1})
            self.assertEqual(apk1_ws.receive_json()["type"], "heartbeat")

            apk2_ws.send_json({"type": "encrypted_message", "target_id": "pc_m2", "payload": {"s2": True}})
            self.assertTrue(pc2_ws.receive_json()["payload"]["s2"])
        finally:
            safe_close(apk1_ctx)
            safe_close(pc1_ctx)
            safe_close(apk2_ctx)
            safe_close(pc2_ctx)


class TestRelayPriorityQueues(unittest.IsolatedAsyncioTestCase):
    async def test_heartbeat_and_auth_bypass_encrypted_backlog(self) -> None:
        config = RelayConfig(database_path=":memory:", send_queue_maxsize=16, control_queue_maxsize=16)
        storage = SQLiteStorage(":memory:")
        storage.init()
        manager = RelayManager(config, storage)
        try:
            ws = FakeWebSocket(block_sends=True)
            ctx = ConnectionContext(
                websocket=ws,  # type: ignore[arg-type]
                auth_nonce="",
                connected_at=0,
                last_seen=0,
                send_queue=asyncio.Queue(maxsize=16),
                device_type="apk",
                device_id="apk_prio_1",
                authenticated=True,
            )
            ctx.sender_task = asyncio.create_task(manager.sender_worker(ctx))

            # Start first send and block it
            await manager.send_json(ctx, {"type": "encrypted_message", "sequence": 0})
            await asyncio.wait_for(ws.send_started.wait(), timeout=1.0)

            # Enqueue encrypted backlog + priority heartbeat/auth_challenge
            for i in range(1, 6):
                await manager.send_json(ctx, {"type": "encrypted_message", "sequence": i})
            await manager.send_json(ctx, {"type": "heartbeat", "server_time": 100})
            await manager.send_json(ctx, {"type": "auth_challenge", "nonce": "n"})

            # Unblock sending -> heartbeat & auth_challenge must be delivered BEFORE sequences 1..5
            ws.release_send.set()
            while len(ws.sent) < 8:
                await asyncio.sleep(0.01)

            types = [m["type"] for m in ws.sent]
            self.assertEqual(types[0], "encrypted_message")
            self.assertEqual(types[1:3], ["heartbeat", "auth_challenge"])
            self.assertEqual([m["sequence"] for m in ws.sent[3:]], [1, 2, 3, 4, 5])

            ctx.sender_task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await ctx.sender_task
        finally:
            storage.close()
