"""Automated V2 tests for HTTP API, WebSocket transport, pairing, auth, streaming, and port conflicts."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import socket
import time
import uuid
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from PIL import Image
from starlette.websockets import WebSocketDisconnect

from agent import Remote296Agent
from config import AgentConfig
from gateway.request_schema import PROTOCOL_NAME, PROTOCOL_VERSION
from server.comm_manager import PortInUseError
from server.http_server import create_http_app
from server.ws_server import create_ws_app


def _make_v2_agent(tmp_path: Path, enable_servers: bool = False, http_port: int = 29600, ws_port: int = 29601) -> Remote296Agent:
    storage_dir = tmp_path / "storage"
    cfg = AgentConfig(
        base_dir=tmp_path,
        storage_dir=storage_dir,
        logs_dir=storage_dir / "logs",
        task_logs_dir=storage_dir / "logs" / "tasks",
        database_dir=storage_dir / "database",
        database_path=storage_dir / "database" / "v2_test.db",
        captures_dir=storage_dir / "captures",
        pid_file=storage_dir / "agent.pid",
        stop_file=storage_dir / "agent.stop",
        heartbeat_file=storage_dir / "heartbeat.json",
        keystore_file=storage_dir / ".keystore",
        heartbeat_interval_sec=0.5,
        enable_network_servers=enable_servers,
        app_encryption_enabled=False,
        http_port=http_port,
        ws_port=ws_port,
    )
    agent = Remote296Agent(config=cfg, debug=False)
    agent.start(install_signal_handlers=False)
    return agent


def _pair_and_authenticate(http_client: TestClient) -> tuple[str, str, str, bytes]:
    init_resp = http_client.post("/api/v1/pairing/initiate")
    assert init_resp.status_code == 200
    code = init_resp.json()["pairing_code"]

    comp_resp = http_client.post(
        "/api/v1/pairing/complete",
        json={"device_id": "android-test-01", "device_name": "Pixel Test", "pairing_code": code},
    )
    assert comp_resp.status_code == 200
    comp_data = comp_resp.json()
    device_secret = comp_data["device_secret"]
    hmac_key = base64.b64decode(comp_data["hmac_key_base64"])

    auth_resp = http_client.post(
        "/api/v1/auth/session",
        json={"device_id": "android-test-01", "device_secret": device_secret},
    )
    assert auth_resp.status_code == 200
    auth_data = auth_resp.json()
    return auth_data["session_id"], auth_data["session_token"], device_secret, hmac_key


def test_http_health_pairing_auth_and_hmac(tmp_path: Path) -> None:
    agent = _make_v2_agent(tmp_path)
    try:
        client = TestClient(create_http_app(agent))

        # 1. Health endpoint
        h = client.get("/health")
        assert h.status_code == 200
        assert h.json()["protocol"] == PROTOCOL_NAME
        assert h.json()["version"] == PROTOCOL_VERSION

        # 2. Unauthorized request rejected
        unauth = client.post(
            "/api/v1/action",
            json={
                "protocol": PROTOCOL_NAME,
                "version": PROTOCOL_VERSION,
                "request_id": uuid.uuid4().hex,
                "session_id": None,
                "action": "agent.status",
                "payload": {},
            },
        )
        assert unauth.status_code == 401

        # 3. Bad pairing code rejected
        bad_pair = client.post(
            "/api/v1/pairing/complete",
            json={"device_id": "bad-dev", "device_name": "Bad", "pairing_code": "WRONGCODE"},
        )
        assert bad_pair.status_code == 401

        # 4. Pair & authenticate
        sess_id, token, _secret, hmac_key = _pair_and_authenticate(client)
        headers = {"Authorization": f"Bearer {token}"}

        # 5. Session status
        s_resp = client.get("/api/v1/session", headers=headers)
        assert s_resp.status_code == 200
        assert s_resp.json()["session_id"] == sess_id

        # 6. Action with HMAC integrity signature
        body_dict = {
            "protocol": PROTOCOL_NAME,
            "version": PROTOCOL_VERSION,
            "request_id": uuid.uuid4().hex,
            "session_id": sess_id,
            "action": "command.list_types",
            "payload": {},
        }
        raw_body = json.dumps(body_dict).encode("utf-8")
        ts = str(time.time())
        sig = hmac.new(hmac_key, ts.encode("utf-8") + b"." + raw_body, hashlib.sha256).hexdigest()

        act_resp = client.post(
            "/api/v1/action",
            content=raw_body,
            headers={
                **headers,
                "Content-Type": "application/json",
                "X-Request-Timestamp": ts,
                "X-Request-Signature": sig,
            },
        )
        assert act_resp.status_code == 200
        body = act_resp.json()
        assert body["ok"] is True
        assert "pytest" in body["data"]["categories"]

        # 7. Wrong protocol version rejected
        bad_ver = client.post(
            "/api/v1/action",
            headers=headers,
            json={
                "protocol": PROTOCOL_NAME,
                "version": "1.0",
                "request_id": uuid.uuid4().hex,
                "session_id": sess_id,
                "action": "agent.status",
                "payload": {},
            },
        )
        assert bad_ver.status_code == 200
        assert bad_ver.json()["ok"] is False
        assert bad_ver.json()["error"]["code"] == "RequestValidationError"

        # 8. Disconnect revokes session
        disc = client.post("/api/v1/auth/disconnect", headers=headers)
        assert disc.status_code == 200
        assert disc.json()["disconnected"] is True

        after_disc = client.get("/api/v1/session", headers=headers)
        assert after_disc.status_code == 401
    finally:
        agent.stop(reason="test_done")


def test_websocket_auth_actions_streaming_and_reconnect(tmp_path: Path) -> None:
    agent = _make_v2_agent(tmp_path)
    try:
        http_client = TestClient(create_http_app(agent))
        ws_client = TestClient(create_ws_app(agent))

        # 1. Invalid token rejected with 4001
        with pytest.raises(WebSocketDisconnect) as exc_info:
            with ws_client.websocket_connect("/ws?token=invalid-token"):
                pass
        assert exc_info.value.code == 4001

        # 2. Authenticate and connect
        sess_id, token, _secret, _hmac = _pair_and_authenticate(http_client)
        fake_img = Image.new("RGB", (64, 48), color=(30, 120, 200))

        with (
            patch("engines.desktop_capture.is_interactive_desktop_available", return_value=(True, "available")),
            patch("engines.desktop_capture.ImageGrab.grab", return_value=fake_img),
        ):
            with ws_client.websocket_connect(f"/ws?token={token}") as ws:
                # Receive initial heartbeat or send action
                req_id = uuid.uuid4().hex
                ws.send_text(
                    json.dumps(
                        {
                            "protocol": PROTOCOL_NAME,
                            "version": PROTOCOL_VERSION,
                            "request_id": req_id,
                            "session_id": sess_id,
                            "action": "desktop.stream_start",
                            "payload": {"fps": 5, "max_width": 640, "max_height": 480},
                        }
                    )
                )

                got_start_resp = False
                got_frame_event = False
                for _ in range(15):
                    msg = json.loads(ws.receive_text())
                    if msg.get("request_id") == req_id:
                        assert msg["ok"] is True
                        assert msg["data"]["streaming"] is True
                        got_start_resp = True
                    elif msg.get("type") == "event" and msg.get("event_type") == "screen.frame":
                        assert msg["data"]["sequence"] >= 1
                        assert msg["data"]["format"] == "JPEG"
                        assert len(msg["data"]["frame_base64"]) > 20
                        got_frame_event = True
                    if got_start_resp and got_frame_event:
                        break

                assert got_start_resp
                assert got_frame_event

                # Stop stream
                stop_id = uuid.uuid4().hex
                ws.send_text(
                    json.dumps(
                        {
                            "protocol": PROTOCOL_NAME,
                            "version": PROTOCOL_VERSION,
                            "request_id": stop_id,
                            "session_id": sess_id,
                            "action": "desktop.stream_stop",
                            "payload": {},
                        }
                    )
                )

        # 3. Old session token must be rejected after disconnect; fresh auth is required
        with pytest.raises(WebSocketDisconnect) as exc_old:
            with ws_client.websocket_connect(f"/ws?token={token}"):
                pass
        assert exc_old.value.code == 4001

        auth2 = http_client.post(
            "/api/v1/auth/session",
            json={"device_id": "android-test-01", "device_secret": _secret},
        )
        assert auth2.status_code == 200
        sess_id2 = auth2.json()["session_id"]
        token2 = auth2.json()["session_token"]

        with ws_client.websocket_connect(f"/ws?token={token2}") as ws2:
            req2 = uuid.uuid4().hex
            ws2.send_text(
                json.dumps(
                    {
                        "protocol": PROTOCOL_NAME,
                        "version": PROTOCOL_VERSION,
                        "request_id": req2,
                        "session_id": sess_id2,
                        "action": "security.health",
                        "payload": {},
                    }
                )
            )
            for _ in range(5):
                msg = json.loads(ws2.receive_text())
                if msg.get("request_id") == req2:
                    assert msg["ok"] is True
                    assert msg["data"]["status"] == "running"
                    break
            else:
                pytest.fail("Did not receive security.health response after reconnect")
    finally:
        agent.stop(reason="test_done")


def test_app_launch_and_close_confirmation(tmp_path: Path) -> None:
    agent = _make_v2_agent(tmp_path)
    try:
        # List & search registered apps
        apps = agent.apps.list_apps()
        ids = {a["app_id"] for a in apps}
        assert {"vscode", "edge", "notepad", "calculator"}.issubset(ids)
        note_matches = agent.apps.search_apps("note")
        assert any(a["app_id"] == "notepad" for a in note_matches)

        # Launch notepad (mocked Popen)
        with (
            patch.object(agent.apps, "_resolve_app_executable", return_value="C:\\Windows\\System32\\notepad.exe"),
            patch("engines.application_manager.subprocess.Popen") as mock_popen,
        ):
            mock_popen.return_value.pid = 7777
            resp = agent.adapter.handle_request(
                {
                    "protocol": PROTOCOL_NAME,
                    "version": PROTOCOL_VERSION,
                    "request_id": uuid.uuid4().hex,
                    "session_id": None,
                    "action": "app.launch",
                    "payload": {"app_id": "notepad"},
                },
                strict_protocol=True,
            )
            assert resp.ok
            assert resp.data["pid"] == 7777

        # Close window without confirmation must be denied
        c_fail = agent.adapter.handle_request(
            {
                "request_id": uuid.uuid4().hex,
                "action": "app.close",
                "payload": {"hwnd": 12345},
            }
        )
        assert not c_fail.ok
        assert c_fail.error["code"] == "PermissionDeniedError"
    finally:
        agent.stop(reason="test_done")


def test_port_conflict_raises_without_silent_switch(tmp_path: Path) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    occupied_port = sock.getsockname()[1]

    # Pick another free port for WS
    sock2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock2.bind(("127.0.0.1", 0))
    free_ws_port = sock2.getsockname()[1]
    sock2.close()

    try:
        with pytest.raises(PortInUseError):
            _make_v2_agent(tmp_path, enable_servers=True, http_port=occupied_port, ws_port=free_ws_port)
    finally:
        sock.close()


def test_real_uvicorn_http_server_start_and_stop(tmp_path: Path) -> None:
    import httpx

    s1 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s1.bind(("127.0.0.1", 0))
    http_port = s1.getsockname()[1]
    s1.close()

    s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s2.bind(("127.0.0.1", 0))
    ws_port = s2.getsockname()[1]
    s2.close()

    agent = _make_v2_agent(tmp_path, enable_servers=True, http_port=http_port, ws_port=ws_port)
    try:
        r = httpx.get(f"http://127.0.0.1:{http_port}/health", timeout=3.0)
        assert r.status_code == 200
        assert r.json()["status"] == "running"
    finally:
        agent.stop(reason="test_done")
