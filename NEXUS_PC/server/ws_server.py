"""FastAPI WebSocket server for NEXUS (default port 29601)."""

from __future__ import annotations

import asyncio
import json
import logging
import queue
import uuid
from typing import TYPE_CHECKING, Any

from fastapi import FastAPI, WebSocket, WebSocketDisconnect

from core.crypto_channel import CryptoChannelError
from core.event_bus import Event
from core.permissions import PermissionScope
from core.security import AuthenticationError, RateLimitExceededError
from gateway.request_schema import EventMessage, PROTOCOL_NAME, PROTOCOL_VERSION

if TYPE_CHECKING:
    from agent import Remote296Agent


def create_ws_app(agent: "Remote296Agent") -> FastAPI:
    """Build the FastAPI WebSocket application bound to an active Remote296Agent."""
    app = FastAPI(
        title="NEXUS WebSocket Server",
        version=PROTOCOL_VERSION,
        description="Real-time REMOTE296 v2.0 action, event, and screen-frame transport.",
    )
    logger = logging.getLogger("remote296.ws_server")

    @app.get("/health")
    def ws_health() -> dict[str, Any]:
        return {
            "protocol": PROTOCOL_NAME,
            "version": PROTOCOL_VERSION,
            "transport": "websocket",
            "status": "running",
        }

    @app.websocket("/ws")
    async def websocket_endpoint(websocket: WebSocket) -> None:
        token = websocket.query_params.get("token")
        if not token:
            auth_hdr = websocket.headers.get("authorization", "")
            if auth_hdr.lower().startswith("bearer "):
                token = auth_hdr.split(" ", 1)[1].strip()

        try:
            sess = agent.security.validate_session_token(token, check_rate_limit=False)
            if agent.config.app_encryption_enabled:
                agent.security.get_session_channel(sess["session_id"])
        except (AuthenticationError, CryptoChannelError) as exc:
            await websocket.close(code=4001, reason=str(exc))
            return

        await websocket.accept()
        sub_id = f"ws_{uuid.uuid4().hex[:10]}"
        frame_queue = agent.desktop_stream.register_subscriber(sub_id)
        event_queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=64)

        def _on_bus_event(ev: Event) -> None:
            mapped_type: str | None = None
            if ev.topic == "desktop.changed":
                mapped_type = "desktop.changed"
            elif ev.topic in ("task.started", "task.output_chunk"):
                mapped_type = "task.progress"
            elif ev.topic == "task.finished":
                mapped_type = "task.completed"
            elif ev.topic == "terminal.output":
                mapped_type = "terminal.output"
            elif ev.topic == "terminal.state_changed":
                mapped_type = "terminal.state_changed"
            elif ev.topic in ("video.config", "video.frame", "video.frame_chunk"):
                mapped_type = ev.topic
            elif ev.topic == "app.state_changed":
                mapped_type = "app.state_changed"
            elif ev.topic.startswith("security.") or ev.topic in ("agent.started", "agent.stopped"):
                mapped_type = "security.event"

            if mapped_type:
                msg = EventMessage(event_type=mapped_type, data=ev.payload).to_dict()
                if event_queue.full():
                    try:
                        event_queue.get_nowait()
                    except queue.Empty:
                        pass
                try:
                    event_queue.put_nowait(msg)
                except queue.Full:
                    pass

        agent.event_bus.subscribe("*", _on_bus_event)
        stop_flag = asyncio.Event()

        async def _send_event_obj(obj: dict[str, Any]) -> bool:
            if agent.config.app_encryption_enabled:
                try:
                    ch = agent.security.get_session_channel(sess["session_id"])
                    out = ch.encrypt_message(obj)
                except CryptoChannelError:
                    stop_flag.set()
                    return False
            else:
                out = obj
            await websocket.send_text(json.dumps(out))
            return True

        async def _sender_loop() -> None:
            last_hb = 0.0
            loop = asyncio.get_running_loop()
            while not stop_flag.is_set():
                sent_any = False

                # 1. Drain screen frames
                try:
                    frame_data = dict(frame_queue.get_nowait())
                    raw_bytes = frame_data.pop("_raw_bytes", None)
                    if raw_bytes is not None:
                        if not agent.config.app_encryption_enabled:
                            continue  # Never send unencrypted binary frames
                        try:
                            ch = agent.security.get_session_channel(sess["session_id"])
                            bin_frame = ch.encrypt_binary_frame("screen.frame", frame_data, raw_bytes)
                            await websocket.send_bytes(bin_frame)
                        except CryptoChannelError:
                            stop_flag.set()
                            break
                    else:
                        ev_msg = EventMessage(event_type="screen.frame", data=frame_data).to_dict()
                        if not await _send_event_obj(ev_msg):
                            break
                    sent_any = True
                except queue.Empty:
                    pass

                # 2. Drain internal events
                try:
                    ev_msg = event_queue.get_nowait()
                    if not await _send_event_obj(ev_msg):
                        break
                    sent_any = True
                except queue.Empty:
                    pass

                # 3. Periodic connection.heartbeat
                now = loop.time()
                if now - last_hb >= 5.0:
                    last_hb = now
                    hb = EventMessage(
                        event_type="connection.heartbeat",
                        data={
                            "session_id": sess["session_id"],
                            "active_tasks": agent.tasks.active_task_count(),
                            "input_enabled": agent.permissions.input_enabled,
                            "emergency_stop": agent.permissions.emergency_stop_active,
                        },
                    ).to_dict()
                    if not await _send_event_obj(hb):
                        break
                    sent_any = True

                if not sent_any:
                    await asyncio.sleep(0.03)

        async def _receiver_loop() -> None:
            while not stop_flag.is_set():
                ws_msg = await websocket.receive()
                if ws_msg.get("type") == "websocket.disconnect":
                    raise WebSocketDisconnect(code=ws_msg.get("code", 1000))

                try:
                    # Re-validate session token on every incoming message; category rate limits are checked per action
                    agent.security.validate_session_token(token, check_rate_limit=False)
                except AuthenticationError as exc:
                    err_resp = {
                        "protocol": PROTOCOL_NAME,
                        "version": PROTOCOL_VERSION,
                        "request_id": "unknown",
                        "ok": False,
                        "action": "auth.validate",
                        "data": None,
                        "error": {"code": type(exc).__name__, "message": str(exc)},
                    }
                    await websocket.send_text(json.dumps(err_resp))
                    await websocket.close(code=4001, reason=str(exc))
                    stop_flag.set()
                    return

                raw_bytes = ws_msg.get("bytes")
                if raw_bytes is not None:
                    if not agent.config.app_encryption_enabled:
                        await websocket.close(code=4002, reason="Unencrypted binary frames are prohibited.")
                        stop_flag.set()
                        return
                    try:
                        channel = agent.security.get_session_channel(sess["session_id"])
                        frame_type, meta, payload_bytes = channel.decrypt_binary_frame(raw_bytes)
                        if frame_type == "file.transfer_chunk":
                            req_id = str(meta.get("request_id") or f"bin-{uuid.uuid4().hex[:8]}")
                            resp_obj = {
                                "protocol": PROTOCOL_NAME,
                                "version": PROTOCOL_VERSION,
                                "request_id": req_id,
                                "ok": False,
                                "action": "file.transfer_chunk",
                                "data": None,
                                "error": {
                                    "code": "PermissionDeniedError",
                                    "message": "Remote file transfer operations are disabled.",
                                },
                            }
                            await websocket.send_text(json.dumps(channel.encrypt_message(resp_obj)))
                        else:
                            raise CryptoChannelError(f"Unsupported binary frame_type: {frame_type!r}")
                    except CryptoChannelError as exc:
                        agent.security.disconnect_and_lock(reason="invalid_crypto_message")
                        await websocket.close(code=4002, reason=str(exc))
                        stop_flag.set()
                        return
                    continue

                raw_text = ws_msg.get("text")
                if raw_text is None:
                    continue
                max_text_bytes = max(int(agent.config.render_max_message_bytes), 512 * 1024)
                if len(raw_text.encode("utf-8", errors="ignore")) > max_text_bytes:
                    await websocket.close(code=1009, reason="WebSocket text frame exceeds maximum allowed size.")
                    stop_flag.set()
                    return

                try:
                    raw_obj = json.loads(raw_text)
                except json.JSONDecodeError as exc:
                    err_resp = {
                        "protocol": PROTOCOL_NAME,
                        "version": PROTOCOL_VERSION,
                        "request_id": "unknown",
                        "ok": False,
                        "action": "unknown",
                        "data": None,
                        "error": {"code": "RequestValidationError", "message": f"Invalid JSON: {exc}"},
                    }
                    await websocket.send_text(json.dumps(err_resp))
                    continue

                if isinstance(raw_obj, dict) and "ciphertext_b64" in raw_obj:
                    try:
                        channel = agent.security.get_session_channel(sess["session_id"])
                        dec_obj = channel.decrypt_message(raw_obj)
                        if isinstance(dec_obj, dict):
                            if dec_obj.get("session_id") in (None, ""):
                                dec_obj["session_id"] = sess["session_id"]
                            try:
                                agent.security.check_session_rate_limit(
                                    sess["session_id"],
                                    action=str(dec_obj.get("action") or dec_obj.get("operation") or ""),
                                )
                            except RateLimitExceededError as exc:
                                err_resp = {
                                    "protocol": PROTOCOL_NAME,
                                    "version": PROTOCOL_VERSION,
                                    "request_id": str(dec_obj.get("request_id") or "unknown"),
                                    "ok": False,
                                    "action": str(dec_obj.get("action") or dec_obj.get("operation") or "unknown"),
                                    "data": None,
                                    "error": {"code": "RateLimitExceededError", "message": str(exc)},
                                }
                                await websocket.send_text(json.dumps(channel.encrypt_message(err_resp)))
                                continue
                        resp = await asyncio.to_thread(agent.adapter.handle_request, dec_obj, True)
                        enc_resp = channel.encrypt_message(resp.to_dict())
                        await websocket.send_text(json.dumps(enc_resp))
                    except CryptoChannelError as exc:
                        agent.security.disconnect_and_lock(reason="invalid_crypto_message")
                        await websocket.close(code=4002, reason=str(exc))
                        stop_flag.set()
                        return
                    continue

                if agent.config.app_encryption_enabled:
                    err_resp = {
                        "protocol": PROTOCOL_NAME,
                        "version": PROTOCOL_VERSION,
                        "request_id": raw_obj.get("request_id", "unknown") if isinstance(raw_obj, dict) else "unknown",
                        "ok": False,
                        "action": raw_obj.get("action", "unknown") if isinstance(raw_obj, dict) else "unknown",
                        "data": None,
                        "error": {
                            "code": "EncryptionRequiredError",
                            "message": "Plaintext WebSocket action frames are disabled when APP_ENCRYPTION_ENABLED=true.",
                        },
                    }
                    await websocket.send_text(json.dumps(err_resp))
                    continue

                if isinstance(raw_obj, dict) and raw_obj.get("session_id") in (None, ""):
                    raw_obj["session_id"] = sess["session_id"]

                resp = await asyncio.to_thread(agent.adapter.handle_request, raw_obj, True)
                await websocket.send_text(json.dumps(resp.to_dict()))

        sender_task = asyncio.create_task(_sender_loop())
        try:
            await _receiver_loop()
        except WebSocketDisconnect:
            logger.info("WebSocket client disconnected (session=%s)", sess["session_id"])
        except Exception as exc:
            logger.warning("WebSocket error (session=%s): %s", sess["session_id"], exc)
        finally:
            stop_flag.set()
            sender_task.cancel()
            try:
                await sender_task
            except (asyncio.CancelledError, Exception):
                pass
            agent.event_bus.unsubscribe("*", _on_bus_event)
            agent.desktop_stream.unregister_subscriber(sub_id)
            agent.security.disconnect_and_lock(reason="ws_disconnect")

    return app
