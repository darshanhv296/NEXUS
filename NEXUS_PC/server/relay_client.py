"""Outbound Render Relay WebSocket client and authentication/pairing bridge for NEXUS.

Connects outbound to the Render relay (wss:// in production), enforces a strict
12-state connection machine with generation-fenced callbacks, bridges Render pairing
and connect_request approvals to the PC's SecurityManager, prioritizes control/input
over screen frames, chunks oversized frames within Render's 65,536-byte limit,
and routes opaque SessionCryptoChannel-encrypted envelopes without ever exposing
PC passwords, rotating credentials, or AES session keys to Render.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import math
import queue
import random
import socket
import threading
import time
import uuid
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Any, Callable

import websockets
from cryptography.hazmat.primitives.asymmetric import ed25519

from config import AgentConfig
from core.audit import AuditLogger
from core.crypto_channel import CryptoChannelError
from core.event_bus import Event
from core.manual_auth import ManualAuthError
from core.priority_queue import (
    MouseMoveCoalescer,
    PRIORITY_CONTROL_RESPONSE,
    PRIORITY_EMERGENCY,
    PRIORITY_SCREEN_FRAME,
    PRIORITY_TELEMETRY,
    PRIORITY_TERMINAL_OUTPUT,
    PriorityOutboundQueue,
)
from core.rotating_auth import RotatingCredentialError
from core.security import (
    AuthenticationError,
    ControllerBusyError,
    RateLimitExceededError,
    RemoteDisabledError,
)
from gateway.request_schema import EventMessage, PROTOCOL_NAME, PROTOCOL_VERSION

if TYPE_CHECKING:
    from agent import Remote296Agent


class RelayState(str, Enum):
    STOPPED = "STOPPED"
    STARTING = "STARTING"
    RELAY_CONNECTING = "RELAY_CONNECTING"
    RELAY_CONNECTED = "RELAY_CONNECTED"
    REGISTERING = "REGISTERING"
    REGISTERED = "REGISTERED"
    WAITING_FOR_DEVICE = "WAITING_FOR_DEVICE"
    PAIRING_REQUIRED = "PAIRING_REQUIRED"
    AUTHENTICATION_REQUIRED = "AUTHENTICATION_REQUIRED"
    SESSION_ACTIVE = "SESSION_ACTIVE"
    DISCONNECTED = "DISCONNECTED"
    ERROR = "ERROR"


class RelayDisabledError(RuntimeError):
    """Raised when Render relay operations are invoked while disabled or unconfigured."""


@dataclass(frozen=True)
class RelayEnvelope:
    """Opaque routing-only envelope visible to the Render relay."""

    source_device_id: str
    target_device_id: str
    session_id: str
    opaque_payload_b64: str
    timestamp: str


@dataclass
class PendingRelayPairing:
    """Pending Render pairing awaiting explicit PC-side authorization."""

    apk_id: str
    apk_name: str
    apk_public_key: str
    received_at: float


PENDING_CONNECT_TTL_SEC = 120.0
CONNECT_DEDUP_REQ_TTL_SEC = 120.0
CONNECT_DEDUP_NONCE_TTL_SEC = 120.0
CONNECT_DEDUP_HASH_TTL_SEC = 10.0
CONNECT_DEDUP_MAX_ENTRIES = 128


class PendingConnectExpiredError(LookupError):
    """Raised when a pending connect_request has expired past its TTL."""


class PendingConnectValidationError(ValueError):
    """Raised when approval/rejection parameters do not match the pending request."""


@dataclass
class PendingRelayConnect:
    """Pending Render connect_request awaiting PC-side approval."""

    apk_id: str
    apk_name: str
    apk_public_key: str
    payload: Any
    received_at: float
    expires_at: float
    pc_id: str | None = None
    request_id: str | None = None


def _validate_ed25519_pub_b64(pub_b64: str) -> None:
    raw = base64.b64decode(pub_b64, validate=True)
    if len(raw) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes.")
    ed25519.Ed25519PublicKey.from_public_bytes(raw)


class RenderRelayClient:
    """Singleton-per-agent outbound Render relay client with priority & crypto bridge."""

    def __init__(
        self,
        config: AgentConfig,
        audit: AuditLogger,
        agent: "Remote296Agent | None" = None,
        connect_approval_handler: Callable[[str, str, str, Any], bool] | None = None,
    ) -> None:
        self._config = config
        self._audit = audit
        self._agent = agent
        self._connect_approval_handler = connect_approval_handler
        self._logger = logging.getLogger("remote296.relay_client")

        self._lock = threading.RLock()
        self._state: RelayState = RelayState.STOPPED
        self._connected = False
        self._authenticated = False
        self._running = False
        self._conn_generation = 0
        self._registered_in_gen: set[int] = set()
        self._last_error: str | None = None
        self._last_heartbeat_at: float | None = None
        self._heartbeat_interval: float = 20.0
        self._heartbeat_timeout: float = 60.0

        self._active_apk_id: str | None = None
        self._active_relay_session_id: str | None = None
        self._pending_pairings: dict[str, PendingRelayPairing] = {}
        self._pending_connects: dict[str, PendingRelayConnect] = {}
        self._expired_connects: dict[str, tuple[str | None, float]] = {}
        self._recent_connect_dedup: dict[tuple[str, str, str], float] = {}
        self._latest_pairing_challenge: dict[str, Any] | None = None
        self._reconnect_count: int = 0
        self._active_conn_record_id: str | None = None
        self._active_conn_started_mono: float = 0.0

        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop_event = threading.Event()
        self._outbound_queue = PriorityOutboundQueue(
            maxsize=int(getattr(config, "outbound_queue_maxsize", 512)),
            max_screen_frames=int(getattr(config, "outbound_max_screen_frames", 12)),
        )
        self._ws_notify_event: asyncio.Event | None = None
        self._event_subscribed = False
        self._stream_sub_id = "relay-stream-sub"
        self._stream_queue: queue.Queue[dict[str, Any]] | None = None

        self._move_coalescer = MouseMoveCoalescer(self._exec_coalesced_move)

    def bind_agent(self, agent: "Remote296Agent") -> None:
        self._agent = agent
        if hasattr(agent, "video_stream") and hasattr(agent.video_stream, "set_backpressure_fn"):
            agent.video_stream.set_backpressure_fn(self._outbound_queue.screen_frame_count)

    def _exec_coalesced_move(self, params: dict[str, Any]) -> Any:
        assert self._agent is not None
        if "dx" in params and "dy" in params:
            return self._agent.mouse.move_relative(
                dx=int(params["dx"]),
                dy=int(params["dy"]),
                expected_hwnd=params.get("expected_hwnd"),
            )
        return self._agent.mouse.move(
            x=params.get("x"),
            y=params.get("y"),
            expected_hwnd=params.get("expected_hwnd"),
            norm_x=params.get("norm_x"),
            norm_y=params.get("norm_y"),
            screen_id=params.get("screen_id", 0),
        )

    @property
    def state(self) -> RelayState:
        with self._lock:
            return self._state

    def _set_state(self, new_state: RelayState) -> None:
        with self._lock:
            if self._state != new_state:
                self._state = new_state

    @property
    def is_configured(self) -> bool:
        active = self._config.render_enabled or self._config.connection_mode == "render"
        return bool(active and self._config.render_server_url.strip())

    @property
    def is_connected(self) -> bool:
        with self._lock:
            return self._connected

    @property
    def is_authenticated(self) -> bool:
        with self._lock:
            return self._authenticated

    @property
    def active_apk_id(self) -> str | None:
        with self._lock:
            return self._active_apk_id

    @property
    def connection_generation(self) -> int:
        with self._lock:
            return self._conn_generation

    def get_status(self) -> dict[str, Any]:
        expired = self._purge_expired_connects()
        self._notify_expired_connects(expired)
        with self._lock:
            paired_count = (
                sum(1 for d in self._agent.security.list_paired_devices() if not d.get("is_revoked"))
                if self._agent
                else 0
            )
            return {
                "state": self._state.value,
                "configured": self.is_configured,
                "server_url": self._config.render_server_url or None,
                "device_id": self._agent.security.pc_device_id if self._agent else (self._config.render_device_id or None),
                "connected": self._connected,
                "authenticated": self._authenticated,
                "discoverable": bool(self._connected and self._authenticated),
                "active_apk_id": self._active_apk_id,
                "active_session_id": self._active_relay_session_id,
                "paired_devices_count": paired_count,
                "pending_pairings": list(self._pending_pairings.keys()),
                "pending_connects": list(self._pending_connects.keys()),
                "last_heartbeat_at": self._last_heartbeat_at,
                "last_error": self._last_error,
                "connection_generation": self._conn_generation,
                "coalesced_moves": self._move_coalescer.coalesced_count,
            }

    def start(self) -> dict[str, Any]:
        """Start the single background outbound Render WebSocket worker if configured."""
        if not self.is_configured:
            with self._lock:
                self._connected = False
                self._authenticated = False
                self._state = RelayState.STOPPED
            return {"started": False, "reason": "render_disabled_or_unconfigured"}

        url = self._config.render_server_url.strip()
        if self._config.env == "production" and not url.startswith("wss://"):
            self._set_state(RelayState.ERROR)
            raise RelayDisabledError("Production Render relay connections must use wss://.")

        with self._lock:
            if self._running and self._thread and self._thread.is_alive():
                return {"started": True, "already_running": True}
            self._running = True
            self._stop_event.clear()
            self._set_state(RelayState.STARTING)
            if self._agent is not None and not self._event_subscribed:
                self._agent.event_bus.subscribe("*", self._on_bus_event)
                self._event_subscribed = True
                self._stream_queue = self._agent.desktop_stream.register_subscriber(
                    self._stream_sub_id,
                    on_frame=self._wake_sender,
                )
            self._thread = threading.Thread(
                target=self._run_worker_thread,
                name="RenderRelayWorker",
                daemon=True,
            )
            self._thread.start()
        return {"started": True, "server_url": url}

    def connect(self) -> dict[str, Any]:
        """Backward-compatible entry point to start the relay connection."""
        res = self.start()
        if not res.get("started"):
            return {"connected": False, "reason": res.get("reason", "not_configured")}
        return {"connected": self.is_connected, "started": True}

    def stop(self, timeout: float = 5.0) -> dict[str, Any]:
        """Gracefully stop the outbound Render relay client, closing sockets and cleaning state."""
        with self._lock:
            self._running = False
            self._stop_event.set()
            self._conn_generation += 1  # Invalidate any in-flight callbacks
            loop = self._loop
            ev = self._ws_notify_event
            thread = self._thread

        if loop is not None and ev is not None and not loop.is_closed():
            try:
                loop.call_soon_threadsafe(ev.set)
            except RuntimeError:
                pass

        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=timeout)

        if self._agent is not None:
            if self._event_subscribed:
                self._agent.event_bus.unsubscribe("*", self._on_bus_event)
                self._event_subscribed = False
            self._agent.desktop_stream.unregister_subscriber(self._stream_sub_id)
            self._stream_queue = None

        self._outbound_queue.clear()
        self._move_coalescer.clear()
        with self._lock:
            self._connected = False
            self._authenticated = False
            self._active_apk_id = None
            self._active_relay_session_id = None
            self._pending_pairings.clear()
            self._pending_connects.clear()
            self._latest_pairing_challenge = None
            self._state = RelayState.STOPPED
        return {"connected": False, "state": RelayState.STOPPED.value}

    def disconnect(self) -> dict[str, Any]:
        return self.stop()

    def _wake_sender(self) -> None:
        loop = self._loop
        ev = self._ws_notify_event
        if loop is not None and ev is not None and not loop.is_closed():
            try:
                loop.call_soon_threadsafe(ev.set)
            except RuntimeError:
                pass

    def _estimate_encrypted_relay_size(self, plaintext_obj: dict[str, Any]) -> int:
        pt_len = len(json.dumps(plaintext_obj, separators=(",", ":")).encode("utf-8"))
        ct_b64_len = ((pt_len + 16 + 2) // 3) * 4
        return ct_b64_len + 600

    def _enqueue_session_encrypted_group(
        self,
        session_id: str,
        target_apk_id: str,
        plaintext_objs: list[dict[str, Any]],
        priority: int = PRIORITY_CONTROL_RESPONSE,
        expected_generation: int | None = None,
        extra_fields: dict[str, Any] | None = None,
    ) -> bool:
        """Atomically enqueue a contiguous list of plaintext payloads for ordered wire encryption."""
        if not plaintext_objs:
            return True
        with self._lock:
            if expected_generation is not None and expected_generation != self._conn_generation:
                return False
        items: list[dict[str, Any]] = []
        for obj in plaintext_objs:
            est_len = self._estimate_encrypted_relay_size(obj)
            if est_len > self._config.render_max_message_bytes:
                raise ValueError(
                    f"Estimated outbound encrypted message (~{est_len} bytes) exceeds render_max_message_bytes "
                    f"({self._config.render_max_message_bytes})."
                )
            item: dict[str, Any] = {
                "_encrypt_session_id": session_id,
                "_target_apk_id": target_apk_id,
                "_plaintext": obj,
            }
            if extra_fields:
                item.update(extra_fields)
            items.append(item)
        added = self._outbound_queue.put_group_nowait(items, priority=priority)
        if added:
            self._wake_sender()
        return added

    def _enqueue_session_encrypted(
        self,
        session_id: str,
        target_apk_id: str,
        plaintext_obj: dict[str, Any],
        priority: int = PRIORITY_CONTROL_RESPONSE,
        expected_generation: int | None = None,
        extra_fields: dict[str, Any] | None = None,
    ) -> bool:
        """Enqueue a plaintext payload to be encrypted in strict wire order at send time."""
        return self._enqueue_session_encrypted_group(
            session_id=session_id,
            target_apk_id=target_apk_id,
            plaintext_objs=[plaintext_obj],
            priority=priority,
            expected_generation=expected_generation,
            extra_fields=extra_fields,
        )

    def _purge_stale_session_outbound(
        self,
        apk_id: str | None = None,
        session_id: str | None = None,
        drain_stream: bool = False,
    ) -> int:
        """Purge queued encrypted messages belonging to a disconnected session/APK."""
        with self._lock:
            active_sid = self._active_relay_session_id
            active_apk = self._active_apk_id

        def _is_stale(item: dict[str, Any]) -> bool:
            item_sid = item.get("_encrypt_session_id")
            item_apk = item.get("_target_apk_id")
            if item_sid is None and item.get("type") == "encrypted_message":
                payload = item.get("payload")
                if isinstance(payload, dict):
                    item_sid = payload.get("session_id")
                item_apk = item.get("target_id")
            if item_sid is None and item_apk is None:
                # Never purge registration, heartbeat, device_status, or pairing/connect control frames
                return False
            if active_sid is not None and item_sid == active_sid:
                return False
            if session_id is not None and item_sid == session_id:
                return True
            if apk_id is not None and item_apk == apk_id and item_apk != active_apk:
                return True
            return False

        removed = self._outbound_queue.remove_where(_is_stale)
        if drain_stream and self._stream_queue is not None:
            while True:
                try:
                    self._stream_queue.get_nowait()
                except queue.Empty:
                    break
        return removed

    def _enqueue_outbound(
        self,
        msg: dict[str, Any],
        priority: int = PRIORITY_CONTROL_RESPONSE,
        expected_generation: int | None = None,
        skip_size_check: bool = False,
    ) -> bool:
        with self._lock:
            if expected_generation is not None and expected_generation != self._conn_generation:
                return False
        if not skip_size_check:
            raw = json.dumps(msg, separators=(",", ":"))
            raw_len = len(raw.encode("utf-8"))
            if raw_len > self._config.render_max_message_bytes:
                raise ValueError(
                    f"Outbound relay message ({raw_len} bytes) exceeds render_max_message_bytes "
                    f"({self._config.render_max_message_bytes})."
                )
        added = self._outbound_queue.put_nowait(msg, priority=priority)
        if added:
            self._wake_sender()
        return added

    def send_opaque_envelope(self, envelope: RelayEnvelope) -> None:
        """Queue an opaque encrypted_message for delivery via Render."""
        if not self.is_configured or not self.is_connected:
            raise RelayDisabledError("Render relay is disabled or not connected.")
        self._enqueue_outbound(
            {
                "type": "encrypted_message",
                "target_id": envelope.target_device_id,
                "payload": {
                    "session_id": envelope.session_id,
                    "opaque_payload_b64": envelope.opaque_payload_b64,
                    "timestamp": envelope.timestamp,
                },
            },
            priority=PRIORITY_CONTROL_RESPONSE,
        )

    def _on_bus_event(self, ev: Event) -> None:
        """Forward relevant internal EventBus events to the active encrypted relay session."""
        if self._agent is None:
            return
        with self._lock:
            apk_id = self._active_apk_id
            sid = self._active_relay_session_id
            gen = self._conn_generation
            st = self._state
        if st != RelayState.SESSION_ACTIVE or not apk_id or not sid:
            return

        # Scope task events to matching session_id when recorded
        ev_sid = ev.payload.get("session_id")
        if ev_sid is not None and ev_sid != sid:
            return

        mapped_type: str | None = None
        priority = PRIORITY_TERMINAL_OUTPUT
        if ev.topic in ("task.started", "task.output_chunk"):
            mapped_type = "task.progress"
        elif ev.topic == "task.finished":
            mapped_type = "task.completed"
        elif ev.topic == "terminal.output":
            mapped_type = "terminal.output"
        elif ev.topic == "terminal.state_changed":
            mapped_type = "terminal.state_changed"
            priority = PRIORITY_CONTROL_RESPONSE
        elif ev.topic == "desktop.changed":
            mapped_type = "desktop.changed"
            priority = PRIORITY_TELEMETRY
        elif ev.topic == "app.state_changed":
            mapped_type = "app.state_changed"
            priority = PRIORITY_TELEMETRY
        elif ev.topic == "video.config":
            mapped_type = "video.config"
            priority = PRIORITY_CONTROL_RESPONSE
        elif ev.topic == "video.frame":
            mapped_type = "video.frame"
            is_kf = bool(ev.payload.get("is_keyframe"))
            # Keyframes take terminal/non-droppable priority (above P-frames) without delaying interactive input/auth
            priority = PRIORITY_TERMINAL_OUTPUT if is_kf else PRIORITY_SCREEN_FRAME
        elif ev.topic.startswith("security."):
            mapped_type = "security.event"
            priority = PRIORITY_TELEMETRY

        if not mapped_type:
            return

        try:
            self._agent.security.get_session_channel(sid)
            ev_msg = EventMessage(event_type=mapped_type, data=dict(ev.payload)).to_dict()
            if mapped_type == "video.frame" and self._estimate_encrypted_relay_size(ev_msg) > self._config.render_max_message_bytes:
                raw_nal = base64.b64decode(str(ev.payload.get("nal_b64") or ""))
                frame_id = str(ev.payload.get("frame_id") or f"vfrm_{int(time.time() * 1000)}")
                frame_sha = hashlib.sha256(raw_nal).hexdigest()
                max_raw_chunk = max(3072, (min(28000, int(self._config.render_max_message_bytes * 0.45)) // 4) * 3)
                total_chunks = max(1, math.ceil(len(raw_nal) / max_raw_chunk))
                chunk_events: list[dict[str, Any]] = []
                for idx in range(total_chunks):
                    part = raw_nal[idx * max_raw_chunk : (idx + 1) * max_raw_chunk]
                    chunk_events.append(
                        EventMessage(
                            event_type="video.frame_chunk",
                            data={
                                **{k: v for k, v in ev.payload.items() if k != "nal_b64"},
                                "frame_id": frame_id,
                                "total_bytes": len(raw_nal),
                                "frame_sha256": frame_sha,
                                "chunk_index": idx,
                                "total_chunks": total_chunks,
                                "chunk_b64": base64.b64encode(part).decode("ascii"),
                            },
                        ).to_dict()
                    )
                before_drops = self._outbound_queue.dropped_screen_frames
                ok = self._enqueue_session_encrypted_group(
                    session_id=sid,
                    target_apk_id=apk_id,
                    plaintext_objs=chunk_events,
                    priority=priority,
                    expected_generation=gen,
                    extra_fields={"_screen_frame_id": frame_id} if priority == PRIORITY_SCREEN_FRAME else None,
                )
                after_drops = self._outbound_queue.dropped_screen_frames
                if (not ok or after_drops > before_drops) and hasattr(self._agent, "video_stream"):
                    self._agent.video_stream.report_drop(
                        reason="outbound_evicted",
                        trigger_recovery=(priority == PRIORITY_SCREEN_FRAME),
                    )
                return
            before_drops = self._outbound_queue.dropped_screen_frames
            ok = self._enqueue_session_encrypted(
                session_id=sid,
                target_apk_id=apk_id,
                plaintext_obj=ev_msg,
                priority=priority,
                expected_generation=gen,
                extra_fields={"_screen_frame_id": str(ev.payload.get("frame_id") or "")} if priority == PRIORITY_SCREEN_FRAME else None,
            )
            after_drops = self._outbound_queue.dropped_screen_frames
            if (not ok or after_drops > before_drops) and mapped_type == "video.frame" and hasattr(self._agent, "video_stream"):
                self._agent.video_stream.report_drop(
                    reason="outbound_evicted",
                    trigger_recovery=(priority == PRIORITY_SCREEN_FRAME),
                )
        except Exception as exc:
            if mapped_type == "video.frame" and hasattr(self._agent, "video_stream"):
                self._agent.video_stream.report_drop(reason="dispatch_error", trigger_recovery=False)
            self._logger.debug("Relay event dispatch skipped for %s: %s", mapped_type, exc)

    def _pump_stream_frame_to_relay(self, frame_msg: dict[str, Any]) -> None:
        """Forward a DesktopStreamManager frame cleanly inside Render's 64 KB limit."""
        if self._agent is None:
            return
        with self._lock:
            apk_id = self._active_apk_id
            sid = self._active_relay_session_id
            gen = self._conn_generation
            st = self._state
        if st != RelayState.SESSION_ACTIVE or not apk_id or not sid:
            return

        clean = dict(frame_msg)
        raw_bytes = clean.pop("_raw_bytes", None)
        if "frame_base64" not in clean and isinstance(raw_bytes, (bytes, bytearray)):
            clean["frame_base64"] = base64.b64encode(raw_bytes).decode("ascii")
        if not str(clean.get("frame_base64") or "").strip():
            return

        try:
            self._agent.security.get_session_channel(sid)
            ev_dict = EventMessage(event_type="screen.frame", data=clean).to_dict()
            frame_id = str(clean.get("frame_id") or f"frm_{int(time.time() * 1000)}")
            if self._estimate_encrypted_relay_size(ev_dict) <= self._config.render_max_message_bytes:
                enqueued = self._enqueue_session_encrypted(
                    session_id=sid,
                    target_apk_id=apk_id,
                    plaintext_obj=ev_dict,
                    priority=PRIORITY_SCREEN_FRAME,
                    expected_generation=gen,
                    extra_fields={"_screen_frame_id": frame_id},
                )
                if not enqueued:
                    self._agent.desktop_stream.report_backpressure(True)
            else:
                b64_data = str(clean.get("frame_base64") or "")
                meta = {
                    "frame_id": frame_id,
                    "screen_id": clean.get("screen_id", 0),
                    "hwnd": clean.get("hwnd"),
                    "stream_mode": clean.get("stream_mode", "window" if clean.get("hwnd") is not None else "desktop"),
                    "sequence": clean.get("sequence", 0),
                    "timestamp": clean.get("timestamp", ""),
                    "width": clean.get("width", 0),
                    "height": clean.get("height", 0),
                    "source_width": clean.get("source_width", 0),
                    "source_height": clean.get("source_height", 0),
                    "format": clean.get("format", "JPEG"),
                    "bytes": clean.get("bytes", 0),
                }
                for key in ("window_left", "window_top", "window_width", "window_height"):
                    if clean.get(key) is not None:
                        meta[key] = clean.get(key)
                self._enqueue_chunked_screen(
                    session_id=sid,
                    apk_id=apk_id,
                    b64_data=b64_data,
                    meta=meta,
                    priority=PRIORITY_SCREEN_FRAME,
                    gen=gen,
                )
        except Exception as exc:
            self._logger.debug("Stream frame pump skipped: %s", exc)

    def _enqueue_chunked_screen(
        self,
        session_id: str,
        apk_id: str,
        b64_data: str,
        meta: dict[str, Any],
        priority: int,
        gen: int,
    ) -> dict[str, Any]:
        """Split an oversized base64 screenshot into ordered, AES-GCM authenticated screen.frame_chunk events."""
        if not b64_data:
            raise ValueError("Cannot chunk empty screen frame.")
        raw_bytes = base64.b64decode(b64_data)
        frame_sha = hashlib.sha256(raw_bytes).hexdigest()
        max_b64_chunk = max(4096, min(28000, int(self._config.render_max_message_bytes * 0.45)))
        max_raw_chunk = max(3072, (max_b64_chunk // 4) * 3)
        total_chunks = max(1, math.ceil(len(raw_bytes) / max_raw_chunk))
        frame_id = str(meta.get("frame_id") or f"frm_{int(time.time() * 1000)}")

        chunk_evs: list[dict[str, Any]] = []
        for idx in range(total_chunks):
            raw_part = raw_bytes[idx * max_raw_chunk : (idx + 1) * max_raw_chunk]
            part_b64 = base64.b64encode(raw_part).decode("ascii")
            chunk_payload = {
                **meta,
                "frame_id": frame_id,
                "total_bytes": len(raw_bytes),
                "frame_sha256": frame_sha,
                "chunk_index": idx,
                "total_chunks": total_chunks,
                "chunk_sha256": hashlib.sha256(raw_part).hexdigest(),
                "chunk_b64": part_b64,
            }
            chunk_evs.append(EventMessage(event_type="screen.frame_chunk", data=chunk_payload).to_dict())
        extra = {"_screen_frame_id": frame_id} if priority == PRIORITY_SCREEN_FRAME else None
        if len(chunk_evs) == 1:
            self._enqueue_session_encrypted(
                session_id=session_id,
                target_apk_id=apk_id,
                plaintext_obj=chunk_evs[0],
                priority=priority,
                expected_generation=gen,
                extra_fields=extra,
            )
        else:
            self._enqueue_session_encrypted_group(
                session_id=session_id,
                target_apk_id=apk_id,
                plaintext_objs=chunk_evs,
                priority=priority,
                expected_generation=gen,
                extra_fields=extra,
            )

        return {
            "chunked": True,
            "frame_id": frame_id,
            "total_chunks": total_chunks,
            "sha256": frame_sha,
            "bytes": len(raw_bytes),
            "width": meta.get("width"),
            "height": meta.get("height"),
            "source_width": meta.get("source_width"),
            "source_height": meta.get("source_height"),
            "format": meta.get("format"),
        }

    def publish_device_status(self, remote_enabled: bool | None = None, busy: bool | None = None) -> None:
        if not self.is_authenticated:
            return
        msg: dict[str, Any] = {"type": "device_status"}
        if remote_enabled is not None:
            msg["remote_enabled"] = bool(remote_enabled)
        if busy is not None:
            msg["busy"] = bool(busy)
        try:
            self._enqueue_outbound(msg, priority=PRIORITY_TELEMETRY)
        except Exception:
            pass

    def request_pairing(self, ttl_seconds: int = 120) -> None:
        if not self.is_authenticated:
            raise RelayDisabledError("Render relay is not authenticated.")
        self._enqueue_outbound({"type": "pairing_request", "ttl_seconds": int(ttl_seconds)}, priority=PRIORITY_CONTROL_RESPONSE)

    def get_latest_pairing_challenge(self) -> dict[str, Any] | None:
        with self._lock:
            return dict(self._latest_pairing_challenge) if self._latest_pairing_challenge else None

    def approve_pairing(self, apk_id: str) -> dict[str, Any]:
        """PC-side explicit authorization of a Render-reported pairing."""
        if self._agent is None:
            raise RuntimeError("Relay client is not bound to an agent.")
        with self._lock:
            pending = self._pending_pairings.pop(apk_id, None)
        if pending is None:
            raise LookupError(f"No pending relay pairing for apk_id={apk_id!r}.")
        res = self._agent.security.register_relay_pairing(
            device_id=pending.apk_id,
            device_name=pending.apk_name,
            ed25519_public_key_b64=pending.apk_public_key,
        )
        with self._lock:
            if not self._pending_pairings and self._state == RelayState.PAIRING_REQUIRED and self._authenticated:
                self._state = RelayState.WAITING_FOR_DEVICE
        return res

    def reject_pairing(self, apk_id: str) -> dict[str, Any]:
        """Reject a pending Render pairing and notify Render to unpair."""
        with self._lock:
            self._pending_pairings.pop(apk_id, None)
            if not self._pending_pairings and self._state == RelayState.PAIRING_REQUIRED and self._authenticated:
                self._state = RelayState.WAITING_FOR_DEVICE
        if self.is_authenticated:
            self._enqueue_outbound({"type": "unpair_device", "apk_id": apk_id}, priority=PRIORITY_CONTROL_RESPONSE)
        self._audit.record("relay.pairing_rejected", "denied", {"apk_id": apk_id})
        return {"rejected": True, "apk_id": apk_id}

    def revoke_apk(self, apk_id: str) -> bool:
        """Revoke an APK locally and propagate revocation to Render."""
        revoked = self._agent.security.revoke_device(apk_id) if self._agent else False
        with self._lock:
            self._pending_pairings.pop(apk_id, None)
            self._pending_connects.pop(apk_id, None)
            if self._active_apk_id == apk_id:
                self._active_apk_id = None
                self._active_relay_session_id = None
                if self._authenticated:
                    self._state = RelayState.WAITING_FOR_DEVICE
        if self.is_authenticated:
            try:
                self._enqueue_outbound({"type": "revoke_device", "device_id": apk_id}, priority=PRIORITY_EMERGENCY)
            except Exception:
                pass
        return revoked

    def _purge_expired_dedup_locked(self, now: float) -> None:
        for key, exp in list(self._recent_connect_dedup.items()):
            if now >= exp:
                self._recent_connect_dedup.pop(key, None)
        if len(self._recent_connect_dedup) > CONNECT_DEDUP_MAX_ENTRIES:
            overflow = len(self._recent_connect_dedup) - CONNECT_DEDUP_MAX_ENTRIES
            oldest = sorted(self._recent_connect_dedup.items(), key=lambda kv: kv[1])[:overflow]
            for key, _ in oldest:
                self._recent_connect_dedup.pop(key, None)

    @staticmethod
    def _build_connect_dedup_identity(
        apk_id: str,
        pc_id: str,
        apk_pub: str,
        request_id: str | None,
        payload: Any,
    ) -> tuple[str, float]:
        if request_id:
            return f"req:{request_id}", CONNECT_DEDUP_REQ_TTL_SEC
        if isinstance(payload, dict) and isinstance(payload.get("client_nonce"), str) and payload["client_nonce"].strip():
            return f"nonce:{payload['client_nonce'].strip()}", CONNECT_DEDUP_NONCE_TTL_SEC
        canonical_payload = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
        digest = hashlib.sha256(f"{apk_id}|{pc_id}|{apk_pub}|{canonical_payload}".encode("utf-8")).hexdigest()[:24]
        return f"hash:{digest}", CONNECT_DEDUP_HASH_TTL_SEC

    def _check_and_record_connect_dedup(
        self,
        apk_id: str,
        pc_id: str,
        apk_pub: str,
        request_id: str | None,
        payload: Any,
        now: float | None = None,
    ) -> bool:
        """Return True if duplicate within TTL; otherwise record key and return False."""
        ts = time.monotonic() if now is None else now
        ident, ttl = self._build_connect_dedup_identity(apk_id, pc_id, apk_pub, request_id, payload)
        key = (apk_id, pc_id, ident)
        with self._lock:
            self._purge_expired_dedup_locked(ts)
            exp = self._recent_connect_dedup.get(key)
            if exp is not None and ts < exp:
                return True
            if len(self._recent_connect_dedup) >= CONNECT_DEDUP_MAX_ENTRIES:
                oldest_key = min(self._recent_connect_dedup.items(), key=lambda kv: kv[1])[0]
                self._recent_connect_dedup.pop(oldest_key, None)
            self._recent_connect_dedup[key] = ts + ttl
            return False

    def _clear_hash_dedup_for_apk_locked(self, apk_id: str | None = None) -> None:
        """Clear only hash-based duplicate-delivery entries; preserve req:/nonce: replay records until TTL."""
        for key in list(self._recent_connect_dedup.keys()):
            k_apk, _k_pc, k_ident = key
            if k_ident.startswith("hash:") and (apk_id is None or k_apk == apk_id):
                self._recent_connect_dedup.pop(key, None)

    def _purge_expired_connects(self, now: float | None = None) -> list[PendingRelayConnect]:
        ts = time.monotonic() if now is None else now
        expired: list[PendingRelayConnect] = []
        with self._lock:
            for apk_id, pending in list(self._pending_connects.items()):
                if ts >= pending.expires_at:
                    expired.append(self._pending_connects.pop(apk_id))
                    if len(self._expired_connects) >= 64:
                        oldest_key = next(iter(self._expired_connects))
                        self._expired_connects.pop(oldest_key, None)
                    self._expired_connects[apk_id] = (pending.request_id, ts)
        return expired

    def _notify_expired_connects(self, expired: list[PendingRelayConnect]) -> None:
        for pending in expired:
            self._audit.record(
                "relay.connect_expired",
                "denied",
                {"apk_id": pending.apk_id, "request_id": pending.request_id},
            )
            if self.is_authenticated:
                try:
                    self._enqueue_outbound(
                        {"type": "connect_rejected", "apk_id": pending.apk_id, "reason": "expired"},
                        priority=PRIORITY_CONTROL_RESPONSE,
                    )
                except Exception:
                    pass

    def list_pending_connects(self) -> list[dict[str, Any]]:
        """List active non-expired pending connect_request entries."""
        now = time.monotonic()
        expired = self._purge_expired_connects(now)
        self._notify_expired_connects(expired)
        default_pc_id = (
            self._agent.security.pc_device_id
            if self._agent is not None
            else (self._config.render_device_id or None)
        )
        with self._lock:
            items = sorted(self._pending_connects.values(), key=lambda p: p.received_at)
            return [
                {
                    "apk_id": p.apk_id,
                    "apk_name": p.apk_name,
                    "pc_id": p.pc_id or default_pc_id,
                    "request_id": p.request_id,
                    "received_at": p.received_at,
                    "expires_in_sec": max(0, int(round(p.expires_at - now))),
                }
                for p in items
            ]

    def _validate_connect_binding(
        self,
        pending: PendingRelayConnect,
        pc_id: str | None = None,
        request_id: str | None = None,
    ) -> None:
        expected_pc_id = (
            self._agent.security.pc_device_id
            if self._agent is not None
            else (self._config.render_device_id or None)
        )
        effective_pc_id = pending.pc_id or expected_pc_id
        if pc_id is not None and effective_pc_id is not None and pc_id != effective_pc_id:
            raise PendingConnectValidationError(
                f"pc_id mismatch for apk_id={pending.apk_id!r}."
            )
        if request_id is not None and pending.request_id is not None and request_id != pending.request_id:
            raise PendingConnectValidationError(
                f"request_id mismatch for apk_id={pending.apk_id!r}."
            )

    def approve_connect_request(
        self,
        apk_id: str,
        pc_id: str | None = None,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        """Explicitly approve a pending connect_request from an APK."""
        if self._agent is None:
            raise RuntimeError("Relay client is not bound to an agent.")
        now = time.monotonic()
        expired = self._purge_expired_connects(now)
        self._notify_expired_connects(expired)
        with self._lock:
            pending = self._pending_connects.get(apk_id)
            if pending is None:
                exp_info = self._expired_connects.get(apk_id)
                if exp_info is not None:
                    exp_req_id, _ = exp_info
                    if request_id is None or exp_req_id is None or request_id == exp_req_id:
                        raise PendingConnectExpiredError(
                            f"Pending connect_request for apk_id={apk_id!r} has expired."
                        )
                raise LookupError(f"No pending connect_request for apk_id={apk_id!r}.")
            if now >= pending.expires_at:
                self._pending_connects.pop(apk_id, None)
                self._expired_connects[apk_id] = (pending.request_id, now)
                expired_now = [pending]
            else:
                expired_now = []
                self._validate_connect_binding(pending, pc_id=pc_id, request_id=request_id)
                pending = self._pending_connects.pop(apk_id)
                self._expired_connects.pop(apk_id, None)
                self._clear_hash_dedup_for_apk_locked(apk_id)
        if expired_now:
            self._notify_expired_connects(expired_now)
            raise PendingConnectExpiredError(
                f"Pending connect_request for apk_id={apk_id!r} has expired."
            )
        return self._finalize_connect_approval(pending)

    def reject_connect_request(
        self,
        apk_id: str,
        reason: str = "user_declined",
        pc_id: str | None = None,
        request_id: str | None = None,
        require_pending: bool = False,
    ) -> dict[str, Any]:
        """Reject a pending connect_request and notify Render."""
        now = time.monotonic()
        expired = self._purge_expired_connects(now)
        self._notify_expired_connects(expired)
        with self._lock:
            pending = self._pending_connects.get(apk_id)
            if require_pending:
                if pending is None:
                    exp_info = self._expired_connects.get(apk_id)
                    if exp_info is not None:
                        exp_req_id, _ = exp_info
                        if request_id is None or exp_req_id is None or request_id == exp_req_id:
                            raise PendingConnectExpiredError(
                                f"Pending connect_request for apk_id={apk_id!r} has expired."
                            )
                    raise LookupError(f"No pending connect_request for apk_id={apk_id!r}.")
                if now >= pending.expires_at:
                    self._pending_connects.pop(apk_id, None)
                    self._expired_connects[apk_id] = (pending.request_id, now)
                    expired_now = [pending]
                else:
                    expired_now = []
                    self._validate_connect_binding(pending, pc_id=pc_id, request_id=request_id)
                    self._pending_connects.pop(apk_id, None)
                    self._expired_connects.pop(apk_id, None)
                    self._clear_hash_dedup_for_apk_locked(apk_id)
            else:
                expired_now = []
                self._pending_connects.pop(apk_id, None)
                self._expired_connects.pop(apk_id, None)
                self._clear_hash_dedup_for_apk_locked(apk_id)
            if not expired_now and self._authenticated and self._active_relay_session_id is None:
                self._state = RelayState.WAITING_FOR_DEVICE
        if expired_now:
            self._notify_expired_connects(expired_now)
            raise PendingConnectExpiredError(
                f"Pending connect_request for apk_id={apk_id!r} has expired."
            )
        if self.is_authenticated:
            self._enqueue_outbound(
                {"type": "connect_rejected", "apk_id": apk_id, "reason": reason},
                priority=PRIORITY_CONTROL_RESPONSE,
            )
        self._audit.record("relay.connect_rejected", "denied", {"apk_id": apk_id, "reason": reason})
        return {"rejected": True, "apk_id": apk_id, "reason": reason}

    def _finalize_connect_approval(self, pending: PendingRelayConnect, conn_gen: int | None = None) -> dict[str, Any]:
        assert self._agent is not None
        sec = self._agent.security
        now = time.monotonic()
        if now >= pending.expires_at:
            self._audit.record(
                "relay.connect_expired",
                "denied",
                {"apk_id": pending.apk_id, "request_id": pending.request_id},
            )
            if self.is_authenticated:
                self._enqueue_outbound(
                    {"type": "connect_rejected", "apk_id": pending.apk_id, "reason": "expired"},
                    priority=PRIORITY_CONTROL_RESPONSE,
                    expected_generation=conn_gen,
                )
            return {"accepted": False, "reason": "expired"}

        try:
            self._validate_connect_binding(pending)
        except PendingConnectValidationError as exc:
            self._audit.record("relay.connect_rejected", "denied", {"apk_id": pending.apk_id, "reason": str(exc)})
            if self.is_authenticated:
                self._enqueue_outbound(
                    {"type": "connect_rejected", "apk_id": pending.apk_id, "reason": "validation_error"},
                    priority=PRIORITY_CONTROL_RESPONSE,
                    expected_generation=conn_gen,
                )
            return {"accepted": False, "reason": "validation_error"}

        with self._lock:
            if conn_gen is not None and conn_gen != self._conn_generation:
                return {"accepted": False, "reason": "stale_connection"}
            # Close expired active session before checking controller availability
            if sec.active_controller_session_id and not sec.is_session_valid(sec.active_controller_session_id):
                if self._active_relay_session_id == sec.active_controller_session_id:
                    self._active_relay_session_id = None
                    self._active_apk_id = None

            can_reuse = (
                self._active_apk_id == pending.apk_id
                and self._active_relay_session_id is not None
                and sec.is_session_valid(self._active_relay_session_id)
                and isinstance(pending.payload, dict)
                and pending.payload.get("reuse_session") is True
            )

        try:
            if not sec.remote_enabled:
                raise RemoteDisabledError("Remote control is currently turned OFF.")
            with self._lock:
                if not can_reuse and (
                    sec.active_controller_session_id is not None
                    or (self._active_apk_id is not None and self._active_apk_id != pending.apk_id)
                ):
                    raise ControllerBusyError("Another controller is already active on this PC.")
            sec.verify_paired_apk_identity(pending.apk_id, pending.apk_public_key)
        except RemoteDisabledError:
            self._enqueue_outbound(
                {"type": "connect_rejected", "apk_id": pending.apk_id, "reason": "remote_disabled"},
                priority=PRIORITY_CONTROL_RESPONSE,
                expected_generation=conn_gen,
            )
            return {"accepted": False, "reason": "remote_disabled"}
        except ControllerBusyError:
            self._enqueue_outbound(
                {"type": "connect_rejected", "apk_id": pending.apk_id, "reason": "pc_busy"},
                priority=PRIORITY_CONTROL_RESPONSE,
                expected_generation=conn_gen,
            )
            return {"accepted": False, "reason": "pc_busy"}
        except AuthenticationError as exc:
            self._enqueue_outbound(
                {"type": "connect_rejected", "apk_id": pending.apk_id, "reason": "not_authorized"},
                priority=PRIORITY_CONTROL_RESPONSE,
                expected_generation=conn_gen,
            )
            self._audit.record("relay.connect_rejected", "denied", {"apk_id": pending.apk_id, "reason": str(exc)})
            return {"accepted": False, "reason": "not_authorized"}
        except Exception as exc:
            self._audit.record(
                "relay.connect_internal_error",
                "denied",
                {"apk_id": pending.apk_id, "error_type": type(exc).__name__},
            )
            if self.is_authenticated:
                self._enqueue_outbound(
                    {"type": "connect_rejected", "apk_id": pending.apk_id, "reason": "internal_error"},
                    priority=PRIORITY_CONTROL_RESPONSE,
                    expected_generation=conn_gen,
                )
            return {"accepted": False, "reason": "internal_error"}

        if can_reuse:
            msg_reuse = {
                "type": "connect_accepted",
                "apk_id": pending.apk_id,
                "payload": {"session_id": self._active_relay_session_id, "reused": True},
            }
            self._enqueue_outbound(msg_reuse, priority=PRIORITY_CONTROL_RESPONSE, expected_generation=conn_gen)
            self._set_state(RelayState.SESSION_ACTIVE)
            self._audit.record("relay.connect_reused", "ok", {"apk_id": pending.apk_id, "session_id": self._active_relay_session_id})
            return {"accepted": True, "apk_id": pending.apk_id, "reused": True}

        accepted_payload: dict[str, Any] | None = None
        if isinstance(pending.payload, dict) and isinstance(pending.payload.get("client_nonce"), str):
            try:
                accepted_payload = sec.initiate_handshake(
                    device_id=pending.apk_id,
                    client_nonce=pending.payload["client_nonce"],
                )
            except Exception as exc:
                self._enqueue_outbound(
                    {"type": "connect_rejected", "apk_id": pending.apk_id, "reason": str(exc)[:120]},
                    priority=PRIORITY_CONTROL_RESPONSE,
                    expected_generation=conn_gen,
                )
                return {"accepted": False, "reason": str(exc)}

        with self._lock:
            if conn_gen is not None and conn_gen != self._conn_generation:
                self._pending_connects.pop(pending.apk_id, None)
                return {"accepted": False, "reason": "stale_connection"}
            if not can_reuse and (
                sec.active_controller_session_id is not None
                or (self._active_apk_id is not None and self._active_apk_id != pending.apk_id)
            ):
                self._enqueue_outbound(
                    {"type": "connect_rejected", "apk_id": pending.apk_id, "reason": "pc_busy"},
                    priority=PRIORITY_CONTROL_RESPONSE,
                    expected_generation=conn_gen,
                )
                return {"accepted": False, "reason": "pc_busy"}
            self._active_apk_id = pending.apk_id
            # Never mark SESSION_ACTIVE before cryptographic handshake & auth complete
            self._state = RelayState.AUTHENTICATION_REQUIRED
        msg: dict[str, Any] = {"type": "connect_accepted", "apk_id": pending.apk_id}
        if accepted_payload is not None:
            msg["payload"] = accepted_payload
        self._enqueue_outbound(msg, priority=PRIORITY_CONTROL_RESPONSE, expected_generation=conn_gen)
        self._audit.record("relay.connect_accepted", "ok", {"apk_id": pending.apk_id})
        return {"accepted": True, "apk_id": pending.apk_id}

    # ------------------------------------------------------------------
    # Background AsyncIO WebSocket Loop
    # ------------------------------------------------------------------
    def _run_worker_thread(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        try:
            loop.run_until_complete(self._connection_supervisor())
        except Exception as exc:
            self._set_state(RelayState.ERROR)
            self._logger.exception("Render relay supervisor crashed: %s", exc)
        finally:
            try:
                loop.close()
            except Exception:
                pass
            self._loop = None

    async def _connection_supervisor(self) -> None:
        backoff = 0.5
        while not self._stop_event.is_set():
            url = self._config.render_server_url.strip()
            with self._lock:
                self._conn_generation += 1
                gen = self._conn_generation
                self._state = RelayState.RELAY_CONNECTING
            try:
                self._logger.info("Render relay connecting to %s (gen=%d)", url, gen)
                disconnect_reason = "closed"
                async with websockets.connect(
                    url,
                    max_size=self._config.render_max_message_bytes,
                    open_timeout=10.0,
                    close_timeout=5.0,
                    ping_interval=25.0,
                    ping_timeout=60.0,
                ) as ws:
                    backoff = 0.5
                    await self._run_session(ws, gen)
            except Exception as exc:
                disconnect_reason = str(exc) or type(exc).__name__
                with self._lock:
                    self._last_error = str(exc)
                    if not self._stop_event.is_set():
                        self._state = RelayState.ERROR
                self._logger.warning("Render relay connection error: %s", exc)
            finally:
                had_active = False
                old_apk_id: str | None = None
                old_sid: str | None = None
                conn_rec_id: str | None = None
                conn_dur: float | None = None
                with self._lock:
                    if gen == self._conn_generation:
                        old_apk_id = self._active_apk_id
                        old_sid = self._active_relay_session_id
                        had_active = old_apk_id is not None or old_sid is not None
                        self._connected = False
                        self._authenticated = False
                        self._active_apk_id = None
                        self._active_relay_session_id = None
                        self._pending_connects.clear()
                        self._registered_in_gen.discard(gen)
                        conn_rec_id = self._active_conn_record_id
                        self._active_conn_record_id = None
                        if self._active_conn_started_mono > 0:
                            conn_dur = round(max(0.0, time.monotonic() - self._active_conn_started_mono), 2)
                        self._active_conn_started_mono = 0.0
                        if self._state != RelayState.STOPPED and self._state != RelayState.ERROR:
                            self._state = RelayState.DISCONNECTED
                if conn_rec_id and self._agent is not None:
                    try:
                        self._agent.db.record_connection_end(
                            conn_rec_id,
                            result="stopped" if self._stop_event.is_set() else "disconnected",
                            disconnect_reason=disconnect_reason,
                            duration_sec=conn_dur,
                            last_state=self._state.value,
                        )
                    except Exception:
                        pass
                if had_active:
                    self._purge_stale_session_outbound(apk_id=old_apk_id, session_id=old_sid, drain_stream=True)
                if had_active and self._agent is not None:
                    self._agent.security.disconnect_and_lock(reason="relay_disconnected")
                if self._agent is not None:
                    self._agent.desktop_stream.stop_stream(stop_all=True)
                    self._agent.video_stream.stop_stream(reason="relay_disconnected")

            if self._stop_event.is_set():
                break
            self._reconnect_count += 1
            jitter = random.uniform(0.8, 1.2)
            await asyncio.sleep(backoff * jitter)
            backoff = min(30.0, backoff * 2.0)

    async def _run_session(self, ws: Any, gen: int) -> None:
        if self._agent is None:
            raise RuntimeError("RenderRelayClient requires an agent binding.")

        with self._lock:
            if gen != self._conn_generation:
                return
            self._connected = True
            self._authenticated = False
            self._last_error = None
            self._state = RelayState.RELAY_CONNECTED
        self._ws_notify_event = asyncio.Event()

        # Step 1: Receive auth_challenge
        raw_challenge = await asyncio.wait_for(ws.recv(), timeout=10.0)
        challenge = json.loads(raw_challenge)
        if not isinstance(challenge, dict) or challenge.get("type") != "auth_challenge":
            raise RuntimeError(f"Expected auth_challenge, got {challenge!r}")
        nonce = challenge.get("nonce")
        if not isinstance(nonce, str) or len(nonce) < 16:
            raise RuntimeError("Invalid auth_challenge nonce from Render.")

        hb_interval = float(challenge.get("heartbeat_interval", 20) or 20)
        hb_timeout = float(challenge.get("heartbeat_timeout", 60) or 60)
        with self._lock:
            self._heartbeat_interval = max(0.2, hb_interval)
            self._heartbeat_timeout = max(self._heartbeat_interval * 2.0, hb_timeout)
            if gen in self._registered_in_gen:
                raise RuntimeError(f"Duplicate registration prevented on generation {gen}")
            self._registered_in_gen.add(gen)
            self._state = RelayState.REGISTERING

        # Step 2: Sign and send register_pc
        sec = self._agent.security
        ts = int(time.time())
        sig = sec.sign_relay_registration(nonce=nonce, timestamp=ts, device_type="pc")
        reg_msg = {
            "type": "register_pc",
            "device_id": sec.pc_device_id,
            "device_name": sec.pc_device_name,
            "public_key": sec.pc_public_key_b64,
            "nonce": nonce,
            "timestamp": ts,
            "signature": sig,
            "remote_enabled": sec.remote_enabled,
            "busy": sec.active_controller_session_id is not None,
        }
        await ws.send(json.dumps(reg_msg, separators=(",", ":")))

        # Step 3: Validate register_pc response
        raw_reg_resp = await asyncio.wait_for(ws.recv(), timeout=10.0)
        reg_resp = json.loads(raw_reg_resp)
        if not isinstance(reg_resp, dict) or reg_resp.get("type") != "register_pc" or reg_resp.get("status") != "authenticated":
            raise RuntimeError(f"Render PC registration failed: {reg_resp!r}")

        with self._lock:
            if gen != self._conn_generation:
                return
            self._authenticated = True
            self._last_heartbeat_at = time.monotonic()
            # Keep PC online and discoverable on Render regardless of paired-device count;
            # PAIRING_REQUIRED is reserved for pending manual pairing approvals only.
            self._state = RelayState.PAIRING_REQUIRED if self._pending_pairings else RelayState.WAITING_FOR_DEVICE
            conn_rec_id = f"relay_{gen}_{uuid.uuid4().hex[:8]}"
            self._active_conn_record_id = conn_rec_id
            self._active_conn_started_mono = time.monotonic()
            rec_cnt = self._reconnect_count
        self._logger.info("Render relay registered (device_id=%s, state=%s)", sec.pc_device_id, self._state.value)
        self._audit.record("relay.registered", "ok", {"device_id": sec.pc_device_id})
        try:
            self._agent.db.record_connection_start(
                connection_id=conn_rec_id,
                device_id=sec.pc_device_id,
                transport="render",
                reconnect_count=rec_cnt,
                last_state=self._state.value,
            )
        except Exception:
            pass

        last_hb_sent = 0.0
        last_pong = time.monotonic()
        enc_queue: asyncio.Queue[tuple[str, dict[str, Any]]] = asyncio.Queue(maxsize=512)

        async def _sender() -> None:
            nonlocal last_hb_sent
            max_batch = 16
            while not self._stop_event.is_set() and gen == self._conn_generation:
                sent = False

                now = time.monotonic()
                if now - last_hb_sent >= self._heartbeat_interval:
                    last_hb_sent = now
                    await ws.send(json.dumps({"type": "heartbeat", "timestamp": int(time.time())}))
                    sent = True

                # Pump latest queued stream frame into priority outbound queue (drop stale un-pumped frames)
                if self._stream_queue is not None:
                    latest_frame: dict[str, Any] | None = None
                    while True:
                        try:
                            latest_frame = self._stream_queue.get_nowait()
                        except queue.Empty:
                            break
                    if latest_frame is not None:
                        self._pump_stream_frame_to_relay(latest_frame)

                sent_batch = 0
                while sent_batch < max_batch:
                    try:
                        item = self._outbound_queue.get_nowait()
                    except queue.Empty:
                        break
                    if "_encrypt_session_id" in item:
                        sid = item["_encrypt_session_id"]
                        apk_id = item["_target_apk_id"]
                        plaintext = item["_plaintext"]
                        if isinstance(plaintext, dict) and plaintext.get("event") in ("video.frame", "video.frame_chunk"):
                            vdata = plaintext.get("data")
                            if isinstance(vdata, dict) and not vdata.get("is_keyframe"):
                                cap_ms = vdata.get("capture_start_mono_ms")
                                if isinstance(cap_ms, (int, float)) and cap_ms > 0:
                                    age_ms = (time.monotonic() * 1000.0) - float(cap_ms)
                                    if age_ms > 1000.0:
                                        if self._agent is not None and hasattr(self._agent, "video_stream"):
                                            self._agent.video_stream.report_drop(
                                                reason="stale_frame_age",
                                                trigger_recovery=True,
                                            )
                                        continue
                        with self._lock:
                            sec_sid = (
                                self._agent.security.active_controller_session_id
                                if self._agent is not None
                                else None
                            )
                            if (
                                sid != self._active_relay_session_id
                                or apk_id != self._active_apk_id
                                or sec_sid is None
                                or sid != sec_sid
                            ):
                                continue
                        try:
                            ch = self._agent.security.get_session_channel(sid)
                            enc = ch.encrypt_message(plaintext)
                            wire_msg = {"type": "encrypted_message", "target_id": apk_id, "payload": enc}
                        except CryptoChannelError:
                            continue
                    else:
                        wire_msg = item
                    await ws.send(json.dumps(wire_msg, separators=(",", ":")))
                    sent = True
                    sent_batch += 1

                now = time.monotonic()
                if now - last_hb_sent >= self._heartbeat_interval:
                    last_hb_sent = now
                    await ws.send(json.dumps({"type": "heartbeat", "timestamp": int(time.time())}))
                    sent = True
                    # If waking from sleep/stall where last_pong is stale, allow a short grace
                    # window for _receiver() to process Render's heartbeat reply before timing out.
                    if now - last_pong > self._heartbeat_timeout:
                        await asyncio.sleep(min(2.0, max(0.25, self._heartbeat_interval * 0.1)))
                        now = time.monotonic()

                if now - last_pong > self._heartbeat_timeout:
                    raise TimeoutError("Render relay heartbeat timeout.")

                if self._outbound_queue.qsize() > 0:
                    await asyncio.sleep(0)
                    continue

                if not sent:
                    assert self._ws_notify_event is not None
                    self._ws_notify_event.clear()
                    wait_slice = min(0.05 if self._stream_queue is not None else 0.5, self._heartbeat_interval)
                    try:
                        await asyncio.wait_for(self._ws_notify_event.wait(), timeout=wait_slice)
                    except asyncio.TimeoutError:
                        pass

        async def _encrypted_worker() -> None:
            while not self._stop_event.is_set() and gen == self._conn_generation:
                sender_id, payload = await enc_queue.get()
                try:
                    await asyncio.to_thread(self._handle_encrypted_message, sender_id, payload, gen)
                finally:
                    enc_queue.task_done()

        async def _receiver() -> None:
            nonlocal last_pong
            while not self._stop_event.is_set() and gen == self._conn_generation:
                raw = await ws.recv()
                last_pong = time.monotonic()
                if isinstance(raw, bytes):
                    self._logger.warning("Ignoring unsupported binary frame from Render relay.")
                    continue
                msg = json.loads(raw)
                if not isinstance(msg, dict):
                    continue
                if msg.get("type") == "encrypted_message":
                    sender_id = msg.get("sender_id")
                    payload = msg.get("payload")
                    if isinstance(sender_id, str) and isinstance(payload, dict):
                        try:
                            enc_queue.put_nowait((sender_id, payload))
                        except asyncio.QueueFull:
                            self._audit.record(
                                "relay.inbound_queue_full",
                                "denied",
                                {"sender_id": sender_id},
                            )
                            raise RuntimeError("Inbound encrypted message queue saturated.")
                    continue
                await self._handle_relay_message(msg, gen)

        sender_task = asyncio.create_task(_sender())
        receiver_task = asyncio.create_task(_receiver())
        enc_task = asyncio.create_task(_encrypted_worker())
        try:
            done, pending = await asyncio.wait(
                {sender_task, receiver_task, enc_task},
                return_when=asyncio.FIRST_COMPLETED,
            )
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            for task in done:
                exc = task.exception()
                if exc is not None:
                    raise exc
        finally:
            for t in (sender_task, receiver_task, enc_task):
                if not t.done():
                    t.cancel()
            await asyncio.gather(sender_task, receiver_task, enc_task, return_exceptions=True)
            if self._stop_event.is_set():
                try:
                    await ws.send(json.dumps({"type": "disconnect", "reason": "agent_shutdown"}))
                except Exception:
                    pass

    async def _handle_relay_message(self, msg: dict[str, Any], conn_gen: int | None = None) -> None:
        with self._lock:
            if conn_gen is not None and conn_gen != self._conn_generation:
                return
        mtype = msg.get("type")
        if mtype == "heartbeat":
            with self._lock:
                self._last_heartbeat_at = time.monotonic()
            return

        if mtype == "pairing_challenge":
            with self._lock:
                self._latest_pairing_challenge = dict(msg)
            self._audit.record("relay.pairing_challenge", "ok", {"challenge_id": msg.get("challenge_id")})
            return

        if mtype == "first_connection_pairing_request" or (
            mtype == "pairing_request" and ("apk_id" in msg or "apk_public_key" in msg or "public_key" in msg)
        ):
            await asyncio.to_thread(self._handle_first_connection_pairing, msg, conn_gen)
            return

        if mtype == "pairing_complete":
            apk_id = msg.get("apk_id")
            apk_name = msg.get("apk_name") or apk_id
            apk_pub = msg.get("apk_public_key")
            if not isinstance(apk_id, str) or not isinstance(apk_pub, str):
                self._audit.record("relay.pairing_invalid", "rejected", {"reason": "missing_fields"})
                return
            try:
                _validate_ed25519_pub_b64(apk_pub)
            except Exception:
                self._audit.record("relay.pairing_invalid", "rejected", {"apk_id": apk_id, "reason": "bad_public_key"})
                return

            with self._lock:
                self._pending_pairings[apk_id] = PendingRelayPairing(
                    apk_id=apk_id,
                    apk_name=str(apk_name),
                    apk_public_key=apk_pub,
                    received_at=time.monotonic(),
                )
                self._state = RelayState.PAIRING_REQUIRED
            self._audit.record("relay.pairing_pending_approval", "ok", {"apk_id": apk_id})
            if self._agent is not None:
                self._agent.event_bus.publish(
                    "security.relay_pairing_pending",
                    {"apk_id": apk_id, "apk_name": str(apk_name)},
                )
            return

        if mtype == "connect_request":
            apk_id = msg.get("apk_id")
            apk_name = str(msg.get("apk_name") or apk_id or "")
            apk_pub = msg.get("apk_public_key")
            payload = msg.get("payload")
            if not isinstance(apk_id, str) or not isinstance(apk_pub, str):
                return
            raw_pc_id = msg.get("pc_id") or msg.get("target_pc_id") or (
                payload.get("pc_id") if isinstance(payload, dict) else None
            )
            target_pc_id = str(raw_pc_id).strip() if isinstance(raw_pc_id, str) and raw_pc_id.strip() else None
            raw_req_id = msg.get("request_id") or (
                payload.get("request_id") if isinstance(payload, dict) else None
            )
            req_id = str(raw_req_id).strip() if isinstance(raw_req_id, str) and raw_req_id.strip() else None

            expected_pc_id = (
                self._agent.security.pc_device_id
                if self._agent is not None
                else (self._config.render_device_id or None)
            )
            if target_pc_id is not None and expected_pc_id is not None and target_pc_id != expected_pc_id:
                self._audit.record(
                    "relay.connect_wrong_pc",
                    "denied",
                    {"apk_id": apk_id, "pc_id": target_pc_id, "expected_pc_id": expected_pc_id},
                )
                self._enqueue_outbound(
                    {"type": "connect_rejected", "apk_id": apk_id, "reason": "wrong_pc_id"},
                    priority=PRIORITY_CONTROL_RESPONSE,
                    expected_generation=conn_gen,
                )
                return

            effective_pc_id = target_pc_id or expected_pc_id or ""
            now = time.monotonic()
            pending = PendingRelayConnect(
                apk_id=apk_id,
                apk_name=apk_name,
                apk_public_key=apk_pub,
                payload=payload,
                received_at=now,
                expires_at=now + PENDING_CONNECT_TTL_SEC,
                pc_id=target_pc_id or expected_pc_id,
                request_id=req_id,
            )

            if self._check_and_record_connect_dedup(
                apk_id=apk_id,
                pc_id=effective_pc_id,
                apk_pub=apk_pub,
                request_id=req_id,
                payload=payload,
                now=now,
            ):
                self._audit.record(
                    "relay.connect_duplicate_ignored",
                    "denied",
                    {"apk_id": apk_id, "pc_id": effective_pc_id, "request_id": req_id},
                )
                return

            if self._connect_approval_handler is not None:
                if self._connect_approval_handler(apk_id, apk_name, apk_pub, payload):
                    await asyncio.to_thread(self._finalize_connect_approval, pending, conn_gen)
                else:
                    await asyncio.to_thread(self.reject_connect_request, apk_id, "user_declined")
            elif self._config.render_auto_approve_connect:
                await asyncio.to_thread(self._finalize_connect_approval, pending, conn_gen)
            elif self._config.render_auto_approve_paired and self._agent is not None:
                try:
                    trust = self._agent.security.inspect_apk_trust(apk_id, apk_pub)
                except Exception as exc:
                    self._audit.record(
                        "relay.connect_trust_error",
                        "denied",
                        {"apk_id": apk_id, "error_type": type(exc).__name__},
                    )
                    self._enqueue_outbound(
                        {"type": "connect_rejected", "apk_id": apk_id, "reason": "internal_error"},
                        priority=PRIORITY_CONTROL_RESPONSE,
                        expected_generation=conn_gen,
                    )
                    return

                if trust == "trusted":
                    with self._lock:
                        self._pending_connects.pop(apk_id, None)
                        self._expired_connects.pop(apk_id, None)
                    await asyncio.to_thread(self._finalize_connect_approval, pending, conn_gen)
                elif trust == "revoked":
                    self._audit.record("relay.connect_revoked_rejected", "denied", {"apk_id": apk_id})
                    self._enqueue_outbound(
                        {"type": "connect_rejected", "apk_id": apk_id, "reason": "revoked"},
                        priority=PRIORITY_CONTROL_RESPONSE,
                        expected_generation=conn_gen,
                    )
                elif trust == "key_mismatch":
                    self._audit.record("relay.connect_key_mismatch", "denied", {"apk_id": apk_id})
                    self._enqueue_outbound(
                        {"type": "connect_rejected", "apk_id": apk_id, "reason": "not_authorized"},
                        priority=PRIORITY_CONTROL_RESPONSE,
                        expected_generation=conn_gen,
                    )
                else:
                    # Unknown APK: never auto-approve; preserve first-time pairing workflow
                    with self._lock:
                        self._expired_connects.pop(apk_id, None)
                        self._pending_connects[apk_id] = pending
                    self._audit.record(
                        "relay.connect_unpaired_pending",
                        "ok",
                        {"apk_id": apk_id, "request_id": req_id},
                    )
            else:
                with self._lock:
                    self._expired_connects.pop(apk_id, None)
                    self._pending_connects[apk_id] = pending
                self._audit.record(
                    "relay.connect_pending_approval",
                    "ok",
                    {"apk_id": apk_id, "request_id": req_id},
                )
            return

        if mtype == "encrypted_message":
            sender_id = msg.get("sender_id")
            payload = msg.get("payload")
            if not isinstance(sender_id, str) or not isinstance(payload, dict):
                return
            await asyncio.to_thread(self._handle_encrypted_message, sender_id, payload, conn_gen)
            return

        if mtype == "disconnect":
            dev_id = msg.get("device_id")
            reason = str(msg.get("reason") or "peer_disconnected")
            old_apk_id: str | None = None
            old_sid: str | None = None
            with self._lock:
                is_active = dev_id is None or dev_id == self._active_apk_id
                if is_active:
                    old_apk_id = self._active_apk_id
                    old_sid = self._active_relay_session_id
                    self._active_apk_id = None
                    self._active_relay_session_id = None
                    if self._authenticated:
                        self._state = RelayState.WAITING_FOR_DEVICE
                if isinstance(dev_id, str):
                    self._pending_connects.pop(dev_id, None)
                    self._expired_connects.pop(dev_id, None)
                    self._clear_hash_dedup_for_apk_locked(dev_id)
                else:
                    self._pending_connects.clear()
                    self._expired_connects.clear()
                    self._clear_hash_dedup_for_apk_locked(None)
            self._purge_stale_session_outbound(
                apk_id=dev_id if isinstance(dev_id, str) else old_apk_id,
                session_id=old_sid,
                drain_stream=is_active,
            )
            if is_active and self._agent is not None:
                self._agent.security.disconnect_and_lock(reason=f"relay:{reason}")
            return

        if mtype in ("revoke_device", "unpair_device"):
            target_id = msg.get("device_id") or msg.get("apk_id")
            if isinstance(target_id, str) and self._agent is not None:
                if mtype == "revoke_device":
                    self._agent.security.revoke_device(target_id)
                else:
                    self._agent.security.unpair_device(target_id)
                old_sid: str | None = None
                was_active = False
                with self._lock:
                    self._pending_pairings.pop(target_id, None)
                    self._pending_connects.pop(target_id, None)
                    self._expired_connects.pop(target_id, None)
                    self._clear_hash_dedup_for_apk_locked(target_id)
                    if self._active_apk_id == target_id:
                        was_active = True
                        old_sid = self._active_relay_session_id
                        self._active_apk_id = None
                        self._active_relay_session_id = None
                        if self._authenticated:
                            self._state = RelayState.WAITING_FOR_DEVICE
                self._purge_stale_session_outbound(
                    apk_id=target_id,
                    session_id=old_sid,
                    drain_stream=was_active,
                )
            return

        if mtype == "error":
            self._logger.warning("Render relay error: code=%s message=%s", msg.get("code"), msg.get("message"))
            with self._lock:
                self._last_error = f"{msg.get('code')}: {msg.get('message')}"
            if msg.get("code") == "rate_limited" and self._agent is not None:
                try:
                    self._agent.desktop_stream.report_backpressure(True)
                except Exception:
                    pass

    def _handle_first_connection_pairing(self, msg: dict[str, Any], conn_gen: int | None = None) -> None:
        assert self._agent is not None
        with self._lock:
            if conn_gen is not None and conn_gen != self._conn_generation:
                return
        sec = self._agent.security
        apk_id = str(msg.get("apk_id") or msg.get("device_id") or "")
        request_id = str(msg.get("request_id") or "")
        try:
            res = sec.process_first_connection_pairing(msg)
            out = {
                "type": "first_connection_pairing_authorized",
                "request_id": res["request_id"],
                "apk_id": res["apk_id"],
                "pc_device_id": res["pc_device_id"],
                "pc_public_key": res["pc_public_key"],
                "status": "authorized",
            }
            with self._lock:
                if self._authenticated and self._state in (RelayState.PAIRING_REQUIRED, RelayState.WAITING_FOR_DEVICE):
                    self._state = RelayState.AUTHENTICATION_REQUIRED
            self._enqueue_outbound(out, priority=PRIORITY_CONTROL_RESPONSE, expected_generation=conn_gen)
        except Exception as exc:
            out_err = {
                "type": "first_connection_pairing_rejected",
                "request_id": request_id,
                "apk_id": apk_id,
                "pc_device_id": sec.pc_device_id,
                "reason": str(exc)[:200],
            }
            self._enqueue_outbound(out_err, priority=PRIORITY_CONTROL_RESPONSE, expected_generation=conn_gen)

    def _handle_encrypted_message(
        self,
        sender_id: str,
        payload: dict[str, Any],
        conn_gen: int | None = None,
    ) -> None:
        assert self._agent is not None
        sec = self._agent.security

        with self._lock:
            if conn_gen is not None and conn_gen != self._conn_generation:
                return
            active_apk = self._active_apk_id
            active_sid = self._active_relay_session_id

        if active_apk != sender_id:
            self._audit.record("relay.unauthorized_message", "denied", {"sender_id": sender_id})
            return

        # Branch A: Relay-bridged handshake / auth control messages
        relay_type = payload.get("relay_type")
        if isinstance(relay_type, str):
            req_id = str(payload.get("request_id") or "")
            resp_payload: dict[str, Any]
            if relay_type == "auth.session":
                resp_payload = {
                    "relay_type": "auth.session.response",
                    "request_id": req_id,
                    "ok": False,
                    "error": {
                        "code": "EncryptionRequiredError",
                        "message": "Legacy session creation is disabled; use auth.handshake.initiate/complete.",
                    },
                }
            elif relay_type == "auth.pairing_status":
                dev = self._agent.db.get_paired_device(sender_id)
                resp_payload = {
                    "relay_type": "auth.pairing_status.response",
                    "request_id": req_id,
                    "ok": True,
                    "data": {
                        "device_id": sender_id,
                        "paired": bool(dev and not dev["is_revoked"]),
                        "pc_device_id": sec.pc_device_id,
                    },
                }
            elif relay_type == "auth.handshake.initiate":
                try:
                    data = sec.initiate_handshake(
                        device_id=sender_id,
                        client_nonce=str(payload.get("client_nonce") or ""),
                    )
                    resp_payload = {
                        "relay_type": "auth.handshake.initiate.response",
                        "request_id": req_id,
                        "ok": True,
                        "data": data,
                    }
                except (ControllerBusyError, RemoteDisabledError, AuthenticationError, RateLimitExceededError, ValueError) as exc:
                    resp_payload = {
                        "relay_type": "auth.handshake.initiate.response",
                        "request_id": req_id,
                        "ok": False,
                        "error": {"code": type(exc).__name__, "message": str(exc)},
                    }
            elif relay_type == "auth.handshake.complete":
                req_id_str = req_id if isinstance(req_id, str) and req_id.strip() else None
                try:
                    if req_id_str is None:
                        raise ValueError("Missing or invalid request_id.")
                    raw_enc_creds = payload.get("encrypted_credentials")
                    if not isinstance(raw_enc_creds, dict):
                        raise CryptoChannelError("encrypted_credentials must be a JSON object.")
                    data = sec.complete_handshake(
                        session_id=str(payload.get("session_id") or ""),
                        device_id=sender_id,
                        client_x25519_pub_b64=str(payload.get("client_x25519_pub_b64") or ""),
                        client_signature_b64=str(payload.get("client_signature_b64") or ""),
                        encrypted_credentials=raw_enc_creds,
                        require_manual_password=self._config.app_encryption_enabled,
                    )
                    with self._lock:
                        if conn_gen is not None and conn_gen != self._conn_generation:
                            sec.disconnect_session(data["session_id"])
                            return
                        self._active_relay_session_id = data["session_id"]
                        self._state = RelayState.SESSION_ACTIVE
                    resp_payload = {
                        "relay_type": "auth.handshake.complete.response",
                        "request_id": req_id_str,
                        "ok": True,
                        "data": data,
                    }
                except (
                    ControllerBusyError,
                    RemoteDisabledError,
                    AuthenticationError,
                    ManualAuthError,
                    RotatingCredentialError,
                    CryptoChannelError,
                    ValueError,
                    TypeError,
                ) as exc:
                    err_code = "MalformedHandshakeError" if isinstance(exc, (ValueError, TypeError)) else type(exc).__name__
                    err_msg = (
                        "Malformed handshake or encrypted payload."
                        if isinstance(exc, (ValueError, TypeError))
                        else str(exc)
                    )
                    self._audit.record(
                        "auth.handshake.complete_failed",
                        "denied",
                        {"device_id": sender_id, "request_id": req_id_str, "error_code": err_code},
                    )
                    resp_payload = {
                        "relay_type": "auth.handshake.complete.response",
                        "request_id": req_id_str,
                        "ok": False,
                        "error": {"code": err_code, "message": err_msg},
                    }
            elif relay_type == "auth.disconnect":
                sid = str(payload.get("session_id") or active_sid or "")
                if sid:
                    sec.disconnect_session(sid)
                with self._lock:
                    self._active_apk_id = None
                    self._active_relay_session_id = None
                    self._clear_hash_dedup_for_apk_locked(sender_id)
                    if self._authenticated:
                        self._state = RelayState.WAITING_FOR_DEVICE
                self._enqueue_outbound(
                    {"type": "disconnect", "target_id": sender_id, "reason": "client_disconnect"},
                    priority=PRIORITY_EMERGENCY,
                    expected_generation=conn_gen,
                )
                return
            else:
                resp_payload = {
                    "relay_type": f"{relay_type}.response",
                    "request_id": req_id,
                    "ok": False,
                    "error": {"code": "UnsupportedRelayMessage", "message": f"Unknown relay_type: {relay_type!r}"},
                }

            self._enqueue_outbound(
                {"type": "encrypted_message", "target_id": sender_id, "payload": resp_payload},
                priority=PRIORITY_CONTROL_RESPONSE,
                expected_generation=conn_gen,
            )
            return

        # Branch B: Standard SessionCryptoChannel AES-256-GCM envelope
        if "ciphertext_b64" not in payload or not active_sid:
            sec.disconnect_and_lock(reason="invalid_relay_crypto_message")
            with self._lock:
                self._active_apk_id = None
                self._active_relay_session_id = None
                if self._authenticated:
                    self._state = RelayState.WAITING_FOR_DEVICE
            return

        if not sec.is_session_valid(active_sid):
            with self._lock:
                self._active_apk_id = None
                self._active_relay_session_id = None
                if self._authenticated:
                    self._state = RelayState.WAITING_FOR_DEVICE
            self._enqueue_outbound(
                {"type": "disconnect", "target_id": sender_id, "reason": "session_expired"},
                priority=PRIORITY_EMERGENCY,
                expected_generation=conn_gen,
            )
            return

        try:
            channel = sec.get_session_channel(active_sid)
            dec_obj = channel.decrypt_message(payload)
        except CryptoChannelError as exc:
            self._audit.record("relay.crypto_error", "denied", {"sender_id": sender_id, "error": str(exc)})
            sec.disconnect_and_lock(reason="invalid_relay_crypto_message")
            with self._lock:
                self._active_apk_id = None
                self._active_relay_session_id = None
                if self._authenticated:
                    self._state = RelayState.WAITING_FOR_DEVICE
            self._purge_stale_session_outbound(apk_id=sender_id, session_id=active_sid, drain_stream=True)
            self._enqueue_outbound(
                {"type": "disconnect", "target_id": sender_id, "reason": "invalid_crypto_message"},
                priority=PRIORITY_EMERGENCY,
                expected_generation=conn_gen,
            )
            return

        if isinstance(dec_obj, dict):
            if dec_obj.get("session_id") in (None, ""):
                dec_obj["session_id"] = active_sid
            action_name = str(dec_obj.get("action") or dec_obj.get("operation") or "")
            try:
                sec.check_session_rate_limit(active_sid, action=action_name)
            except RateLimitExceededError as exc:
                err_resp = {
                    "protocol": PROTOCOL_NAME,
                    "version": PROTOCOL_VERSION,
                    "request_id": str(dec_obj.get("request_id") or "unknown"),
                    "ok": False,
                    "action": action_name or "unknown",
                    "data": None,
                    "error": {"code": "RateLimitExceededError", "message": str(exc)},
                }
                self._enqueue_session_encrypted(
                    session_id=active_sid,
                    target_apk_id=sender_id,
                    plaintext_obj=err_resp,
                    priority=PRIORITY_CONTROL_RESPONSE,
                    expected_generation=conn_gen,
                )
                return

            if action_name in ("mouse.click", "mouse.double_click", "mouse.press", "mouse.release", "mouse.scroll") or action_name.startswith("keyboard."):
                self._move_coalescer.flush_pending()

        resp = self._agent.adapter.handle_request(dec_obj, strict_protocol=True)
        resp_dict = resp.to_dict()
        est_len = self._estimate_encrypted_relay_size(resp_dict)
        if est_len > self._config.render_max_message_bytes:
            # Ordered AES-GCM chunked screenshot delivery when frame exceeds Render's 64 KB limit
            if resp.ok and resp.action in ("desktop.capture", "app.capture_window") and isinstance(resp.data, dict) and "image_base64" in resp.data:
                meta: dict[str, Any] = {
                    "frame_id": f"cap_{resp.request_id[:12]}",
                    "request_id": resp.request_id,
                    "screen_id": int((dec_obj.get("payload") or {}).get("screen_id", 0)) if isinstance(dec_obj, dict) else 0,
                    "width": resp.data.get("width", 0),
                    "height": resp.data.get("height", 0),
                    "source_width": resp.data.get("source_width", 0),
                    "source_height": resp.data.get("source_height", 0),
                    "format": resp.data.get("format", "JPEG"),
                    "bytes": resp.data.get("bytes", 0),
                }
                if "hwnd" in resp.data:
                    meta["hwnd"] = resp.data.get("hwnd")
                for key in ("window_left", "window_top", "window_width", "window_height"):
                    if resp.data.get(key) is not None:
                        meta[key] = resp.data.get(key)
                chunk_summary = self._enqueue_chunked_screen(
                    session_id=active_sid,
                    apk_id=sender_id,
                    b64_data=str(resp.data["image_base64"]),
                    meta=meta,
                    priority=PRIORITY_TERMINAL_OUTPUT,
                    gen=conn_gen if conn_gen is not None else self._conn_generation,
                )
                ack_resp = {
                    "protocol": PROTOCOL_NAME,
                    "version": PROTOCOL_VERSION,
                    "request_id": resp.request_id,
                    "ok": True,
                    "action": resp.action,
                    "data": chunk_summary,
                    "error": None,
                }
                self._enqueue_session_encrypted(
                    session_id=active_sid,
                    target_apk_id=sender_id,
                    plaintext_obj=ack_resp,
                    priority=PRIORITY_CONTROL_RESPONSE,
                    expected_generation=conn_gen,
                )
            else:
                err_resp = {
                    "protocol": PROTOCOL_NAME,
                    "version": PROTOCOL_VERSION,
                    "request_id": resp.request_id,
                    "ok": False,
                    "action": resp.action,
                    "data": None,
                    "error": {
                        "code": "MessageTooLargeError",
                        "message": (
                            f"Encrypted response (~{est_len} bytes) exceeds Render relay limit "
                            f"({self._config.render_max_message_bytes} bytes)."
                        ),
                    },
                }
                self._enqueue_session_encrypted(
                    session_id=active_sid,
                    target_apk_id=sender_id,
                    plaintext_obj=err_resp,
                    priority=PRIORITY_CONTROL_RESPONSE,
                    expected_generation=conn_gen,
                )
            return

        self._enqueue_session_encrypted(
            session_id=active_sid,
            target_apk_id=sender_id,
            plaintext_obj=resp_dict,
            priority=PRIORITY_CONTROL_RESPONSE,
            expected_generation=conn_gen,
        )

    @staticmethod
    def capabilities() -> dict[str, Any]:
        """Explicitly document Render relay trust boundaries."""
        return {
            "can_route_opaque_ciphertext": True,
            "supports_text_json_envelopes": True,
            "supports_binary_frames": False,
            "can_see_routing_metadata": True,
            "can_decrypt_application_payloads": False,
            "can_access_manual_password": False,
            "can_access_rotating_credentials": False,
            "can_execute_pc_commands": False,
            "can_access_pc_files": False,
        }
