"""Fixed REMOTE296 (v2.0) protocol schemas for HTTP, WebSocket, and LocalAdapter."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


PROTOCOL_NAME = "REMOTE296"
PROTOCOL_VERSION = "2.0"

EVENT_TYPES = {
    "screen.frame",
    "screen.frame_chunk",
    "video.config",
    "video.frame",
    "video.frame_chunk",
    "desktop.changed",
    "task.progress",
    "task.completed",
    "app.state_changed",
    "terminal.output",
    "terminal.state_changed",
    "connection.heartbeat",
    "security.event",
}


class RequestValidationError(ValueError):
    """Raised when an incoming request fails structural or protocol validation."""


@dataclass(frozen=True)
class AgentRequest:
    """Structured REMOTE296 v2.0 request envelope."""

    request_id: str
    action: str
    payload: dict[str, Any] = field(default_factory=dict)
    session_id: str | None = None
    confirmation_token: str | None = None
    protocol: str = PROTOCOL_NAME
    version: str = PROTOCOL_VERSION

    @property
    def operation(self) -> str:
        """Backward-compatible alias for V1 internal callers."""
        return self.action

    @classmethod
    def from_dict(cls, raw: Any, strict_protocol: bool = False) -> "AgentRequest":
        """Validate and parse a raw dictionary into an AgentRequest."""
        if not isinstance(raw, dict):
            raise RequestValidationError("Request must be a JSON object / dict.")

        protocol = raw.get("protocol", PROTOCOL_NAME if not strict_protocol else None)
        if protocol != PROTOCOL_NAME:
            raise RequestValidationError(f"Invalid protocol: expected {PROTOCOL_NAME!r}, got {protocol!r}.")

        version = raw.get("version", PROTOCOL_VERSION if not strict_protocol else None)
        if version != PROTOCOL_VERSION:
            raise RequestValidationError(f"Unsupported protocol version: expected {PROTOCOL_VERSION!r}, got {version!r}.")

        request_id = raw.get("request_id")
        if not isinstance(request_id, str) or not request_id.strip() or len(request_id) > 128:
            raise RequestValidationError("request_id must be a non-empty string (<= 128 chars).")

        action = raw.get("action") if "action" in raw else raw.get("operation")
        if not isinstance(action, str) or not action.strip():
            raise RequestValidationError("action must be a non-empty string.")

        session_id = raw.get("session_id")
        if session_id is not None and not isinstance(session_id, str):
            raise RequestValidationError("session_id must be a string or null.")

        payload = raw.get("payload", {})
        if payload is None:
            payload = {}
        if not isinstance(payload, dict):
            raise RequestValidationError("payload must be a dictionary.")

        confirmation_token = raw.get("confirmation_token")
        if confirmation_token is not None and not isinstance(confirmation_token, str):
            raise RequestValidationError("confirmation_token must be a string or null.")

        return cls(
            request_id=request_id.strip(),
            action=action.strip(),
            payload=payload,
            session_id=session_id,
            confirmation_token=confirmation_token,
            protocol=protocol,
            version=version,
        )


@dataclass(frozen=True)
class AgentResponse:
    """Standardized REMOTE296 v2.0 response envelope."""

    request_id: str
    ok: bool
    action: str
    data: dict[str, Any] | list[Any] | None = None
    error: dict[str, str] | None = None
    protocol: str = PROTOCOL_NAME
    version: str = PROTOCOL_VERSION
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    @property
    def operation(self) -> str:
        return self.action

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol": self.protocol,
            "version": self.version,
            "request_id": self.request_id,
            "ok": self.ok,
            "action": self.action,
            "data": self.data,
            "error": self.error,
            "timestamp": self.timestamp,
        }


@dataclass(frozen=True)
class EventMessage:
    """Standardized REMOTE296 v2.0 server-pushed WebSocket event."""

    event_type: str
    data: dict[str, Any]
    protocol: str = PROTOCOL_NAME
    version: str = PROTOCOL_VERSION
    type: str = "event"
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def __post_init__(self) -> None:
        if self.event_type not in EVENT_TYPES:
            raise RequestValidationError(f"Unsupported event_type: {self.event_type!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol": self.protocol,
            "version": self.version,
            "type": self.type,
            "event_type": self.event_type,
            "data": self.data,
            "timestamp": self.timestamp,
        }
