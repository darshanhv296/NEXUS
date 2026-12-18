"""FastAPI HTTP control server for NEXUS (default port 29600)."""

from __future__ import annotations

import base64
from urllib.parse import urlparse
from typing import TYPE_CHECKING, Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from core.crypto_channel import CryptoChannelError
from core.manual_auth import ManualAuthError
from core.rotating_auth import RotatingCredentialError
from core.security import (
    AuthenticationError,
    ControllerBusyError,
    RateLimitExceededError,
    RemoteDisabledError,
)
from engines.desktop_capture import DesktopUnavailableError
from gateway.request_schema import PROTOCOL_NAME, PROTOCOL_VERSION
from server.dashboard_api import create_dashboard_router
from server.relay_client import PendingConnectExpiredError, PendingConnectValidationError

if TYPE_CHECKING:
    from agent import Remote296Agent


class PairingCompleteRequest(BaseModel):
    device_id: str = Field(..., min_length=3, max_length=128)
    device_name: str = Field(..., min_length=1, max_length=128)
    pairing_code: str = Field(..., min_length=4, max_length=64)
    ed25519_public_key_b64: str = Field(default="")


class AuthSessionRequest(BaseModel):
    device_id: str = Field(..., min_length=3, max_length=128)
    device_secret: str = Field(..., min_length=8, max_length=256)


class HandshakeInitiateRequest(BaseModel):
    device_id: str = Field(..., min_length=3, max_length=128)
    client_nonce: str = Field(..., min_length=8, max_length=128)


class HandshakeCompleteRequest(BaseModel):
    session_id: str = Field(..., min_length=4, max_length=128)
    device_id: str = Field(..., min_length=3, max_length=128)
    client_x25519_pub_b64: str
    client_signature_b64: str
    encrypted_credentials: dict[str, Any]


class RemoteActionRequest(BaseModel):
    protocol: str = Field(default=PROTOCOL_NAME)
    version: str = Field(default=PROTOCOL_VERSION)
    request_id: str = Field(..., min_length=1, max_length=128)
    session_id: str | None = Field(default=None)
    action: str = Field(..., min_length=1, max_length=128)
    payload: dict[str, Any] = Field(default_factory=dict)
    confirmation_token: str | None = Field(default=None)


class RelayConnectDecisionRequest(BaseModel):
    apk_id: str = Field(..., min_length=3, max_length=128)
    pc_id: str | None = Field(default=None, min_length=1, max_length=128)
    request_id: str | None = Field(default=None, min_length=1, max_length=128)


class RelayConnectRejectRequest(RelayConnectDecisionRequest):
    reason: str = Field(default="user_declined", min_length=1, max_length=128)


def create_http_app(agent: "Remote296Agent") -> FastAPI:
    """Build the FastAPI HTTP application bound to an active Remote296Agent."""
    app = FastAPI(
        title="NEXUS Control Server API",
        version=PROTOCOL_VERSION,
        description="PC-First headless Windows control server for NEXUS.",
        openapi_url="/api/v1/openapi.json",
    )

    def _require_session(
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "AuthenticationError", "message": "Missing Bearer session token."},
            )
        token = authorization.split(" ", 1)[1].strip()
        try:
            return agent.security.validate_session_token(token)
        except RateLimitExceededError as exc:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail={"code": "RateLimitExceededError", "message": str(exc)},
            ) from exc
        except AuthenticationError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "AuthenticationError", "message": str(exc)},
            ) from exc

    @app.get("/health")
    def health() -> dict[str, Any]:
        st = agent.lifecycle.get_status()
        return {
            "protocol": PROTOCOL_NAME,
            "version": PROTOCOL_VERSION,
            "status": st["status"],
            "desktop_available": st["desktop_available"],
            "active_tasks": st["active_tasks"],
            "input_enabled": st["input_enabled"],
            "emergency_stop": st["emergency_stop"],
        }

    @app.post("/api/v1/pairing/initiate")
    def pairing_initiate(request: Request) -> dict[str, Any]:
        _require_loopback(request, "Pairing initiation")
        return agent.security.initiate_pairing()

    @app.post("/api/v1/pairing/complete")
    def pairing_complete(body: PairingCompleteRequest) -> dict[str, Any]:
        try:
            return agent.security.complete_pairing(
                device_id=body.device_id,
                device_name=body.device_name,
                pairing_code=body.pairing_code,
                ed25519_public_key_b64=body.ed25519_public_key_b64,
            )
        except RateLimitExceededError as exc:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail={"code": "RateLimitExceededError", "message": str(exc)},
            ) from exc
        except (AuthenticationError, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": type(exc).__name__, "message": str(exc)},
            ) from exc

    @app.post("/api/v1/auth/session")
    def auth_session(body: AuthSessionRequest) -> dict[str, Any]:
        if agent.config.app_encryption_enabled:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "code": "EncryptionRequiredError",
                    "message": "Legacy /api/v1/auth/session is disabled when APP_ENCRYPTION_ENABLED=true.",
                },
            )
        try:
            return agent.security.create_session(device_id=body.device_id, device_secret=body.device_secret)
        except ControllerBusyError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={"code": "ControllerBusyError", "message": str(exc)},
            ) from exc
        except RemoteDisabledError as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"code": "RemoteDisabledError", "message": str(exc)},
            ) from exc
        except RateLimitExceededError as exc:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail={"code": "RateLimitExceededError", "message": str(exc)},
            ) from exc
        except AuthenticationError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "AuthenticationError", "message": str(exc)},
            ) from exc

    @app.post("/api/v1/auth/handshake/initiate")
    def handshake_initiate(body: HandshakeInitiateRequest) -> dict[str, Any]:
        try:
            return agent.security.initiate_handshake(device_id=body.device_id, client_nonce=body.client_nonce)
        except ControllerBusyError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail={"code": "ControllerBusyError", "message": str(exc)}) from exc
        except RemoteDisabledError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail={"code": "RemoteDisabledError", "message": str(exc)}) from exc
        except (AuthenticationError, ValueError) as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail={"code": type(exc).__name__, "message": str(exc)}) from exc

    @app.post("/api/v1/auth/handshake/complete")
    def handshake_complete(body: HandshakeCompleteRequest) -> dict[str, Any]:
        try:
            return agent.security.complete_handshake(
                session_id=body.session_id,
                device_id=body.device_id,
                client_x25519_pub_b64=body.client_x25519_pub_b64,
                client_signature_b64=body.client_signature_b64,
                encrypted_credentials=body.encrypted_credentials,
            )
        except ControllerBusyError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail={"code": "ControllerBusyError", "message": str(exc)}) from exc
        except RemoteDisabledError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail={"code": "RemoteDisabledError", "message": str(exc)}) from exc
        except (AuthenticationError, ManualAuthError, RotatingCredentialError, CryptoChannelError) as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail={"code": type(exc).__name__, "message": str(exc)}) from exc

    @app.post("/api/v1/secure/action")
    def execute_encrypted_action(
        envelope: dict[str, Any],
        sess: dict[str, Any] = Depends(_require_session),
    ) -> JSONResponse:
        try:
            channel = agent.security.get_session_channel(sess["session_id"])
            req_dict = channel.decrypt_message(envelope)
            req_dict["session_id"] = sess["session_id"]
            resp = agent.adapter.handle_request(req_dict, strict_protocol=True)
            enc_resp = channel.encrypt_message(resp.to_dict())
            return JSONResponse(content=enc_resp, status_code=status.HTTP_200_OK)
        except CryptoChannelError as exc:
            agent.security.disconnect_and_lock(reason="invalid_crypto_message")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "CryptoChannelError", "message": str(exc)},
            ) from exc

    @app.post("/api/v1/auth/disconnect")
    def auth_disconnect(sess: dict[str, Any] = Depends(_require_session)) -> dict[str, Any]:
        closed = agent.security.disconnect_session(sess["session_id"])
        return {"disconnected": closed, "session_id": sess["session_id"]}

    @app.get("/api/v1/session")
    def get_session(sess: dict[str, Any] = Depends(_require_session)) -> dict[str, Any]:
        return {
            "session_id": sess["session_id"],
            "device_id": sess["device_id"],
            "status": sess["status"],
            "expires_at": sess["expires_at"],
            "last_heartbeat_at": sess["last_heartbeat_at"],
            "input_enabled": agent.permissions.input_enabled,
            "emergency_stop": agent.permissions.emergency_stop_active,
        }

    @app.post("/api/v1/action")
    async def execute_action(
        request: Request,
        body: RemoteActionRequest,
        sess: dict[str, Any] = Depends(_require_session),
        x_request_timestamp: str | None = Header(default=None),
        x_request_signature: str | None = Header(default=None),
    ) -> JSONResponse:
        if agent.config.app_encryption_enabled:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "code": "EncryptionRequiredError",
                    "message": "Plaintext /api/v1/action is disabled when APP_ENCRYPTION_ENABLED=true. Use /api/v1/secure/action.",
                },
            )
        if body.session_id is not None and body.session_id != sess["session_id"]:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "AuthenticationError", "message": "session_id mismatch with Bearer token."},
            )

        if x_request_signature is not None or x_request_timestamp is not None:
            if not x_request_signature or not x_request_timestamp:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail={"code": "AuthenticationError", "message": "Both X-Request-Timestamp and X-Request-Signature are required."},
                )
            raw_bytes = await request.body()
            try:
                agent.security.verify_hmac_signature(
                    device_id=sess["device_id"],
                    timestamp_str=x_request_timestamp,
                    payload_bytes=raw_bytes,
                    signature_hex=x_request_signature,
                )
            except AuthenticationError as exc:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail={"code": "AuthenticationError", "message": str(exc)},
                ) from exc

        req_dict = body.model_dump()
        req_dict["session_id"] = sess["session_id"]
        resp = agent.adapter.handle_request(req_dict, strict_protocol=True)
        return JSONResponse(content=resp.to_dict(), status_code=status.HTTP_200_OK)

    @app.get("/api/v1/desktop/screenshot")
    def get_screenshot(
        max_width: int = 1280,
        max_height: int = 720,
        quality: int = 75,
        sess: dict[str, Any] = Depends(_require_session),
    ) -> Response:
        channel = None
        if agent.config.app_encryption_enabled:
            try:
                channel = agent.security.get_session_channel(sess["session_id"])
            except CryptoChannelError as exc:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail={"code": "CryptoChannelError", "message": str(exc)},
                ) from exc
        try:
            agent.permissions.check_operation("desktop.capture")
            frame = agent.desktop_capture.capture_frame(
                max_width=max_width,
                max_height=max_height,
                quality=quality,
                image_format="JPEG",
            )
            if channel is not None:
                payload = {
                    "protocol": PROTOCOL_NAME,
                    "version": PROTOCOL_VERSION,
                    "type": "desktop.screenshot",
                    "session_id": sess["session_id"],
                    "width": frame.width,
                    "height": frame.height,
                    "source_width": frame.source_width,
                    "source_height": frame.source_height,
                    "format": frame.image_format,
                    "timestamp": frame.timestamp,
                    "bytes": len(frame.data),
                    "image_base64": base64.b64encode(frame.data).decode("ascii"),
                }
                return JSONResponse(content=channel.encrypt_message(payload), status_code=status.HTTP_200_OK)
            return Response(content=frame.data, media_type="image/jpeg")
        except DesktopUnavailableError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail={"code": "DesktopUnavailableError", "message": str(exc)},
            ) from exc
        except Exception as exc:
            if "PermissionDenied" in type(exc).__name__ or isinstance(exc, PermissionError):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail={"code": type(exc).__name__, "message": str(exc)},
                ) from exc
            raise

    def _require_loopback(request: Request, action_label: str) -> None:
        """Restrict local administrative endpoints to loopback clients with strict Host & Origin checks."""
        client_host = request.client.host if request.client else "unknown"
        if client_host not in ("127.0.0.1", "::1", "localhost", "testclient"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "code": "PermissionDeniedError",
                    "message": f"{action_label} is restricted to loopback clients (127.0.0.1 / ::1).",
                },
            )
        host_hdr = (request.headers.get("host") or "").strip().lower()
        if host_hdr:
            host_only = host_hdr.split("]", 1)[0].lstrip("[") if host_hdr.startswith("[") else host_hdr.split(":", 1)[0]
            if host_only not in ("127.0.0.1", "::1", "localhost", "testserver"):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail={"code": "PermissionDeniedError", "message": "Invalid Host header for local endpoint."},
                )
        for hdr_name in ("origin", "referer"):
            hdr_val = (request.headers.get(hdr_name) or "").strip()
            if hdr_val and hdr_val.lower() != "null":
                parsed_host = (urlparse(hdr_val).hostname or "").lower()
                if parsed_host not in ("127.0.0.1", "::1", "localhost"):
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail={"code": "PermissionDeniedError", "message": f"Cross-origin {hdr_name} rejected for local endpoint."},
                    )

    @app.get("/api/v1/relay/connect/pending")
    def relay_connect_pending(request: Request) -> dict[str, Any]:
        _require_loopback(request, "Pending connection listing")
        pending = agent.relay.list_pending_connects()
        return {
            "pc_device_id": agent.security.pc_device_id,
            "count": len(pending),
            "pending": pending,
        }

    @app.post("/api/v1/relay/connect/approve")
    def relay_connect_approve(request: Request, body: RelayConnectDecisionRequest) -> dict[str, Any]:
        _require_loopback(request, "Connection approval")
        apk_id = body.apk_id.strip()
        if not apk_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={"code": "ValidationError", "message": "apk_id must not be blank."},
            )
        try:
            res = agent.relay.approve_connect_request(
                apk_id=apk_id,
                pc_id=body.pc_id.strip() if body.pc_id else None,
                request_id=body.request_id.strip() if body.request_id else None,
            )
            return {
                "ok": bool(res.get("accepted")),
                "apk_id": apk_id,
                "accepted": bool(res.get("accepted")),
                "reused": bool(res.get("reused", False)),
                "reason": res.get("reason"),
            }
        except PendingConnectExpiredError as exc:
            raise HTTPException(
                status_code=status.HTTP_410_GONE,
                detail={"code": "PendingConnectExpiredError", "message": str(exc)},
            ) from exc
        except LookupError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "PendingConnectNotFoundError", "message": str(exc)},
            ) from exc
        except PendingConnectValidationError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={"code": "ValidationError", "message": str(exc)},
            ) from exc
        except RuntimeError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail={"code": "RelayUnavailableError", "message": str(exc)},
            ) from exc

    @app.post("/api/v1/relay/connect/reject")
    def relay_connect_reject(request: Request, body: RelayConnectRejectRequest) -> dict[str, Any]:
        _require_loopback(request, "Connection rejection")
        apk_id = body.apk_id.strip()
        if not apk_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={"code": "ValidationError", "message": "apk_id must not be blank."},
            )
        try:
            res = agent.relay.reject_connect_request(
                apk_id=apk_id,
                reason=body.reason.strip() or "user_declined",
                pc_id=body.pc_id.strip() if body.pc_id else None,
                request_id=body.request_id.strip() if body.request_id else None,
                require_pending=True,
            )
            return {
                "ok": True,
                "apk_id": apk_id,
                "rejected": bool(res.get("rejected", True)),
                "reason": res.get("reason"),
            }
        except PendingConnectExpiredError as exc:
            raise HTTPException(
                status_code=status.HTTP_410_GONE,
                detail={"code": "PendingConnectExpiredError", "message": str(exc)},
            ) from exc
        except LookupError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "PendingConnectNotFoundError", "message": str(exc)},
            ) from exc
        except PendingConnectValidationError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={"code": "ValidationError", "message": str(exc)},
            ) from exc

    app.include_router(create_dashboard_router(agent, _require_loopback))

    return app
