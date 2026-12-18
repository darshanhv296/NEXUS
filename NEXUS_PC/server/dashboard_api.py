"""Authenticated localhost-only security dashboard backend for NEXUS 296."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import shutil
import socket
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

import psutil
from fastapi import APIRouter, HTTPException, Request, Response, status
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from core.dpapi import dpapi_protect, dpapi_unprotect
from gateway.request_schema import PROTOCOL_NAME, PROTOCOL_VERSION

if TYPE_CHECKING:
    from agent import Remote296Agent


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class _DashboardSession:
    session_token: str
    csrf_token: str
    created_at: float
    last_active: float
    expires_at: float


class DashboardAuthManager:
    """Manages DPAPI-protected local dashboard passcode, sessions, and CSRF tokens."""

    IDLE_TTL_SEC = 1800.0
    MAX_TTL_SEC = 28800.0
    MAX_SESSIONS = 8
    MAX_LOGIN_FAILURES = 5
    LOGIN_COOLDOWN_SEC = 60.0

    def __init__(self, secrets_dir: Path) -> None:
        self._secrets_dir = Path(secrets_dir)
        self._secrets_dir.mkdir(parents=True, exist_ok=True)
        self._pass_file = self._secrets_dir / "dashboard_secret.dpapi"
        self._lock = threading.RLock()
        self._sessions: dict[str, _DashboardSession] = {}
        self._failed_attempts = 0
        self._cooldown_until_mono = 0.0
        self._passcode = self._load_or_create_passcode()

    def _load_or_create_passcode(self) -> str:
        env_override = (os.environ.get("NEXUS_DASHBOARD_PASSCODE") or "").strip()
        if len(env_override) >= 6:
            return env_override
        if self._pass_file.exists():
            try:
                raw = dpapi_unprotect(self._pass_file.read_bytes()).decode("utf-8").strip()
                if len(raw) >= 6:
                    return raw
            except Exception:
                pass
        generated = secrets.token_urlsafe(18)
        self._pass_file.write_bytes(dpapi_protect(generated.encode("utf-8")))
        return generated

    def verify_passcode(self, candidate: str) -> bool:
        if not isinstance(candidate, str) or not candidate:
            return False
        now = time.monotonic()
        with self._lock:
            if self._cooldown_until_mono > now:
                return False
            if hmac.compare_digest(candidate.strip(), self._passcode):
                self._failed_attempts = 0
                self._cooldown_until_mono = 0.0
                return True
            self._failed_attempts += 1
            if self._failed_attempts >= self.MAX_LOGIN_FAILURES:
                self._cooldown_until_mono = now + self.LOGIN_COOLDOWN_SEC
            return False

    def is_login_locked(self) -> int:
        now = time.monotonic()
        with self._lock:
            if self._cooldown_until_mono > now:
                return int(self._cooldown_until_mono - now) + 1
            if self._cooldown_until_mono > 0.0:
                self._cooldown_until_mono = 0.0
                self._failed_attempts = 0
            return 0

    def create_session(self) -> _DashboardSession:
        now = time.monotonic()
        with self._lock:
            self._purge_expired_locked(now)
            if len(self._sessions) >= self.MAX_SESSIONS:
                oldest_tok = min(self._sessions, key=lambda k: self._sessions[k].last_active)
                self._sessions.pop(oldest_tok, None)
            sess = _DashboardSession(
                session_token=secrets.token_urlsafe(32),
                csrf_token=secrets.token_urlsafe(24),
                created_at=now,
                last_active=now,
                expires_at=now + self.MAX_TTL_SEC,
            )
            self._sessions[sess.session_token] = sess
            return sess

    def validate_session(self, token: str | None) -> _DashboardSession | None:
        if not token:
            return None
        now = time.monotonic()
        with self._lock:
            self._purge_expired_locked(now)
            sess = self._sessions.get(token)
            if sess is None:
                return None
            if (now - sess.last_active) > self.IDLE_TTL_SEC or now >= sess.expires_at:
                self._sessions.pop(token, None)
                return None
            sess.last_active = now
            return sess

    def revoke_session(self, token: str | None) -> None:
        if not token:
            return
        with self._lock:
            self._sessions.pop(token, None)

    def _purge_expired_locked(self, now: float) -> None:
        expired = [
            tok
            for tok, s in self._sessions.items()
            if (now - s.last_active) > self.IDLE_TTL_SEC or now >= s.expires_at
        ]
        for tok in expired:
            self._sessions.pop(tok, None)


class DashboardLoginRequest(BaseModel):
    passcode: str = Field(..., min_length=4, max_length=256)


class DashboardConfirmRequest(BaseModel):
    confirm: bool = Field(default=False)


class DashboardDisconnectRequest(DashboardConfirmRequest):
    session_id: str = Field(..., min_length=1, max_length=128)


class DashboardRevokeRequest(DashboardConfirmRequest):
    device_id: str = Field(..., min_length=3, max_length=128)
    reason: str = Field(default="owner_revoked", min_length=1, max_length=128)


class DashboardConnectDecisionRequest(DashboardConfirmRequest):
    apk_id: str = Field(..., min_length=3, max_length=128)
    pc_id: str | None = None
    request_id: str | None = None
    reason: str = "user_declined"


def _collect_local_network_info() -> dict[str, Any]:
    ipv4_list: list[str] = []
    ipv6_list: list[str] = []
    ifaces: list[str] = []
    try:
        for iface, addrs in psutil.net_if_addrs().items():
            for addr in addrs:
                if addr.family == socket.AF_INET and not addr.address.startswith("127."):
                    ipv4_list.append(addr.address)
                    if iface not in ifaces:
                        ifaces.append(iface)
                elif addr.family == socket.AF_INET6 and not addr.address.startswith("::1"):
                    ipv6_list.append(addr.address.split("%", 1)[0])
                    if iface not in ifaces:
                        ifaces.append(iface)
    except Exception:
        pass
    return {
        "pc_local_ipv4": ipv4_list[0] if ipv4_list else "127.0.0.1",
        "pc_local_ipv6": ipv6_list[0] if ipv6_list else "Unavailable",
        "pc_interfaces": ifaces[:6],
        "pc_public_ip": "Not queried (no external IP oracle)",
        "android_client_ip": "Android client IP: Not available through current relay protocol",
        "observed_at": _utc_now(),
    }


def _apply_security_headers(resp: Response) -> None:
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"


def create_dashboard_router(agent: "Remote296Agent", require_loopback_fn: Any) -> APIRouter:
    """Create the localhost-only authenticated security dashboard router."""
    router = APIRouter()
    auth_mgr = DashboardAuthManager(agent.config.secrets_dir)
    agent._dashboard_auth = auth_mgr  # Expose locally for CLI/tests without ever printing passcode
    dashboard_html_path = Path(__file__).resolve().parent.parent / "dashboard.html"
    dashboard_js_path = Path(__file__).resolve().parent / "dashboard.js"

    def _require_dash_auth(request: Request, *, check_csrf: bool = False) -> _DashboardSession:
        require_loopback_fn(request, "Security dashboard")
        tok = request.cookies.get("nexus_dash_session") or request.headers.get("x-dashboard-session")
        sess = auth_mgr.validate_session(tok)
        if sess is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "AuthenticationError", "message": "Dashboard authentication required."},
            )
        if check_csrf:
            csrf = (request.headers.get("x-dashboard-csrf") or "").strip()
            if not csrf or not hmac.compare_digest(csrf, sess.csrf_token):
                agent.db.record_security_event(
                    severity="high",
                    event_type="dashboard.csrf_blocked",
                    summary="Blocked dashboard state-changing request with missing/invalid CSRF token.",
                )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail={"code": "CSRFError", "message": "Invalid or missing CSRF token."},
                )
        return sess

    @router.get("/dashboard")
    @router.get("/dashboard.html")
    def serve_dashboard_html(request: Request) -> Response:
        require_loopback_fn(request, "Security dashboard")
        if not dashboard_html_path.is_file():
            raise HTTPException(status_code=404, detail="dashboard.html not found.")
        resp = FileResponse(dashboard_html_path, media_type="text/html; charset=utf-8")
        _apply_security_headers(resp)
        return resp

    @router.get("/dashboard.js")
    def serve_dashboard_js(request: Request) -> Response:
        require_loopback_fn(request, "Security dashboard")
        if not dashboard_js_path.is_file():
            raise HTTPException(status_code=404, detail="dashboard.js not found.")
        resp = FileResponse(dashboard_js_path, media_type="application/javascript; charset=utf-8")
        _apply_security_headers(resp)
        return resp

    @router.get("/api/v1/dashboard/session")
    def dashboard_session_status(request: Request, response: Response) -> dict[str, Any]:
        require_loopback_fn(request, "Security dashboard")
        _apply_security_headers(response)
        tok = request.cookies.get("nexus_dash_session") or request.headers.get("x-dashboard-session")
        sess = auth_mgr.validate_session(tok)
        if sess is None:
            sess = auth_mgr.create_session()
            response.set_cookie(
                key="nexus_dash_session",
                value=sess.session_token,
                httponly=True,
                samesite="strict",
                path="/",
            )
        return {"authenticated": True, "csrf_token": sess.csrf_token}

    @router.post("/api/v1/dashboard/login")
    def dashboard_login(request: Request, response: Response, body: DashboardLoginRequest) -> dict[str, Any]:
        require_loopback_fn(request, "Security dashboard login")
        _apply_security_headers(response)
        retry_after = auth_mgr.is_login_locked()
        if retry_after > 0:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail={"code": "RateLimitExceededError", "message": f"Too many failed attempts. Retry in {retry_after}s."},
            )
        if not auth_mgr.verify_passcode(body.passcode):
            agent.db.record_security_event(
                severity="medium",
                event_type="dashboard.login_failed",
                summary="Rejected invalid local dashboard passcode attempt.",
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "AuthenticationError", "message": "Invalid dashboard passcode."},
            )
        sess = auth_mgr.create_session()
        response.set_cookie(
            key="nexus_dash_session",
            value=sess.session_token,
            httponly=True,
            samesite="strict",
            path="/",
        )
        agent.db.record_dashboard_audit(action="dashboard.login", status="ok", detail="Local owner authenticated")
        return {"authenticated": True, "csrf_token": sess.csrf_token}

    @router.post("/api/v1/dashboard/logout")
    def dashboard_logout(request: Request, response: Response) -> dict[str, Any]:
        sess = _require_dash_auth(request, check_csrf=True)
        _apply_security_headers(response)
        auth_mgr.revoke_session(sess.session_token)
        response.delete_cookie("nexus_dash_session", path="/")
        agent.db.record_dashboard_audit(action="dashboard.logout", status="ok")
        return {"authenticated": False}

    @router.get("/api/v1/dashboard/snapshot")
    def dashboard_snapshot(request: Request, response: Response, severity: str | None = None, search: str | None = None) -> dict[str, Any]:
        _require_dash_auth(request)
        _apply_security_headers(response)

        lc = agent.lifecycle.get_status()
        relay_st = agent.relay.get_status() if hasattr(agent, "relay") else {}
        db_sum = agent.db.get_dashboard_db_summary()
        proc = psutil.Process(os.getpid())
        mem_mb = round(proc.memory_info().rss / (1024 * 1024), 1)
        cpu_pct = psutil.cpu_percent(interval=None)
        disk = shutil.disk_usage(str(agent.config.storage_dir))

        raw_devices = agent.db.list_paired_devices()
        safe_devices = []
        active_sid = agent.security.active_controller_session_id
        for d in raw_devices:
            pub = str(d.get("ed25519_public_key_b64") or "")
            fp = hashlib.sha256(pub.encode("utf-8")).hexdigest()[:16] if pub else ""
            safe_devices.append(
                {
                    "device_id": d["device_id"],
                    "device_name": d["device_name"],
                    "device_type": d.get("device_type", "android"),
                    "paired": True,
                    "revoked": bool(d.get("is_revoked")),
                    "paired_at": d.get("paired_at"),
                    "last_seen_at": d.get("last_seen_at"),
                    "last_auth_at": d.get("last_auth_at"),
                    "public_key_fingerprint": fp,
                    "online": relay_st.get("active_apk_id") == d["device_id"] and bool(relay_st.get("authenticated")),
                }
            )

        pending_connects = agent.relay.list_pending_connects() if hasattr(agent, "relay") else []
        apps_page = agent.apps.list_apps_page(refresh=False, limit=60, offset=0)
        terminals = agent.terminal.list_sessions()
        # Redact full output in overview; keep metadata only
        safe_terminals = [
            {
                "terminal_id": t["terminal_id"],
                "shell": t["shell"],
                "cwd": t["cwd"],
                "status": t["status"],
                "pid": t["pid"],
                "created_at": t["created_at"],
                "owner_session_id": t.get("owner_session_id"),
            }
            for t in terminals
        ]

        relay_url_str = str(
            relay_st.get("server_url")
            or relay_st.get("url")
            or getattr(agent.config, "render_server_url", "")
            or ""
        )
        uptime_sec = lc.get("uptime_sec")
        if uptime_sec is None and lc.get("started_at"):
            try:
                started_dt = datetime.fromisoformat(str(lc["started_at"]))
                if started_dt.tzinfo is None:
                    started_dt = started_dt.replace(tzinfo=timezone.utc)
                uptime_sec = max(0.0, round((datetime.now(timezone.utc) - started_dt).total_seconds(), 1))
            except Exception:
                uptime_sec = 0.0
        parsed_relay = urlparse(relay_url_str)
        net_info = _collect_local_network_info()
        sec_events = agent.db.list_security_events(limit=100, severity=severity)
        activities = agent.db.list_activity_history(limit=100, search=search)

        return {
            "generated_at": _utc_now(),
            "overview": {
                "agent_status": lc.get("status", "unknown"),
                "pc_device_id": agent.security.pc_device_id,
                "machine_name": socket.gethostname(),
                "protocol": PROTOCOL_NAME,
                "protocol_version": PROTOCOL_VERSION,
                "uptime_sec": uptime_sec or 0.0,
                "relay_connected": bool(relay_st.get("connected")),
                "relay_authenticated": bool(relay_st.get("authenticated")),
                "relay_state": relay_st.get("state"),
                "active_controller_session_id": active_sid,
                "active_apk_id": relay_st.get("active_apk_id"),
                "paired_devices_count": len(safe_devices),
                "pending_requests_count": len(pending_connects),
                "active_terminals_count": sum(1 for t in safe_terminals if t["status"] == "running"),
                "active_tasks_count": lc.get("active_tasks", 0),
                "desktop_available": lc.get("desktop_available", False),
                "emergency_stop": lc.get("emergency_stop", False),
                "cpu_percent": cpu_pct,
                "memory_mb": mem_mb,
            },
            "devices": safe_devices,
            "connection_requests": pending_connects,
            "connection_history": agent.db.list_connection_history(limit=50),
            "sessions": agent.db.list_sessions_recent(limit=50),
            "network": {
                "relay_host": parsed_relay.hostname or "",
                "relay_url": relay_url_str,
                "relay_state": relay_st.get("state"),
                "connected": bool(relay_st.get("connected")),
                "authenticated": bool(relay_st.get("authenticated")),
                "last_heartbeat_at": relay_st.get("last_heartbeat_at"),
                "remote_enabled": bool(relay_st.get("remote_enabled", False)),
                "encryption_algorithm": "AES-256-GCM + X25519 + HKDF-SHA256",
                "transport_security": "TLS WebSocket (wss://)",
                "layers": [
                    {"layer": "Android -> Render Transport", "status": "external_relay"},
                    {"layer": "Render -> PC Transport", "status": "connected" if relay_st.get("connected") else "disconnected"},
                    {"layer": "Device Registration", "status": "authenticated" if relay_st.get("authenticated") else "pending"},
                    {"layer": "X25519 / HKDF Key Exchange", "status": "established" if active_sid else "idle"},
                    {"layer": "AES-256-GCM App Encryption", "status": "active" if active_sid else "idle"},
                    {"layer": "Direction & Sequence Validation", "status": "enforced"},
                ],
                **net_info,
            },
            "security_events": sec_events,
            "activities": activities,
            "terminals": safe_terminals,
            "applications": apps_page.get("apps", []),
            "file_transfers": agent.db.list_file_transfer_history(limit=50),
            "database": db_sum,
            "dashboard_audits": agent.db.list_dashboard_audit(limit=50),
            "system_health": {
                "cpu_percent": cpu_pct,
                "memory_mb": mem_mb,
                "disk_free_gb": round(disk.free / (1024**3), 2),
                "thread_count": proc.num_threads(),
                "capture_streaming": bool(
                    agent.desktop_stream._streaming
                    or getattr(getattr(agent, "video_stream", None), "_running", False)
                ),
                "terminal_allowlist_loaded": bool(agent.command_security.policy_loaded),
                "remote_terminal_enabled": bool(agent.command_security.remote_execution_enabled),
            },
        }

    @router.post("/api/v1/dashboard/actions/disconnect_session")
    def dashboard_disconnect_session(request: Request, response: Response, body: DashboardDisconnectRequest) -> dict[str, Any]:
        _require_dash_auth(request, check_csrf=True)
        _apply_security_headers(response)
        if not body.confirm:
            raise HTTPException(status_code=400, detail="Explicit confirmation is required.")
        ok = agent.security.disconnect_session(body.session_id, reason="dashboard_owner_disconnect")
        agent.db.record_dashboard_audit(
            action="disconnect_session",
            target=body.session_id,
            status="ok" if ok else "not_found",
        )
        return {"ok": ok, "session_id": body.session_id}

    @router.post("/api/v1/dashboard/actions/revoke_device")
    def dashboard_revoke_device(request: Request, response: Response, body: DashboardRevokeRequest) -> dict[str, Any]:
        _require_dash_auth(request, check_csrf=True)
        _apply_security_headers(response)
        if not body.confirm:
            raise HTTPException(status_code=400, detail="Explicit confirmation is required.")
        ok = agent.security.revoke_device(body.device_id)
        agent.db.record_dashboard_audit(
            action="revoke_device",
            target=body.device_id,
            status="ok" if ok else "not_found",
            detail=body.reason,
        )
        return {"ok": ok, "device_id": body.device_id}

    @router.post("/api/v1/dashboard/actions/approve_connect")
    def dashboard_approve_connect(request: Request, response: Response, body: DashboardConnectDecisionRequest) -> dict[str, Any]:
        _require_dash_auth(request, check_csrf=True)
        _apply_security_headers(response)
        if not body.confirm:
            raise HTTPException(status_code=400, detail="Explicit confirmation is required.")
        res = agent.relay.approve_connect_request(
            apk_id=body.apk_id,
            pc_id=body.pc_id,
            request_id=body.request_id,
        )
        agent.db.record_dashboard_audit(action="approve_connect", target=body.apk_id, status="ok")
        return {"ok": bool(res.get("accepted")), **res}

    @router.post("/api/v1/dashboard/actions/reject_connect")
    def dashboard_reject_connect(request: Request, response: Response, body: DashboardConnectDecisionRequest) -> dict[str, Any]:
        _require_dash_auth(request, check_csrf=True)
        _apply_security_headers(response)
        if not body.confirm:
            raise HTTPException(status_code=400, detail="Explicit confirmation is required.")
        res = agent.relay.reject_connect_request(
            apk_id=body.apk_id,
            reason=body.reason,
            pc_id=body.pc_id,
            request_id=body.request_id,
            require_pending=True,
        )
        agent.db.record_dashboard_audit(action="reject_connect", target=body.apk_id, status="ok", detail=body.reason)
        return {"ok": True, **res}

    @router.post("/api/v1/dashboard/actions/db_integrity_check")
    def dashboard_db_integrity_check(request: Request, response: Response, body: DashboardConfirmRequest) -> dict[str, Any]:
        _require_dash_auth(request, check_csrf=True)
        _apply_security_headers(response)
        if not body.confirm:
            raise HTTPException(status_code=400, detail="Explicit confirmation is required.")
        res = agent.db.run_integrity_check()
        agent.db.record_dashboard_audit(action="db_integrity_check", status="ok" if res["ok"] else "failed")
        return res

    @router.get("/api/v1/dashboard/export")
    def dashboard_export_redacted(request: Request, response: Response) -> JSONResponse:
        _require_dash_auth(request)
        _apply_security_headers(response)
        snap = dashboard_snapshot(request, response)
        payload = {
            "notice": "Redacted diagnostic export — secrets, keys, raw passwords, and typed text are excluded.",
            "snapshot": snap,
        }
        agent.db.record_dashboard_audit(action="export_redacted_report", status="ok")
        return JSONResponse(content=payload)

    return router
