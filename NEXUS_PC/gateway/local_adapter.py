"""Local input gateway adapter for NEXUS.

Validates structured requests, enforces allowlisting, deduplication, permissions,
and dispatches to local engines. Future 296-STP transport layers will sit in front
of this adapter without modifying the underlying engines.
"""

from __future__ import annotations

import base64
from collections import OrderedDict
import logging
import threading
import time
from typing import Any, Callable

from core.audit import AuditLogger
from core.lifecycle import LifecycleManager
from core.command_security import CommandBlockedError
from core.permissions import FocusLostError, LOCAL_APPROVAL_ONLY_ACTIONS, OPERATION_SCOPES, PermissionDeniedError, PermissionManager
from core.security import AuthenticationError, SecurityManager
from engines.application_manager import ApplicationManager, ApplicationNotFoundError
from engines.command_runner import APPROVED_BUILD_TEST_TOOLS, CommandRunner, CommandValidationError
from engines.desktop_capture import DesktopCaptureEngine, DesktopStreamManager, DesktopUnavailableError
from engines.file_manager import FileManager
from engines.keyboard_engine import KeyboardEngine, KeyboardInjectionError, KeyboardValidationError
from engines.mouse_engine import MouseEngine, MouseValidationError
from engines.power_manager import PowerManager, PowerValidationError
from engines.project_manager import PathTraversalError, ProjectError, ProjectManager, ProjectNotFoundError
from engines.task_manager import DuplicateTaskError, TaskError, TaskManager
from engines.terminal_manager import TerminalError, TerminalManager
from engines.video_streamer import VideoStreamManager
from gateway.request_schema import AgentRequest, AgentResponse, RequestValidationError
from storage.database import Database


class DuplicateRequestError(ValueError):
    """Raised when a request_id has already been processed."""


def _require_str(payload: dict[str, Any], key: str) -> str:
    val = payload.get(key)
    if not isinstance(val, str) or not val.strip():
        raise RequestValidationError(f"Field '{key}' must be a non-empty string.")
    return val


def _require_int(payload: dict[str, Any], key: str) -> int:
    val = payload.get(key)
    if isinstance(val, bool) or not isinstance(val, int):
        raise RequestValidationError(f"Field '{key}' must be an integer.")
    return val


def _resolve_project_name_param(payload: dict[str, Any]) -> str:
    """Resolve canonical 'name' or backward-compatible 'project_name' alias, rejecting conflicts."""
    raw_name = payload.get("name")
    raw_proj = payload.get("project_name")
    norm_name = raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else None
    norm_proj = raw_proj.strip() if isinstance(raw_proj, str) and raw_proj.strip() else None
    if norm_name is not None and norm_proj is not None and norm_name != norm_proj:
        raise RequestValidationError("Conflicting 'name' and 'project_name' values.")
    resolved = norm_name or norm_proj
    if not resolved:
        raise RequestValidationError("Field 'name' must be a non-empty string.")
    return resolved


def _resolve_app_identifier(payload: dict[str, Any]) -> str:
    """Resolve canonical 'app_id' or backward-compatible 'app_name' alias, rejecting conflicts."""
    raw_id = payload.get("app_id")
    raw_name = payload.get("app_name")
    norm_id = raw_id.strip().lower() if isinstance(raw_id, str) and raw_id.strip() else None
    norm_name = raw_name.strip().lower() if isinstance(raw_name, str) and raw_name.strip() else None
    if norm_id is not None and norm_name is not None and norm_id != norm_name:
        raise RequestValidationError("Conflicting 'app_id' and 'app_name' values.")
    resolved = norm_id or norm_name
    if not resolved:
        raise RequestValidationError("Field 'app_id' must be a non-empty string.")
    return resolved


class LocalAdapter:
    """Central validated dispatcher for all local (and future remote) operations."""

    def __init__(
        self,
        db: Database,
        audit: AuditLogger,
        permissions: PermissionManager,
        lifecycle: LifecycleManager,
        desktop_capture: DesktopCaptureEngine,
        mouse: MouseEngine,
        keyboard: KeyboardEngine,
        apps: ApplicationManager,
        projects: ProjectManager,
        commands: CommandRunner,
        tasks: TaskManager,
        files: FileManager,
        power: PowerManager,
        desktop_stream: DesktopStreamManager | None = None,
        security: SecurityManager | None = None,
        terminal: TerminalManager | None = None,
        video_stream: VideoStreamManager | None = None,
    ) -> None:
        self._db = db
        self._audit = audit
        self._permissions = permissions
        self._lifecycle = lifecycle
        self._capture = desktop_capture
        self._stream = desktop_stream
        self._security = security
        self._mouse = mouse
        self._keyboard = keyboard
        self._apps = apps
        self._projects = projects
        self._commands = commands
        self._tasks = tasks
        self._files = files
        self._power = power
        self._terminal = terminal
        self._video_stream = video_stream
        self._logger = logging.getLogger("remote296.gateway")
        self._fast_dedup_lock = threading.Lock()
        self._fast_move_dedup: OrderedDict[str, float] = OrderedDict()
        self._last_move_audit_ts: float = 0.0
        self._move_audit_suppressed: int = 0

        self._handlers: dict[str, Callable[[AgentRequest], Any]] = {
            "agent.status": lambda _r: self._lifecycle.get_status(),
            "agent.audit": lambda r: {"entries": self._audit.recent(limit=int(r.payload.get("limit", 50)))},
            "auth.session_status": self._op_session_status,
            "auth.heartbeat": self._op_session_heartbeat,
            "auth.disconnect": self._op_session_disconnect,
            "desktop.capture": self._op_desktop_capture,
            "desktop.capture_to_file": self._op_desktop_capture_to_file,
            "desktop.stream_start": self._op_stream_start,
            "desktop.stream_stop": self._op_stream_stop,
            "video.stream_start": self._op_video_start,
            "video.stream_stop": self._op_video_stop,
            "video.request_keyframe": self._op_video_keyframe,
            "desktop.display_info": lambda _r: self._capture.get_display_info(),
            "mouse.move": lambda r: self._mouse.move(
                r.payload.get("x"),
                r.payload.get("y"),
                expected_hwnd=r.payload.get("expected_hwnd"),
                norm_x=r.payload.get("norm_x"),
                norm_y=r.payload.get("norm_y"),
                screen_id=r.payload.get("screen_id", 0),
                dx=r.payload.get("dx"),
                dy=r.payload.get("dy"),
                source_width=r.payload.get("source_width") or r.payload.get("frame_width"),
                source_height=r.payload.get("source_height") or r.payload.get("frame_height"),
            ),
            "mouse.move_relative": lambda r: self._mouse.move_relative(
                dx=_require_int(r.payload, "dx"),
                dy=_require_int(r.payload, "dy"),
                expected_hwnd=r.payload.get("expected_hwnd"),
            ),
            "mouse.click": lambda r: self._mouse.click(
                r.payload.get("x"),
                r.payload.get("y"),
                str(r.payload.get("button", "left")),
                expected_hwnd=r.payload.get("expected_hwnd"),
                norm_x=r.payload.get("norm_x"),
                norm_y=r.payload.get("norm_y"),
                screen_id=r.payload.get("screen_id", 0),
                window_x=r.payload.get("window_x"),
                window_y=r.payload.get("window_y"),
                coordinate_space=r.payload.get("coordinate_space"),
                source_width=r.payload.get("source_width") or r.payload.get("frame_width"),
                source_height=r.payload.get("source_height") or r.payload.get("frame_height"),
            ),
            "mouse.double_click": lambda r: self._mouse.double_click(
                r.payload.get("x"),
                r.payload.get("y"),
                str(r.payload.get("button", "left")),
                expected_hwnd=r.payload.get("expected_hwnd"),
                norm_x=r.payload.get("norm_x"),
                norm_y=r.payload.get("norm_y"),
                screen_id=r.payload.get("screen_id", 0),
                window_x=r.payload.get("window_x"),
                window_y=r.payload.get("window_y"),
                coordinate_space=r.payload.get("coordinate_space"),
                source_width=r.payload.get("source_width") or r.payload.get("frame_width"),
                source_height=r.payload.get("source_height") or r.payload.get("frame_height"),
            ),
            "mouse.scroll": lambda r: self._mouse.scroll(
                r.payload.get("delta_y", 0),
                r.payload.get("delta_x", 0),
                expected_hwnd=r.payload.get("expected_hwnd"),
            ),
            "mouse.press": lambda r: self._mouse.press(
                str(r.payload.get("button", "left")),
                r.payload.get("x"),
                r.payload.get("y"),
                expected_hwnd=r.payload.get("expected_hwnd"),
                norm_x=r.payload.get("norm_x"),
                norm_y=r.payload.get("norm_y"),
                screen_id=r.payload.get("screen_id", 0),
            ),
            "mouse.release": lambda r: self._mouse.release(
                str(r.payload.get("button", "left")),
                r.payload.get("x"),
                r.payload.get("y"),
                expected_hwnd=r.payload.get("expected_hwnd"),
                norm_x=r.payload.get("norm_x"),
                norm_y=r.payload.get("norm_y"),
                screen_id=r.payload.get("screen_id", 0),
            ),
            "mouse.drag": lambda r: self._mouse.drag(
                start_x=r.payload.get("start_x"),
                start_y=r.payload.get("start_y"),
                end_x=r.payload.get("end_x"),
                end_y=r.payload.get("end_y"),
                button=str(r.payload.get("button", "left")),
                steps=r.payload.get("steps", 10),
                duration_sec=r.payload.get("duration_sec", 0.15),
                expected_hwnd=r.payload.get("expected_hwnd"),
                norm_start_x=r.payload.get("norm_start_x"),
                norm_start_y=r.payload.get("norm_start_y"),
                norm_end_x=r.payload.get("norm_end_x"),
                norm_end_y=r.payload.get("norm_end_y"),
                screen_id=r.payload.get("screen_id", 0),
            ),
            "mouse.release_all": lambda _r: {"released_buttons": self._mouse.release_all()},
            "keyboard.type": lambda r: self._keyboard.type_text(
                r.payload.get("text", ""),
                interval_sec=r.payload.get("interval_sec", 0.0),
                expected_hwnd=r.payload.get("expected_hwnd"),
            ),
            "keyboard.press": lambda r: self._keyboard.press_key(
                _require_str(r.payload, "key"),
                hold=bool(r.payload.get("hold", False)),
                expected_hwnd=r.payload.get("expected_hwnd"),
            ),
            "keyboard.release": lambda r: self._keyboard.release_key(
                _require_str(r.payload, "key"),
                expected_hwnd=r.payload.get("expected_hwnd"),
            ),
            "keyboard.shortcut": lambda r: self._keyboard.shortcut(
                r.payload.get("keys"),
                expected_hwnd=r.payload.get("expected_hwnd"),
            ),
            "keyboard.release_all": lambda _r: {"released_keys": self._keyboard.release_all()},
            "app.list_windows": lambda r: {"windows": self._apps.list_windows(r.payload.get("filter_process"))},
            "app.focus": lambda r: self._apps.focus_window(
                hwnd=r.payload.get("hwnd"),
                title_contains=r.payload.get("title_contains"),
                process_name=r.payload.get("process_name"),
            ),
            "app.minimize": lambda r: self._apps.minimize_window(_require_int(r.payload, "hwnd")),
            "app.maximize": lambda r: self._apps.maximize_window(_require_int(r.payload, "hwnd")),
            "app.restore": lambda r: self._apps.restore_window(_require_int(r.payload, "hwnd")),
            "app.close": lambda r: self._apps.close_window(
                _require_int(r.payload, "hwnd"),
                confirmation_token=r.confirmation_token or r.payload.get("confirmation_token"),
                force=bool(r.payload.get("force", False)),
            ),
            "app.search": lambda r: {
                "apps": self._apps.search_apps(
                    str(r.payload.get("query", "")),
                    limit=int(r.payload.get("limit", 60)),
                )
            },
            "app.list": lambda r: self._apps.list_apps_page(
                refresh=bool(r.payload.get("refresh", False)),
                include_unavailable=bool(r.payload.get("include_unavailable", False)),
                running_only=bool(r.payload.get("running_only", False)),
                limit=int(r.payload["limit"]) if r.payload.get("limit") is not None else None,
                offset=int(r.payload.get("offset", 0)),
            ),
            "app.refresh": lambda _r: self._apps.refresh_apps(),
            "app.icon": lambda r: self._apps.get_app_icon(
                _resolve_app_identifier(r.payload),
                size=int(r.payload.get("size", 48)),
            ),
            "app.launch": lambda r: self._apps.launch_app(
                _resolve_app_identifier(r.payload),
                args=r.payload.get("args"),
                cwd=r.payload.get("cwd"),
                wait_for_window_sec=float(r.payload.get("wait_for_window_sec", 1.0)),
            ),
            "app.capture_window": self._op_capture_window,
            "app.status": lambda r: self._apps.get_app_status(_resolve_app_identifier(r.payload)),
            "app.vscode_status": lambda _r: self._apps.vscode_status(),
            "app.vscode_open": lambda r: self._apps.vscode_open(
                _require_str(r.payload, "project_name"),
                r.payload.get("relative_path"),
            ),
            "app.browser_status": lambda _r: self._apps.browser_status(),
            "app.browser_navigate": lambda r: self._apps.browser_navigate(
                _require_str(r.payload, "url"),
                hwnd=r.payload.get("hwnd"),
                process_name=r.payload.get("process_name"),
            ),
            "project.register": lambda r: self._projects.register_project(
                _resolve_project_name_param(r.payload),
                _require_str(r.payload, "path"),
            ),
            "project.list": lambda _r: {"projects": self._projects.list_projects()},
            "project.remove": lambda r: {"removed": self._projects.remove_project(_resolve_project_name_param(r.payload))},
            "command.list_types": lambda _r: {
                "categories": sorted(CommandRunner.SUPPORTED_CATEGORIES),
                "approved_build_test_tools": sorted(APPROVED_BUILD_TEST_TOOLS),
            },
            "command.run": lambda r: self._commands.run(
                project_name=_require_str(r.payload, "project_name"),
                category=_require_str(r.payload, "category"),
                args=r.payload.get("args", []),
                timeout_sec=r.payload.get("timeout_sec"),
                confirmation_token=r.confirmation_token or r.payload.get("confirmation_token"),
                request_id=r.request_id,
                session_id=r.session_id,
                enable_stdin=bool(r.payload.get("enable_stdin", False)),
            ),
            "terminal.session_start": self._op_terminal_start,
            "terminal.input": self._op_terminal_input,
            "terminal.output": self._op_terminal_output,
            "terminal.list": self._op_terminal_list,
            "terminal.close": self._op_terminal_close,
            "task.status": lambda r: self._tasks.get_task(_require_str(r.payload, "task_id")),
            "task.output": lambda r: self._tasks.get_task_output(
                _require_str(r.payload, "task_id"),
                since_seq=r.payload.get("since_seq"),
            ),
            "task.send_input": lambda r: self._tasks.send_input(
                task_id=_require_str(r.payload, "task_id"),
                input_text=r.payload.get("input"),
                eof=bool(r.payload.get("eof", False)),
                signal_name=r.payload.get("signal"),
                session_id=r.session_id,
            ),
            "task.list": lambda r: {
                "tasks": self._tasks.list_tasks(
                    project_name=r.payload.get("project_name"),
                    status=r.payload.get("status"),
                    limit=int(r.payload.get("limit", 50)),
                )
            },
            "task.cancel": lambda r: self._tasks.cancel_task(_require_str(r.payload, "task_id")),
            "power.request": lambda r: self._power.request_power_action(
                _require_str(r.payload, "action"),
                delay_sec=r.payload.get("delay_sec"),
            ),
            "power.execute": lambda r: self._power.execute_power_action(
                _require_str(r.payload, "action"),
                confirmation_token=r.confirmation_token or r.payload.get("confirmation_token"),
                delay_sec=r.payload.get("delay_sec"),
                queued_on_reconnect=bool(r.payload.get("queued_on_reconnect", False)),
            ),
            "power.cancel": lambda _r: self._power.cancel_power_action(),
            "security.emergency_stop": self._op_emergency_stop,
            "security.clear_emergency_stop": self._op_clear_emergency_stop,
            "security.set_input_enabled": self._op_set_input_enabled,
            "security.request_confirmation": self._op_request_confirmation,
            "security.pair_status": self._op_pair_status,
            "security.permissions": self._op_permissions,
            "security.health": lambda _r: self._lifecycle.get_status(),
        }

    def _op_session_status(self, req: AgentRequest) -> dict[str, Any]:
        if self._security is None or not req.session_id:
            return {"session_id": req.session_id, "mode": "local"}
        sess = self._db.get_session(req.session_id)
        if sess is None:
            raise LookupError(f"Session '{req.session_id}' not found.")
        return {
            "session_id": sess["session_id"],
            "device_id": sess["device_id"],
            "status": sess["status"],
            "expires_at": sess["expires_at"],
            "last_heartbeat_at": sess["last_heartbeat_at"],
        }

    def _op_session_heartbeat(self, req: AgentRequest) -> dict[str, Any]:
        if self._security is not None and req.session_id:
            sess = self._security.heartbeat_session(req.session_id)
            return {"session_id": sess["session_id"], "last_heartbeat_at": sess["last_heartbeat_at"]}
        return self._lifecycle.get_status()

    def _op_session_disconnect(self, req: AgentRequest) -> dict[str, Any]:
        if self._security is not None and req.session_id:
            closed = self._security.disconnect_session(req.session_id)
            return {"disconnected": closed, "session_id": req.session_id}
        return {"disconnected": True, "session_id": req.session_id}

    def _op_stream_start(self, req: AgentRequest) -> dict[str, Any]:
        if self._stream is None:
            raise RuntimeError("Desktop streaming is not initialized.")
        return self._stream.start_stream(
            fps=req.payload.get("fps"),
            max_width=req.payload.get("max_width"),
            max_height=req.payload.get("max_height"),
            quality=req.payload.get("quality"),
            image_format=str(req.payload.get("format", "JPEG")),
            binary=bool(req.payload.get("binary", False)),
            screen_id=int(req.payload.get("screen_id", 0)),
            hwnd=req.payload.get("hwnd"),
        )

    def _op_stream_stop(self, req: AgentRequest) -> dict[str, Any]:
        if self._stream is None:
            raise RuntimeError("Desktop streaming is not initialized.")
        raw_hwnd = req.payload.get("hwnd")
        hwnd = int(raw_hwnd) if raw_hwnd is not None else None
        stop_all = bool(req.payload.get("stop_all", False))
        return self._stream.stop_stream(hwnd=hwnd, stop_all=stop_all)

    def _op_video_start(self, req: AgentRequest) -> dict[str, Any]:
        if self._video_stream is None:
            raise RuntimeError("VideoStreamManager is not initialized.")
        return self._video_stream.start_stream(
            stream_mode=str(req.payload.get("stream_mode", "desktop")),
            hwnd=req.payload.get("hwnd"),
            screen_id=int(req.payload.get("screen_id", 0)),
            profile=req.payload.get("profile"),
            width=int(req.payload["width"]) if req.payload.get("width") is not None else None,
            height=int(req.payload["height"]) if req.payload.get("height") is not None else None,
            fps=int(req.payload["fps"]) if req.payload.get("fps") is not None else None,
            bitrate_kbps=int(req.payload["bitrate_kbps"]) if req.payload.get("bitrate_kbps") is not None else None,
        )

    def _op_video_stop(self, req: AgentRequest) -> dict[str, Any]:
        if self._video_stream is None:
            return {"stopped": False}
        return self._video_stream.stop_stream(reason=str(req.payload.get("reason", "client_stopped")))

    def _op_video_keyframe(self, _req: AgentRequest) -> dict[str, Any]:
        if self._video_stream is None:
            return {"accepted": False}
        return self._video_stream.request_keyframe()

    def _op_capture_window(self, req: AgentRequest) -> dict[str, Any]:
        hwnd = _require_int(req.payload, "hwnd")
        return self._capture.capture_window(
            hwnd=hwnd,
            max_width=req.payload.get("max_width"),
            max_height=req.payload.get("max_height"),
            quality=req.payload.get("quality"),
            image_format=str(req.payload.get("format", "JPEG")),
            restore_if_minimized=bool(req.payload.get("restore_if_minimized", False)),
        )

    def _require_terminal(self) -> TerminalManager:
        if self._terminal is None:
            raise RuntimeError("Terminal manager is not initialized.")
        return self._terminal

    def _op_terminal_start(self, req: AgentRequest) -> dict[str, Any]:
        term = self._require_terminal()
        return term.start_session(
            shell=str(req.payload.get("shell", "powershell")),
            cwd=req.payload.get("cwd"),
            project_name=req.payload.get("project_name"),
            session_id=req.session_id,
            confirmation_token=req.confirmation_token or req.payload.get("confirmation_token"),
        )

    def _op_terminal_input(self, req: AgentRequest) -> dict[str, Any]:
        term = self._require_terminal()
        return term.send_input(
            terminal_id=_require_str(req.payload, "terminal_id"),
            input_text=req.payload.get("input"),
            signal_name=req.payload.get("signal"),
            session_id=req.session_id,
            confirmation_token=req.confirmation_token or req.payload.get("confirmation_token"),
        )

    def _op_terminal_output(self, req: AgentRequest) -> dict[str, Any]:
        term = self._require_terminal()
        return term.get_output(
            terminal_id=_require_str(req.payload, "terminal_id"),
            since_seq=int(req.payload.get("since_seq", 0)),
            limit=int(req.payload.get("limit", 200)),
            session_id=req.session_id,
        )

    def _op_terminal_list(self, req: AgentRequest) -> dict[str, Any]:
        term = self._require_terminal()
        return {
            "sessions": term.list_sessions(
                status=req.payload.get("status"),
                session_id=req.session_id,
            )
        }

    def _op_terminal_close(self, req: AgentRequest) -> dict[str, Any]:
        term = self._require_terminal()
        return term.close_session(
            terminal_id=_require_str(req.payload, "terminal_id"),
            force=bool(req.payload.get("force", False)),
            session_id=req.session_id,
        )

    def _op_pair_status(self, _req: AgentRequest) -> dict[str, Any]:
        if self._security is None:
            return {"devices": []}
        return {"devices": self._security.list_paired_devices()}

    def _op_permissions(self, _req: AgentRequest) -> dict[str, Any]:
        return {
            "input_enabled": self._permissions.input_enabled,
            "emergency_stop": self._permissions.emergency_stop_active,
            "allowed_actions": sorted(OPERATION_SCOPES.keys()),
        }

    def _op_desktop_capture(self, req: AgentRequest) -> dict[str, Any]:
        frame = self._capture.capture_frame(
            max_width=req.payload.get("max_width"),
            max_height=req.payload.get("max_height"),
            quality=req.payload.get("quality"),
            image_format=str(req.payload.get("format", "JPEG")),
            force=bool(req.payload.get("force", False)),
            screen_id=int(req.payload.get("screen_id", 0)),
        )
        return {
            "width": frame.width,
            "height": frame.height,
            "source_width": frame.source_width,
            "source_height": frame.source_height,
            "format": frame.image_format,
            "timestamp": frame.timestamp,
            "cached": frame.cached,
            "bytes": len(frame.data),
            "image_base64": base64.b64encode(frame.data).decode("ascii"),
        }

    def _op_desktop_capture_to_file(self, req: AgentRequest) -> dict[str, Any]:
        return self._capture.capture_to_file(
            filename=req.payload.get("filename"),
            max_width=req.payload.get("max_width"),
            max_height=req.payload.get("max_height"),
            quality=req.payload.get("quality"),
            image_format=str(req.payload.get("format", "JPEG")),
        )

    def _op_emergency_stop(self, _req: AgentRequest) -> dict[str, Any]:
        self._permissions.trigger_emergency_stop()
        return {"emergency_stop": True, "input_enabled": self._permissions.input_enabled}

    def _op_clear_emergency_stop(self, _req: AgentRequest) -> dict[str, Any]:
        self._permissions.clear_emergency_stop()
        return {"emergency_stop": False, "input_enabled": self._permissions.input_enabled}

    def _op_set_input_enabled(self, req: AgentRequest) -> dict[str, Any]:
        enabled = req.payload.get("enabled")
        if not isinstance(enabled, bool):
            raise RequestValidationError("Field 'enabled' must be a boolean.")
        self._permissions.set_input_enabled(enabled)
        return {"input_enabled": self._permissions.input_enabled}

    def _op_request_confirmation(self, req: AgentRequest) -> dict[str, Any]:
        action = _require_str(req.payload, "action")
        target = _require_str(req.payload, "target")
        if req.session_id is not None and action in LOCAL_APPROVAL_ONLY_ACTIONS:
            raise PermissionDeniedError(
                f"Action '{action}' requires explicit local PC approval; remote self-approval is not permitted."
            )
        rec = self._permissions.issue_confirmation(
            action=action,
            target=target,
            metadata={"local_approved": req.session_id is None},
        )
        return {"confirmation_token": rec.token, "action": rec.action, "target": rec.target}

    def handle_request(
        self,
        raw_request: dict[str, Any] | AgentRequest,
        strict_protocol: bool = False,
    ) -> AgentResponse:
        """Validate, authorize, deduplicate, and execute a structured request."""
        req_id = raw_request.request_id if isinstance(raw_request, AgentRequest) else str(
            raw_request.get("request_id", "unknown") if isinstance(raw_request, dict) else "unknown"
        )
        op_name = raw_request.action if isinstance(raw_request, AgentRequest) else str(
            (raw_request.get("action") or raw_request.get("operation", "unknown"))
            if isinstance(raw_request, dict)
            else "unknown"
        )

        try:
            req = (
                raw_request
                if isinstance(raw_request, AgentRequest)
                else AgentRequest.from_dict(raw_request, strict_protocol=strict_protocol)
            )
            req_id = req.request_id
            op_name = req.action

            # 1. Operation allowlist & permission check
            self._permissions.check_operation(req.operation, payload=req.payload)
            if self._security is not None and req.session_id:
                self._security.touch_activity()

            # 2. Duplicate request_id rejection (bounded in-memory fast path for high-freq pointer moves)
            is_high_freq_move = req.operation in ("mouse.move", "mouse.move_relative")
            if is_high_freq_move:
                now_mono = time.monotonic()
                with self._fast_dedup_lock:
                    if req.request_id in self._fast_move_dedup:
                        raise DuplicateRequestError(f"Duplicate request_id '{req.request_id}' rejected.")
                    self._fast_move_dedup[req.request_id] = now_mono
                    while len(self._fast_move_dedup) > 4096:
                        self._fast_move_dedup.popitem(last=False)
            else:
                if not self._db.record_request_if_new(req.request_id, req.operation):
                    raise DuplicateRequestError(f"Duplicate request_id '{req.request_id}' rejected.")

            # 3. Dispatch to handler
            handler = self._handlers.get(req.operation)
            if handler is None:
                raise PermissionDeniedError(f"No handler registered for operation '{req.operation}'.")

            result = handler(req)
            if is_high_freq_move:
                now_mono = time.monotonic()
                should_audit = False
                suppressed = 0
                with self._fast_dedup_lock:
                    if now_mono - self._last_move_audit_ts >= 1.0:
                        self._last_move_audit_ts = now_mono
                        suppressed = self._move_audit_suppressed
                        self._move_audit_suppressed = 0
                        should_audit = True
                    else:
                        self._move_audit_suppressed += 1
                if should_audit:
                    self._audit.record(
                        operation=req.operation,
                        status="ok",
                        request_id=req.request_id,
                        details={"session_id": req.session_id, "coalesced_audit_count": suppressed},
                    )
            else:
                self._audit.record(
                    operation=req.operation,
                    status="ok",
                    request_id=req.request_id,
                    details={"session_id": req.session_id},
                )
            return AgentResponse(request_id=req.request_id, ok=True, action=req.action, data=result)

        except (
            RequestValidationError,
            MouseValidationError,
            KeyboardValidationError,
            CommandValidationError,
            PowerValidationError,
            DuplicateRequestError,
            DuplicateTaskError,
            ValueError,
        ) as exc:
            self._audit.record(req_id and op_name or "unknown", "rejected", {"error": str(exc)}, request_id=req_id)
            return AgentResponse(
                request_id=req_id,
                ok=False,
                action=op_name,
                error={
                    "code": "PermissionDeniedError" if isinstance(exc, CommandBlockedError) else type(exc).__name__,
                    "message": str(exc),
                },
            )
        except (PermissionDeniedError, PathTraversalError, PermissionError, AuthenticationError) as exc:
            self._audit.record(op_name, "denied", {"error": str(exc)}, request_id=req_id)
            return AgentResponse(
                request_id=req_id,
                ok=False,
                action=op_name,
                error={
                    "code": "PermissionDeniedError" if isinstance(exc, CommandBlockedError) else type(exc).__name__,
                    "message": str(exc),
                },
            )
        except (ProjectNotFoundError, ApplicationNotFoundError, LookupError, FileNotFoundError) as exc:
            self._audit.record(op_name, "not_found", {"error": str(exc)}, request_id=req_id)
            return AgentResponse(
                request_id=req_id,
                ok=False,
                action=op_name,
                error={
                    "code": "PermissionDeniedError" if isinstance(exc, CommandBlockedError) else type(exc).__name__,
                    "message": str(exc),
                },
            )
        except TimeoutError as exc:
            self._audit.record(op_name, "timeout", {"error": str(exc)}, request_id=req_id)
            return AgentResponse(
                request_id=req_id,
                ok=False,
                action=op_name,
                error={"code": "TimeoutError", "message": str(exc)},
            )
        except (DesktopUnavailableError, ProjectError, TaskError, TerminalError, FocusLostError, KeyboardInjectionError) as exc:
            self._audit.record(op_name, "error", {"error": str(exc)}, request_id=req_id)
            return AgentResponse(
                request_id=req_id,
                ok=False,
                action=op_name,
                error={
                    "code": "PermissionDeniedError" if isinstance(exc, CommandBlockedError) else type(exc).__name__,
                    "message": str(exc),
                },
            )
        except Exception as exc:
            self._logger.exception("Unhandled error for operation=%s request_id=%s", op_name, req_id)
            self._audit.record(op_name, "internal_error", {"error": str(exc)}, request_id=req_id)
            return AgentResponse(
                request_id=req_id,
                ok=False,
                action=op_name,
                error={"code": "InternalError", "message": str(exc)},
            )
