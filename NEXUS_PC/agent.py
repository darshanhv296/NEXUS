"""NEXUS — Headless Windows Remote Control Agent (V1 Foundation)."""

from __future__ import annotations

import argparse
import json
import logging
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from config import AgentConfig, BASE_DIR
from core.audit import AuditLogger, setup_logging
from core.command_security import CommandSecurityGate
from core.event_bus import EventBus
from core.lifecycle import LifecycleManager
from core.permissions import PermissionManager
from core.security import SecurityManager
from engines.application_manager import ApplicationManager
from engines.command_runner import CommandRunner
from engines.desktop_capture import DesktopCaptureEngine, DesktopStreamManager
from engines.file_manager import FileManager
from engines.keyboard_engine import KeyboardEngine
from engines.mouse_engine import MouseEngine
from engines.power_manager import PowerManager
from engines.project_manager import ProjectManager
from engines.task_manager import TaskManager
from engines.terminal_manager import TerminalManager
from engines.video_streamer import VideoStreamManager
from gateway.local_adapter import LocalAdapter
from server.comm_manager import CommunicationManager
from server.relay_client import RenderRelayClient
from storage.database import Database


class Remote296Agent:
    """Composes and manages all NEXUS engines and the local gateway adapter."""

    def __init__(self, config: AgentConfig | None = None, debug: bool = False) -> None:
        self.config = config or AgentConfig.from_env()
        self.config.ensure_directories()
        self.logger = setup_logging(
            logs_dir=self.config.logs_dir,
            debug=debug,
            max_bytes=self.config.log_max_bytes,
            backup_count=self.config.log_backup_count,
        )

        self.db = Database(self.config.database_path)
        self.audit = AuditLogger(self.db, logging.getLogger("remote296.audit"))
        self.event_bus = EventBus(maxsize=self.config.event_queue_maxsize)
        self.permissions = PermissionManager(
            input_enabled=self.config.input_enabled_on_start,
            confirmation_ttl_sec=self.config.confirmation_ttl_sec,
        )

        self.projects = ProjectManager(self.db, config=self.config)
        self.tasks = TaskManager(self.config, self.db, self.event_bus)
        self.desktop_capture = DesktopCaptureEngine(self.config)
        self.desktop_stream = DesktopStreamManager(self.config, self.desktop_capture, self.event_bus)
        self.video_stream = VideoStreamManager(self.config, self.desktop_capture, self.event_bus)
        self.security = SecurityManager(self.config, self.db, self.audit)
        self.mouse = MouseEngine(self.permissions)
        self.keyboard = KeyboardEngine(self.permissions)
        self.apps = ApplicationManager(
            self.projects,
            self.keyboard,
            permissions=self.permissions,
            event_bus=self.event_bus,
            cache_ttl_sec=self.config.app_discovery_cache_ttl_sec,
        )
        self.command_security = CommandSecurityGate(
            policy_path=BASE_DIR / "config" / "command_allowlist.json",
            projects=self.projects,
            audit=self.audit,
            storage_dir=self.config.storage_dir,
            base_dir=BASE_DIR,
            remote_execution_enabled=bool(getattr(self.config, "remote_terminal_enabled", True)),
        )
        self.commands = CommandRunner(
            self.config,
            self.projects,
            self.tasks,
            self.permissions,
            security_gate=self.command_security,
        )
        self.terminal = TerminalManager(
            self.config,
            self.event_bus,
            self.permissions,
            projects=self.projects,
            security_gate=self.command_security,
        )
        self.files = FileManager(self.config, self.projects, self.permissions, event_bus=self.event_bus)
        self.power = PowerManager(self.config, self.permissions, self.audit)

        self.lifecycle = LifecycleManager(
            config=self.config,
            event_bus=self.event_bus,
            permissions=self.permissions,
            active_task_count_fn=self.tasks.active_task_count,
            status_extra_fn=self._collect_runtime_status,
        )
        self.adapter = LocalAdapter(
            db=self.db,
            audit=self.audit,
            permissions=self.permissions,
            lifecycle=self.lifecycle,
            desktop_capture=self.desktop_capture,
            mouse=self.mouse,
            keyboard=self.keyboard,
            apps=self.apps,
            projects=self.projects,
            commands=self.commands,
            tasks=self.tasks,
            files=self.files,
            power=self.power,
            desktop_stream=self.desktop_stream,
            security=self.security,
            terminal=self.terminal,
            video_stream=self.video_stream,
        )
        self.comm_manager = CommunicationManager(self.config, self)
        self.relay = RenderRelayClient(self.config, self.audit, agent=self)

        # Automatic disconnect & remote-state security hooks (Section 12)
        self.security.register_disconnect_hook(self._on_remote_disconnect)
        self.security.register_remote_state_hook(self._on_remote_state_changed)
        self.permissions.register_emergency_stop_hook(
            lambda: self.security.disconnect_and_lock(reason="emergency_stop")
        )
        self._idle_stop_event = threading.Event()
        self._idle_thread: threading.Thread | None = None

    def check_idle_session(self) -> bool:
        """Disconnect only genuinely idle remote-control sessions without dropping the Render relay."""
        timeout_sec = int(getattr(self.config, "session_idle_timeout_sec", 0) or 0)
        if timeout_sec <= 0:
            return False
        active_sid = self.security.active_controller_session_id
        if not active_sid:
            return False
        has_running_task = any(
            t.get("status") == "running" for t in self.tasks.list_tasks(status="running", limit=5)
        )
        video_streaming = bool(
            getattr(getattr(self, "video_stream", None), "_running", False)
        )
        if (
            self.desktop_stream._streaming
            or video_streaming
            or has_running_task
            or self.terminal.has_recent_activity(within_sec=min(60.0, float(timeout_sec)))
        ):
            self.security.touch_activity()
            return False
        if self.security.idle_seconds() < float(timeout_sec):
            return False
        self.terminal.prune_idle()
        self.security.disconnect_and_lock(reason="idle_timeout")
        return True

    def _idle_monitor_loop(self) -> None:
        while not self._idle_stop_event.wait(timeout=10.0):
            try:
                self.check_idle_session()
            except Exception as exc:
                self.logger.debug("Idle monitor check error: %s", exc)

    def _collect_runtime_status(self) -> dict[str, Any]:
        paired = [
            {"device_id": d["device_id"], "device_name": d["device_name"]}
            for d in self.security.list_paired_devices()
            if not d.get("is_revoked")
        ]
        return {
            "product_name": "NEXUS 296",
            "connection_mode": self.config.connection_mode,
            "pc_device_id": self.security.pc_device_id,
            "remote_enabled": self.security.remote_enabled,
            "active_controller_session_id": self.security.active_controller_session_id,
            "paired_devices": paired,
            "http_api": {
                "enabled": self.config.enable_network_servers,
                "host": self.config.bind_address,
                "port": self.config.http_port,
                "tls_enabled": self.config.tls_enabled,
            },
            "ws_api": {
                "enabled": self.config.enable_network_servers,
                "host": self.config.bind_address,
                "port": self.config.ws_port,
                "tls_enabled": self.config.tls_enabled,
            },
            "render": self.relay.get_status(),
        }

    def _on_remote_disconnect(self, reason: str) -> None:
        self.mouse.release_all()
        self.keyboard.release_all()
        self.desktop_stream.stop_stream(stop_all=True)
        self.video_stream.stop_stream(reason=reason)
        self.terminal.cleanup_session()
        self.tasks.shutdown_session_interactive_tasks()
        self.files.cleanup_all_transfers()
        if hasattr(self, "relay") and self.security.active_controller_session_id is None:
            self.relay.publish_device_status(remote_enabled=self.security.remote_enabled, busy=False)

    def _on_remote_state_changed(self, enabled: bool) -> None:
        if hasattr(self, "relay"):
            self.relay.publish_device_status(
                remote_enabled=enabled,
                busy=self.security.active_controller_session_id is not None,
            )

    def start(self, install_signal_handlers: bool = True) -> None:
        """Start the background agent and communication servers."""
        self.logger.info(
            "PC identity loaded (device_id=%s, mode=%s)",
            self.security.pc_device_id,
            self.config.connection_mode,
        )
        self.lifecycle.start(install_signal_handlers=install_signal_handlers)
        try:
            self.comm_manager.start()
            if self.config.enable_network_servers:
                self.logger.info(
                    "API server started (http=%s:%s, ws=%s:%s, tls=%s)",
                    self.config.bind_address,
                    self.config.http_port,
                    self.config.bind_address,
                    self.config.ws_port,
                    self.config.tls_enabled,
                )
            self.relay.start()
            self._idle_stop_event.clear()
            if self.config.session_idle_timeout_sec > 0 and (
                self._idle_thread is None or not self._idle_thread.is_alive()
            ):
                self._idle_thread = threading.Thread(
                    target=self._idle_monitor_loop,
                    name="SessionIdleMonitor",
                    daemon=True,
                )
                self._idle_thread.start()
        except Exception:
            self.relay.stop()
            self.comm_manager.stop()
            self.lifecycle.stop(reason="comm_start_failed")
            raise
        self.audit.record(
            "agent.start",
            "ok",
            {
                "base_dir": str(self.config.base_dir),
                "connection_mode": self.config.connection_mode,
                "http_port": self.config.http_port if self.config.enable_network_servers else None,
                "ws_port": self.config.ws_port if self.config.enable_network_servers else None,
                "render_configured": self.relay.is_configured,
            },
        )

    def stop(self, reason: str = "shutdown") -> None:
        """Stop communication servers, relay client, active tasks, lifecycle, and database gracefully."""
        self._idle_stop_event.set()
        if self._idle_thread is not None and self._idle_thread.is_alive():
            self._idle_thread.join(timeout=2.0)
        self.desktop_stream.stop_stream(stop_all=True)
        self.video_stream.stop_stream(reason=reason)
        self.relay.stop()
        self.comm_manager.stop()
        self.terminal.shutdown_all()
        self.tasks.shutdown_all_active()
        self.files.cleanup_all_transfers()
        self.lifecycle.stop(reason=reason)
        self.audit.record("agent.stop", "ok", {"reason": reason})
        self.db.close()

    def run_forever(self) -> None:
        """Start the agent and block until a stop signal or stop file is received."""
        self.start(install_signal_handlers=True)
        try:
            self.lifecycle.wait_until_stopped()
        finally:
            self.stop(reason="exit")


def _cmd_stop(config: AgentConfig) -> int:
    config.ensure_directories()
    if not config.pid_file.exists():
        print("NEXUS agent does not appear to be running (no PID file).")
        return 0
    pid_text = config.pid_file.read_text(encoding="utf-8").strip()
    config.stop_file.write_text("stop", encoding="utf-8")
    print(f"Stop signal sent to NEXUS agent (pid={pid_text}). Waiting for shutdown...")
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if not config.pid_file.exists():
            print("NEXUS agent stopped.")
            return 0
        time.sleep(0.2)
    print("Timed out waiting for PID file removal; check Task Manager or logs.")
    return 1


def _cmd_status(config: AgentConfig) -> int:
    if config.heartbeat_file.exists():
        print(config.heartbeat_file.read_text(encoding="utf-8"))
        return 0
    print(json.dumps({"status": "not_running"}, indent=2))
    return 0


def _cmd_self_test(config: AgentConfig) -> int:
    agent = Remote296Agent(config=config, debug=True)
    agent.start(install_signal_handlers=False)
    try:
        def call(op: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
            resp = agent.adapter.handle_request(
                {
                    "request_id": f"selftest-{uuid.uuid4().hex[:8]}",
                    "operation": op,
                    "payload": payload or {},
                }
            )
            return resp.to_dict()

        status = call("agent.status")
        capture = call("desktop.capture_to_file", {"filename": "selftest_capture.jpg"})
        vscode = call("app.vscode_status")
        browser = call("app.browser_status")
        print(json.dumps({"status": status, "capture": capture, "vscode": vscode, "browser": browser}, indent=2))
        return 0 if status["ok"] and capture["ok"] else 1
    finally:
        agent.stop(reason="self_test_complete")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="NEXUS Headless Windows Agent (V1)")
    parser.add_argument("--debug", action="store_true", help="Run in foreground with console log output.")
    parser.add_argument("--stop", action="store_true", help="Signal a running headless agent to stop.")
    parser.add_argument("--status", action="store_true", help="Print the latest agent heartbeat status.")
    parser.add_argument("--self-test", action="store_true", help="Run local smoke test via LocalAdapter and exit.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    config = AgentConfig.from_env()

    if args.stop:
        return _cmd_stop(config)
    if args.status:
        return _cmd_status(config)
    if args.self_test:
        return _cmd_self_test(config)

    agent = Remote296Agent(config=config, debug=args.debug)
    agent.run_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
