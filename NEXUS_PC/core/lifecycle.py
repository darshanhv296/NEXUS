"""Agent lifecycle, heartbeat, desktop session detection, and graceful shutdown."""

from __future__ import annotations

import ctypes
import getpass
import json
import logging
import os
import signal
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from config import AgentConfig
from core.event_bus import EventBus
from core.permissions import PermissionManager


DESKTOP_READOBJECTS = 0x0001
DESKTOP_INPUT_ACCESS = 0x0001 | 0x0002 | 0x0020 | 0x0040 | 0x0100


def ensure_thread_input_desktop(access: int = DESKTOP_INPUT_ACCESS) -> bool:
    """Bind the calling worker thread to the active Windows input desktop if accessible."""
    if sys.platform != "win32":
        return True
    try:
        user32 = ctypes.windll.user32
        hdesk = user32.OpenInputDesktop(0, False, access)
        if not hdesk:
            return False
        try:
            return bool(user32.SetThreadDesktop(hdesk))
        finally:
            user32.CloseDesktop(hdesk)
    except Exception:
        return False


def is_interactive_desktop_available() -> tuple[bool, str]:
    """Check whether the interactive Windows input desktop is currently unlocked/accessible."""
    if sys.platform != "win32":
        return True, "non-windows"
    try:
        user32 = ctypes.windll.user32
        hdesk = user32.OpenInputDesktop(0, False, DESKTOP_READOBJECTS)
        if hdesk:
            user32.CloseDesktop(hdesk)
            return True, "available"
        err = ctypes.get_last_error() or ctypes.windll.kernel32.GetLastError()
        return False, f"unavailable (win32_error={err})"
    except Exception as exc:
        return False, f"error ({exc})"


def is_running_as_system() -> bool:
    """Return True if the process is running as the Windows SYSTEM account."""
    if sys.platform != "win32":
        return False
    try:
        user = getpass.getuser().strip().upper()
        return user in ("SYSTEM", "NT AUTHORITY\\SYSTEM")
    except Exception:
        return False


class LifecycleManager:
    """Manages startup, PID/stop-file signaling, heartbeat, and graceful shutdown."""

    def __init__(
        self,
        config: AgentConfig,
        event_bus: EventBus,
        permissions: PermissionManager,
        active_task_count_fn: Callable[[], int] | None = None,
        status_extra_fn: Callable[[], dict[str, Any]] | None = None,
    ) -> None:
        self._config = config
        self._event_bus = event_bus
        self._permissions = permissions
        self._active_task_count_fn = active_task_count_fn or (lambda: 0)
        self._status_extra_fn = status_extra_fn
        self._logger = logging.getLogger("remote296.lifecycle")
        self._stop_event = threading.Event()
        self._stopped_lock = threading.Lock()
        self._stopped_done = False
        self._heartbeat_thread: threading.Thread | None = None
        self._started_at: str | None = None
        self._last_desktop_state: bool | None = None

    @property
    def is_running(self) -> bool:
        return not self._stop_event.is_set() and self._heartbeat_thread is not None and self._heartbeat_thread.is_alive()

    def start(self, install_signal_handlers: bool = True) -> None:
        """Start lifecycle manager, write PID file, and launch heartbeat thread."""
        if is_running_as_system():
            raise RuntimeError("NEXUS must not run as NT AUTHORITY\\SYSTEM. Run under the logged-in user.")

        self._config.ensure_directories()
        if self._config.stop_file.exists():
            self._config.stop_file.unlink(missing_ok=True)

        self._started_at = datetime.now(timezone.utc).isoformat()
        self._config.pid_file.write_text(str(os.getpid()), encoding="utf-8")
        self._stop_event.clear()
        self._stopped_done = False
        self._event_bus.start()

        if install_signal_handlers and threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGINT, self._handle_signal)
            signal.signal(signal.SIGTERM, self._handle_signal)

        self._write_heartbeat()
        self._heartbeat_thread = threading.Thread(
            target=self._heartbeat_loop,
            name="HeartbeatWorker",
            daemon=True,
        )
        self._heartbeat_thread.start()
        self._event_bus.publish("agent.started", {"pid": os.getpid()})
        self._logger.info("Agent lifecycle started (pid=%s, user=%s)", os.getpid(), getpass.getuser())

    def stop(self, reason: str = "requested") -> None:
        """Signal graceful shutdown and clean up PID/heartbeat state."""
        with self._stopped_lock:
            if self._stopped_done:
                return
            self._stopped_done = True
        self._logger.info("Stopping agent lifecycle (reason=%s)", reason)
        self._stop_event.set()
        if self._heartbeat_thread and self._heartbeat_thread.is_alive():
            self._heartbeat_thread.join(timeout=3.0)
        self._event_bus.publish("agent.stopped", {"reason": reason})
        self._event_bus.stop(timeout=2.0)
        owns_pid_file = True
        try:
            if self._config.pid_file.exists():
                recorded = self._config.pid_file.read_text(encoding="utf-8").strip()
                if recorded and recorded != str(os.getpid()):
                    owns_pid_file = False
        except Exception:
            pass
        if owns_pid_file:
            self._write_heartbeat(status="stopped")
            self._config.pid_file.unlink(missing_ok=True)
            self._config.stop_file.unlink(missing_ok=True)

    def wait_until_stopped(self) -> None:
        """Block the main thread cleanly until stop is signaled."""
        while not self._stop_event.is_set():
            self._stop_event.wait(timeout=0.5)

    def get_status(self) -> dict[str, Any]:
        """Return current operational status."""
        desktop_ok, desktop_reason = is_interactive_desktop_available()
        data: dict[str, Any] = {
            "status": "running" if not self._stop_event.is_set() else "stopping",
            "pid": os.getpid(),
            "user": getpass.getuser(),
            "started_at": self._started_at,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "desktop_available": desktop_ok,
            "desktop_state": desktop_reason,
            "input_enabled": self._permissions.input_enabled,
            "emergency_stop": self._permissions.emergency_stop_active,
            "active_tasks": self._active_task_count_fn(),
        }
        if self._status_extra_fn is not None:
            try:
                data.update(self._status_extra_fn())
            except Exception:
                pass
        return data

    def _handle_signal(self, signum: int, _frame: Any) -> None:
        self._logger.info("Received signal %s; initiating shutdown.", signum)
        self._stop_event.set()

    def _heartbeat_loop(self) -> None:
        interval = max(0.5, float(self._config.heartbeat_interval_sec))
        while not self._stop_event.wait(timeout=interval):
            try:
                if self._config.stop_file.exists():
                    self._logger.info("Stop file detected at %s", self._config.stop_file)
                    self._stop_event.set()
                    break
                self._write_heartbeat()
            except Exception as exc:
                self._logger.exception("Heartbeat error (non-fatal): %s", exc)

    def _write_heartbeat(self, status: str | None = None) -> None:
        data = self.get_status()
        if status:
            data["status"] = status
        desktop_ok = bool(data["desktop_available"])
        if self._last_desktop_state is not None and desktop_ok != self._last_desktop_state:
            topic = "desktop.available" if desktop_ok else "desktop.unavailable"
            self._event_bus.publish(topic, {"desktop_state": data["desktop_state"]})
            self._logger.warning("Desktop session state changed: %s", data["desktop_state"])
        self._last_desktop_state = desktop_ok

        tmp_path = self._config.heartbeat_file.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        for attempt in range(5):
            try:
                tmp_path.replace(self._config.heartbeat_file)
                return
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.03 * (attempt + 1))
