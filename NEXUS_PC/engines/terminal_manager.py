"""Controlled, default-deny interactive terminal session manager for NEXUS 296."""

from __future__ import annotations

import logging
import os
import subprocess
import sys
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil

from config import AgentConfig, BASE_DIR
from core.audit import AuditLogger
from core.command_security import AuthorizedExecution, CommandSecurityGate, is_protected_path
from core.event_bus import EventBus
from core.permissions import PermissionDeniedError, PermissionManager
from core.process_isolation import (
    IsolatedJob,
    build_sanitized_env,
    cleanup_sandbox_dir,
    create_sandbox_dir,
)
from engines.command_runner import execute_internal_dir
from engines.project_manager import ProjectManager


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


APPROVED_SHELL_MODES = ("powershell", "pwsh", "cmd")
MAX_OUTPUT_CHUNK_CHARS = 12000


class TerminalError(RuntimeError):
    """Raised on managed terminal session lifecycle or validation errors."""


def _execute_internal_tree(root_dir: Path, max_depth: int = 3, max_entries: int = 200) -> str:
    lines = [str(root_dir)]
    count = 0

    def _walk(curr: Path, prefix: str, depth: int) -> None:
        nonlocal count
        if depth > max_depth or count >= max_entries:
            return
        try:
            children = sorted(curr.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
        except OSError:
            return
        for idx, child in enumerate(children):
            if count >= max_entries:
                lines.append(f"{prefix}... (truncated at {max_entries} entries)")
                return
            is_last = idx == len(children) - 1
            connector = "\\-- " if is_last else "+-- "
            suffix = "/" if child.is_dir() else ""
            lines.append(f"{prefix}{connector}{child.name}{suffix}")
            count += 1
            if child.is_dir() and depth < max_depth:
                ext = "    " if is_last else "|   "
                _walk(child, prefix + ext, depth + 1)

    _walk(root_dir, "", 1)
    return "\n".join(lines) + "\n"


def _execute_internal_get_process(filter_name: str | None = None) -> str:
    needle = filter_name.lower().rstrip("*") if filter_name else None
    rows: list[str] = ["PID     STATUS      NAME"]
    count = 0
    for proc in psutil.process_iter(["pid", "name", "status"]):
        try:
            info = proc.info
            name = str(info.get("name") or "")
            if needle and needle not in name.lower():
                continue
            rows.append(f"{int(info['pid']):<7d} {str(info.get('status') or ''):<11s} {name}")
            count += 1
            if count >= 150:
                rows.append("... (truncated at 150 processes)")
                break
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return "\n".join(rows) + "\n"


def _execute_internal_get_service(filter_name: str | None = None) -> str:
    if sys.platform != "win32" or not hasattr(psutil, "win_service_iter"):
        return "Get-Service is only supported on Windows.\n"
    needle = filter_name.lower().rstrip("*") if filter_name else None
    rows: list[str] = ["STATUS    NAME                 DISPLAY_NAME"]
    count = 0
    for svc in psutil.win_service_iter():
        try:
            name = svc.name()
            if needle and needle not in name.lower():
                continue
            rows.append(f"{svc.status():<9s} {name[:20]:<20s} {svc.display_name()}")
            count += 1
            if count >= 150:
                rows.append("... (truncated at 150 services)")
                break
        except Exception:
            continue
    return "\n".join(rows) + "\n"


@dataclass
class TerminalSession:
    """Tracks one controlled terminal session and any currently running approved child process."""

    terminal_id: str
    shell: str
    cwd: str
    owner_session_id: str | None
    created_at: str
    status: str = "running"
    exit_code: int | None = None
    last_activity_mono: float = field(default_factory=time.monotonic)
    seq_counter: int = 0
    chunks: deque[dict[str, Any]] = field(default_factory=lambda: deque(maxlen=2000))
    lock: threading.RLock = field(default_factory=threading.RLock)
    active_proc: subprocess.Popen[str] | None = None
    active_thread: threading.Thread | None = None

    @property
    def current_pid(self) -> int:
        if self.active_proc is not None and self.active_proc.poll() is None:
            return int(self.active_proc.pid)
        return int(os.getpid())

    def to_dict(self, include_output: bool = False, max_output_chars: int = 8192) -> dict[str, Any]:
        with self.lock:
            out: dict[str, Any] = {
                "terminal_id": self.terminal_id,
                "shell": self.shell,
                "executable": "controlled-allowlist",
                "pid": self.current_pid,
                "cwd": self.cwd,
                "owner_session_id": self.owner_session_id,
                "status": self.status,
                "exit_code": self.exit_code,
                "created_at": self.created_at,
                "latest_seq": self.seq_counter,
            }
            if include_output:
                joined = "".join(str(c.get("chunk", "")) for c in self.chunks)
                out["output"] = joined[-max_output_chars:] if len(joined) > max_output_chars else joined
            return out


class TerminalManager:
    """Manages controlled, default-deny terminal sessions routed through CommandSecurityGate."""

    def __init__(
        self,
        config: AgentConfig,
        event_bus: EventBus,
        permissions: PermissionManager,
        projects: ProjectManager | None = None,
        security_gate: CommandSecurityGate | None = None,
    ) -> None:
        self._config = config
        self._event_bus = event_bus
        self._permissions = permissions
        self._projects = projects
        self._security_gate = security_gate
        if self._security_gate is None and self._projects is not None:
            self._security_gate = CommandSecurityGate(
                policy_path=BASE_DIR / "config" / "command_allowlist.json",
                projects=self._projects,
                audit=AuditLogger(config),
                storage_dir=config.storage_dir,
                base_dir=BASE_DIR,
                remote_execution_enabled=bool(getattr(config, "remote_terminal_enabled", True)),
            )
        self._log = logging.getLogger("remote296.terminal")
        self._lock = threading.RLock()
        self._sessions: dict[str, TerminalSession] = {}

    def _resolve_working_dir(self, cwd: str | None, project_name: str | None) -> Path:
        clean_proj = (project_name or "").strip()
        if clean_proj in ("__pc__", "pc_root"):
            clean_proj = ""

        if cwd and cwd.strip():
            raw_cwd = Path(cwd.strip())
            if self._projects is not None:
                if clean_proj:
                    target = self._projects.resolve_project_path(clean_proj, str(raw_cwd), must_exist=True)
                else:
                    target, _ = self._projects.resolve_browse_path(str(raw_cwd), must_exist=True)
            else:
                target = raw_cwd.resolve()
        elif clean_proj and self._projects is not None:
            target = self._projects.resolve_project_path(clean_proj, ".", must_exist=True)
        elif self._projects is not None:
            target, _ = self._projects.resolve_browse_path(".", must_exist=True)
        else:
            target = Path.home().resolve()

        if is_protected_path(target, storage_dir=self._config.storage_dir, base_dir=BASE_DIR):
            raise PermissionDeniedError(f"Access to protected directory is denied: {target}")
        if not target.exists() or not target.is_dir():
            raise TerminalError(f"Working directory does not exist: {target}")
        return target

    def start_session(
        self,
        shell: str = "powershell",
        cwd: str | None = None,
        project_name: str | None = None,
        session_id: str | None = None,
        confirmation_token: str | None = None,
    ) -> dict[str, Any]:
        shell_key = (shell or "powershell").strip().lower()
        if shell_key not in APPROVED_SHELL_MODES:
            raise ValueError(f"Unsupported shell '{shell}'. Allowed: {list(APPROVED_SHELL_MODES)}")

        if self._security_gate is None or not self._security_gate.remote_execution_enabled:
            raise PermissionDeniedError("Controlled terminal execution is disabled or security policy is not loaded.")

        work_dir = self._resolve_working_dir(cwd, project_name)

        with self._lock:
            # Reuse existing active session for the same authenticated controller when cwd is omitted
            if session_id and not (cwd and cwd.strip()):
                for existing in self._sessions.values():
                    if (
                        existing.status == "running"
                        and existing.owner_session_id == session_id
                        and existing.shell == shell_key
                    ):
                        existing.last_activity_mono = time.monotonic()
                        info = existing.to_dict()
                        info["reused"] = True
                        return info

            active_count = sum(1 for s in self._sessions.values() if s.status == "running")
            max_sessions = int(getattr(self._config, "terminal_max_sessions", 4) or 4)
            if active_count >= max_sessions:
                raise TerminalError(f"Maximum active terminal sessions ({max_sessions}) reached.")

            terminal_id = f"term_{uuid.uuid4().hex[:12]}"
            sess = TerminalSession(
                terminal_id=terminal_id,
                shell=shell_key,
                cwd=str(work_dir),
                owner_session_id=session_id,
                created_at=_utc_now(),
            )
            self._sessions[terminal_id] = sess

        self._record_and_publish_chunk(
            sess,
            "system",
            f"NEXUS 296 Controlled Terminal ({shell_key} allowlist mode)\nCWD: {sess.cwd}\n",
        )
        self._event_bus.publish(
            "terminal.state_changed",
            {
                "terminal_id": terminal_id,
                "session_id": session_id,
                "status": "running",
                "cwd": sess.cwd,
                "pid": sess.current_pid,
                "exit_code": None,
            },
        )
        return sess.to_dict()

    def _record_and_publish_chunk(self, sess: TerminalSession, stream_name: str, text: str) -> None:
        if not text:
            return
        for start in range(0, len(text), MAX_OUTPUT_CHUNK_CHARS):
            part = text[start : start + MAX_OUTPUT_CHUNK_CHARS]
            with sess.lock:
                sess.seq_counter += 1
                seq_val = sess.seq_counter
                ts = _utc_now()
                sess.chunks.append(
                    {
                        "seq": seq_val,
                        "stream": stream_name,
                        "chunk": part,
                        "cwd": sess.cwd,
                        "timestamp": ts,
                    }
                )
            self._event_bus.publish(
                "terminal.output",
                {
                    "terminal_id": sess.terminal_id,
                    "session_id": sess.owner_session_id,
                    "seq": seq_val,
                    "stream": stream_name,
                    "chunk": part,
                    "cwd": sess.cwd,
                    "timestamp": ts,
                },
            )

    def _get_owned_session(self, terminal_id: str, session_id: str | None) -> TerminalSession:
        with self._lock:
            sess = self._sessions.get(terminal_id)
        if sess is None:
            raise LookupError(f"Terminal session '{terminal_id}' was not found.")
        if session_id is not None and sess.owner_session_id is not None and sess.owner_session_id != session_id:
            raise PermissionDeniedError("Terminal session belongs to a different controller session.")
        return sess

    def _run_internal_command(self, sess: TerminalSession, auth: AuthorizedExecution) -> None:
        op = auth.internal_op
        if op == "cd":
            assert auth.cwd is not None
            with sess.lock:
                sess.cwd = str(auth.cwd)
            self._record_and_publish_chunk(sess, "stdout", f"{sess.cwd}\n")
        elif op == "pwd":
            self._record_and_publish_chunk(sess, "stdout", f"{sess.cwd}\n")
        elif op == "cls":
            with sess.lock:
                sess.chunks.clear()
            self._record_and_publish_chunk(sess, "stdout", "\x1b[2J\x1b[H")
        elif op == "dir":
            target = Path(auth.args[0]) if auth.args else Path(sess.cwd)
            self._record_and_publish_chunk(sess, "stdout", execute_internal_dir(target))
        elif op == "tree":
            target = Path(auth.args[0]) if auth.args else Path(sess.cwd)
            self._record_and_publish_chunk(sess, "stdout", _execute_internal_tree(target))
        elif op == "get_process":
            self._record_and_publish_chunk(sess, "stdout", _execute_internal_get_process(auth.args[0] if auth.args else None))
        elif op == "get_service":
            self._record_and_publish_chunk(sess, "stdout", _execute_internal_get_service(auth.args[0] if auth.args else None))
        else:
            raise TerminalError(f"Unknown internal terminal operation: {op}")

    def _launch_approved_executable(self, sess: TerminalSession, auth: AuthorizedExecution) -> None:
        if sess.active_proc is not None and sess.active_proc.poll() is None:
            raise TerminalError("A command is already running in this terminal session. Wait or send ctrl_c.")

        sb_dir = create_sandbox_dir(self._config.storage_dir, f"{sess.terminal_id}_{uuid.uuid4().hex[:6]}")
        env = build_sanitized_env(
            sandbox_dir=sb_dir,
            untrusted=auth.is_untrusted,
            allow_network=auth.allow_network,
        )
        job = IsolatedJob(allow_child_processes=auth.allow_child_processes)

        popen_kwargs: dict[str, Any] = {
            "cwd": str(auth.cwd or sess.cwd),
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "bufsize": 1,
            "shell": False,
            "env": env,
        }
        if sys.platform == "win32":
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
            if hasattr(subprocess, "CREATE_NEW_PROCESS_GROUP"):
                flags |= subprocess.CREATE_NEW_PROCESS_GROUP
            popen_kwargs["creationflags"] = flags

        try:
            proc = subprocess.Popen(auth.argv, **popen_kwargs)
        except Exception:
            job.close()
            cleanup_sandbox_dir(sb_dir)
            raise
        job.assign_process(proc)
        sess.active_proc = proc

        def _reader(pipe: Any, stream_name: str, budget: list[int]) -> None:
            try:
                for line in iter(pipe.readline, ""):
                    if not line:
                        break
                    if budget[0] <= 0:
                        continue
                    chunk = line[: budget[0]]
                    budget[0] -= len(chunk)
                    self._record_and_publish_chunk(sess, stream_name, chunk)
                    if budget[0] <= 0:
                        self._record_and_publish_chunk(sess, "system", "\n[output truncated at policy limit]\n")
            except Exception:
                pass
            finally:
                try:
                    pipe.close()
                except Exception:
                    pass

        def _wait_and_cleanup() -> None:
            budget = [int(auth.max_output_bytes)]
            t_out = threading.Thread(target=_reader, args=(proc.stdout, "stdout", budget), daemon=True)
            t_err = threading.Thread(target=_reader, args=(proc.stderr, "stderr", budget), daemon=True)
            t_out.start()
            t_err.start()
            try:
                try:
                    rc = proc.wait(timeout=auth.timeout_sec)
                except subprocess.TimeoutExpired:
                    job.terminate(exit_code=1)
                    self._terminate_process_tree(proc.pid, proc)
                    self._record_and_publish_chunk(sess, "stderr", f"\n[command timed out after {auth.timeout_sec}s]\n")
                    rc = -1
                t_out.join(timeout=1.5)
                t_err.join(timeout=1.5)
                with sess.lock:
                    if sess.active_proc is proc:
                        sess.active_proc = None
                if rc != 0:
                    self._record_and_publish_chunk(sess, "system", f"[exit_code={rc}]\n")
            finally:
                job.close()
                cleanup_sandbox_dir(sb_dir)

        worker = threading.Thread(target=_wait_and_cleanup, name=f"TermCmd-{sess.terminal_id}", daemon=True)
        sess.active_thread = worker
        worker.start()

    @staticmethod
    def _terminate_process_tree(pid: int, proc: subprocess.Popen[str]) -> None:
        try:
            parent = psutil.Process(pid)
            for child in reversed(parent.children(recursive=True)):
                try:
                    child.terminate()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        try:
            proc.terminate()
            proc.wait(timeout=1.0)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    def send_input(
        self,
        terminal_id: str,
        input_text: str | None = None,
        signal_name: str | None = None,
        session_id: str | None = None,
        confirmation_token: str | None = None,
    ) -> dict[str, Any]:
        sess = self._get_owned_session(terminal_id, session_id)
        with sess.lock:
            if sess.status != "running":
                raise TerminalError(f"Terminal session '{terminal_id}' is not running (status={sess.status}).")
            sess.last_activity_mono = time.monotonic()

            if signal_name == "ctrl_c":
                interrupted = False
                if sess.active_proc is not None and sess.active_proc.poll() is None:
                    self._terminate_process_tree(sess.active_proc.pid, sess.active_proc)
                    interrupted = True
                self._record_and_publish_chunk(
                    sess,
                    "system",
                    "^C (process interrupted)\n" if interrupted else "^C (no foreground command running)\n",
                )
                return {
                    "terminal_id": terminal_id,
                    "accepted": True,
                    "signal": "ctrl_c",
                    "seq": sess.seq_counter,
                }
            if signal_name == "eof":
                return {
                    "terminal_id": terminal_id,
                    "accepted": True,
                    "signal": "eof",
                    "seq": sess.seq_counter,
                }

            if input_text is None or not isinstance(input_text, str):
                raise ValueError("Field 'input' must be a string unless 'signal' is provided.")
            if self._security_gate is None:
                raise PermissionDeniedError("CommandSecurityGate is not initialized.")

            # ALL input passes through the central default-deny security gate BEFORE any process creation
            auth = self._security_gate.authorize_terminal_input(
                input_text,
                Path(sess.cwd),
                session_id=session_id,
            )
            if auth.requires_confirmation:
                self._permissions.consume_confirmation(
                    confirmation_token,
                    expected_action=auth.confirmation_action,
                    expected_target=terminal_id,
                )

            if auth.handler == "internal":
                self._run_internal_command(sess, auth)
            elif auth.handler == "executable":
                self._launch_approved_executable(sess, auth)
            else:
                raise PermissionDeniedError(f"Unsupported handler type: {auth.handler}")

            seq_now = sess.seq_counter
        return {
            "terminal_id": terminal_id,
            "accepted": True,
            "bytes_written": len(input_text.encode("utf-8")),
            "seq": seq_now,
        }

    def get_output(
        self,
        terminal_id: str,
        since_seq: int = 0,
        limit: int = 200,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        sess = self._get_owned_session(terminal_id, session_id)
        lim = max(1, min(int(limit), 1000))
        since = max(0, int(since_seq))
        with sess.lock:
            chunks = [dict(c) for c in sess.chunks if c["seq"] > since][:lim]
            return {
                "terminal_id": terminal_id,
                "status": sess.status,
                "exit_code": sess.exit_code,
                "cwd": sess.cwd,
                "latest_seq": sess.seq_counter,
                "chunks": chunks,
            }

    def list_sessions(self, status: str | None = None, session_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            sessions = list(self._sessions.values())
        return [
            s.to_dict(include_output=True, max_output_chars=8192)
            for s in sessions
            if (session_id is None or s.owner_session_id is None or s.owner_session_id == session_id)
            and (status is None or s.status == status)
        ]

    def has_recent_activity(self, within_sec: float = 60.0) -> bool:
        now = time.monotonic()
        with self._lock:
            for s in self._sessions.values():
                if s.status == "running" and (now - s.last_activity_mono) <= within_sec:
                    return True
        return False

    def close_session(self, terminal_id: str, force: bool = False, session_id: str | None = None) -> dict[str, Any]:
        sess = self._get_owned_session(terminal_id, session_id)
        with sess.lock:
            if sess.active_proc is not None and sess.active_proc.poll() is None:
                self._terminate_process_tree(sess.active_proc.pid, sess.active_proc)
            sess.status = "closed"
            sess.exit_code = 0 if sess.exit_code is None else sess.exit_code
        self._event_bus.publish(
            "terminal.state_changed",
            {
                "terminal_id": terminal_id,
                "session_id": sess.owner_session_id,
                "status": "closed",
                "cwd": sess.cwd,
                "pid": sess.current_pid,
                "exit_code": sess.exit_code,
            },
        )
        return {"terminal_id": terminal_id, "closed": True, "status": "closed"}

    def close_for_session(self, session_id: str | None) -> int:
        if not session_id:
            return 0
        with self._lock:
            targets = [s.terminal_id for s in self._sessions.values() if s.owner_session_id == session_id and s.status == "running"]
        for tid in targets:
            try:
                self.close_session(tid, force=True, session_id=session_id)
            except Exception:
                pass
        return len(targets)

    def prune_idle(self) -> int:
        idle_sec = float(getattr(self._config, "terminal_idle_timeout_sec", 900.0) or 900.0)
        now = time.monotonic()
        with self._lock:
            targets = [
                s.terminal_id
                for s in self._sessions.values()
                if s.status == "running" and (now - s.last_activity_mono) > idle_sec
            ]
        for tid in targets:
            try:
                self.close_session(tid, force=True, session_id=None)
            except Exception:
                pass
        return len(targets)

    def cleanup_session(self, session_id: str | None = None) -> int:
        if session_id is not None:
            return self.close_for_session(session_id)
        return self.shutdown_all()

    def shutdown_all(self) -> int:
        with self._lock:
            targets = [s.terminal_id for s in self._sessions.values() if s.status == "running"]
        for tid in targets:
            try:
                self.close_session(tid, force=True, session_id=None)
            except Exception:
                pass
        return len(targets)

    def shutdown(self) -> None:
        self.shutdown_all()
