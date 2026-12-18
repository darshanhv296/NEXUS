"""Task lifecycle, process tracking, output capture, and SQLite history for NEXUS."""

from __future__ import annotations

import logging
import os
import signal
import subprocess
import sys
import threading
import time
import uuid
from collections import deque
from pathlib import Path
from typing import Any

from config import AgentConfig
from core.event_bus import EventBus
from core.permissions import PermissionDeniedError
from core.process_isolation import (
    IsolatedJob,
    build_sanitized_env,
    cleanup_sandbox_dir,
    create_sandbox_dir,
)
from storage.database import Database, utc_now_iso


class TaskError(Exception):
    """Base exception for task management."""


class DuplicateTaskError(TaskError):
    """Raised when an identical task is already running or pending."""


class TaskManager:
    """Tracks agent-owned background processes, captures output, and persists task history."""

    def __init__(self, config: AgentConfig, db: Database, event_bus: EventBus) -> None:
        self._config = config
        self._db = db
        self._event_bus = event_bus
        self._logger = logging.getLogger("remote296.task_manager")
        self._lock = threading.RLock()
        self._active_processes: dict[str, subprocess.Popen[str]] = {}
        self._task_sessions: dict[str, str | None] = {}
        self._interactive_task_ids: set[str] = set()
        self._task_chunks: dict[str, deque[dict[str, Any]]] = {}
        self._cancelled_ids: set[str] = set()
        self._timed_out_ids: set[str] = set()

        # On startup, ensure stale running/pending tasks from prior crashes/restarts are never replayed
        stale_count = self._db.mark_stale_tasks_interrupted()
        if stale_count > 0:
            self._logger.warning("Marked %d stale task(s) from previous session as interrupted.", stale_count)

    def active_task_count(self) -> int:
        with self._lock:
            return len(self._active_processes)

    def start_process_task(
        self,
        project_id: int | None,
        project_name: str,
        command_category: str,
        argv: list[str],
        working_dir: Path,
        timeout_sec: int,
        request_id: str | None = None,
        session_id: str | None = None,
        enable_stdin: bool = False,
        allow_child_processes: bool = True,
        is_untrusted: bool = True,
        allow_network: bool = False,
    ) -> dict[str, Any]:
        """Launch a validated subprocess and track it as a managed task."""
        with self._lock:
            if len(self._active_processes) >= self._config.max_concurrent_tasks:
                raise TaskError(
                    f"Maximum concurrent tasks ({self._config.max_concurrent_tasks}) reached."
                )
            dup = self._db.find_active_duplicate_task(project_id, command_category, argv[1:])
            if dup is not None:
                raise DuplicateTaskError(
                    f"Duplicate active task already running (task_id={dup['task_id']})."
                )

            task_id = f"task_{uuid.uuid4().hex[:12]}"
            self._config.ensure_directories()
            log_path = self._config.task_logs_dir / f"{task_id}.log"
            created_at = utc_now_iso()

            record = self._db.create_task(
                {
                    "task_id": task_id,
                    "request_id": request_id or "",
                    "project_id": project_id,
                    "project_name": project_name,
                    "command_category": command_category,
                    "executable": argv[0],
                    "args": argv[1:],
                    "working_dir": str(working_dir),
                    "status": "pending",
                    "log_path": str(log_path),
                    "timeout_sec": timeout_sec,
                    "created_at": created_at,
                }
            )

        sb_dir = create_sandbox_dir(self._config.storage_dir, f"task_{task_id}")
        env = build_sanitized_env(
            sandbox_dir=sb_dir,
            untrusted=is_untrusted,
            allow_network=allow_network,
        )
        job = IsolatedJob(allow_child_processes=allow_child_processes)

        popen_kwargs: dict[str, Any] = {
            "cwd": str(working_dir),
            "stdin": subprocess.PIPE if enable_stdin else subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "shell": False,
            "env": env,
        }
        if sys.platform == "win32":
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        try:
            proc = subprocess.Popen(argv, **popen_kwargs)
        except TypeError:
            # Fallback for simplified mock callables expecting positional/minimal kwargs
            popen_kwargs.pop("stdin", None)
            popen_kwargs.pop("env", None)
            proc = subprocess.Popen(argv, **popen_kwargs)
        except Exception as exc:
            job.close()
            cleanup_sandbox_dir(sb_dir)
            self._db.update_task(
                task_id,
                status="failed",
                ended_at=utc_now_iso(),
                error_message=f"Failed to launch process: {exc}",
            )
            raise TaskError(f"Failed to start command: {exc}") from exc
        job.assign_process(proc)

        with self._lock:
            self._active_processes[task_id] = proc
            self._task_sessions[task_id] = session_id
            if enable_stdin:
                self._interactive_task_ids.add(task_id)
            self._task_chunks[task_id] = deque(maxlen=500)
            if len(self._task_chunks) > 64:
                stale_tid = next(
                    (tid for tid in self._task_chunks if tid not in self._active_processes),
                    None,
                )
                if stale_tid:
                    self._task_chunks.pop(stale_tid, None)

        self._db.update_task(
            task_id,
            status="running",
            pid=proc.pid,
            started_at=utc_now_iso(),
        )
        self._event_bus.publish(
            "task.started",
            {
                "request_id": request_id,
                "session_id": session_id,
                "task_id": task_id,
                "project": project_name,
                "pid": proc.pid,
                "cwd": str(working_dir),
                "stdin_enabled": bool(enable_stdin),
                "status": "running",
                "ack_state": "in_progress",
            },
        )

        monitor = threading.Thread(
            target=self._monitor_process,
            args=(task_id, proc, log_path, timeout_sec, request_id, session_id, job, sb_dir),
            name=f"TaskMonitor-{task_id}",
            daemon=True,
        )
        monitor.start()
        return self.get_task(task_id)

    def start_internal_task(
        self,
        project_id: int | None,
        project_name: str,
        command_category: str,
        args: list[str],
        working_dir: Path,
        stdout_text: str,
        stderr_text: str = "",
        exit_code: int = 0,
        timeout_sec: int = 15,
        request_id: str | None = None,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        """Record and emit an approved internal (no-subprocess) command execution as a task."""
        task_id = f"task_{uuid.uuid4().hex[:12]}"
        self._config.ensure_directories()
        log_path = self._config.task_logs_dir / f"{task_id}.log"
        now_iso = utc_now_iso()
        self._db.create_task(
            {
                "task_id": task_id,
                "request_id": request_id or "",
                "project_id": project_id,
                "project_name": project_name,
                "command_category": command_category,
                "executable": f"internal:{command_category}",
                "args": args,
                "working_dir": str(working_dir),
                "status": "running",
                "log_path": str(log_path),
                "timeout_sec": timeout_sec,
                "created_at": now_iso,
            }
        )
        log_lines: list[str] = []
        if stdout_text:
            log_lines.append(stdout_text)
            self._event_bus.publish(
                "task.output_chunk",
                {
                    "request_id": request_id,
                    "session_id": session_id,
                    "task_id": task_id,
                    "stream": "stdout",
                    "seq": 1,
                    "chunk": stdout_text,
                    "status": "running",
                    "ack_state": "in_progress",
                },
            )
        if stderr_text:
            log_lines.append(stderr_text)
            self._event_bus.publish(
                "task.output_chunk",
                {
                    "request_id": request_id,
                    "session_id": session_id,
                    "task_id": task_id,
                    "stream": "stderr",
                    "seq": 2 if stdout_text else 1,
                    "chunk": stderr_text,
                    "status": "running",
                    "ack_state": "in_progress",
                },
            )
        log_path.write_text("".join(log_lines), encoding="utf-8", errors="replace")
        final_status = "completed" if exit_code == 0 else "failed"
        self._db.update_task(
            task_id,
            status=final_status,
            exit_code=exit_code,
            started_at=now_iso,
            finished_at=utc_now_iso(),
            stdout_preview=stdout_text[-self._config.max_task_output_preview_chars :],
            stderr_preview=stderr_text[-self._config.max_task_output_preview_chars :],
        )
        self._event_bus.publish(
            "task.finished",
            {
                "request_id": request_id,
                "session_id": session_id,
                "task_id": task_id,
                "status": final_status,
                "exit_code": exit_code,
                "ack_state": final_status,
            },
        )
        return self.get_task(task_id)

    def _monitor_process(
        self,
        task_id: str,
        proc: subprocess.Popen[str],
        log_path: Path,
        timeout_sec: int,
        request_id: str | None = None,
        session_id: str | None = None,
        job: IsolatedJob | None = None,
        sb_dir: Path | None = None,
    ) -> None:
        stdout_chunks: list[str] = []
        stderr_chunks: list[str] = []
        chunk_seq = 0
        seq_lock = threading.Lock()
        error_message = ""
        max_capture_chars = max(self._config.max_task_output_preview_chars * 8, 256 * 1024)

        def _pump_stream(pipe: Any, stream_name: str, bucket: list[str]) -> None:
            nonlocal chunk_seq
            if pipe is None:
                return
            captured = 0
            try:
                while True:
                    line = pipe.readline(4096)
                    if not line:
                        break
                    if captured < max_capture_chars:
                        take = line[: max_capture_chars - captured]
                        bucket.append(take)
                        captured += len(take)
                    with seq_lock:
                        chunk_seq += 1
                        seq_val = chunk_seq
                    with self._lock:
                        ring = self._task_chunks.get(task_id)
                        if ring is not None:
                            ring.append(
                                {
                                    "seq": seq_val,
                                    "stream": stream_name,
                                    "chunk": line,
                                    "timestamp": utc_now_iso(),
                                }
                            )
                    self._event_bus.publish(
                        "task.output_chunk",
                        {
                            "request_id": request_id,
                            "session_id": session_id,
                            "task_id": task_id,
                            "stream": stream_name,
                            "chunk": line,
                            "seq": seq_val,
                            "status": "running",
                            "ack_state": "in_progress",
                        },
                    )
            except Exception:
                pass
            finally:
                try:
                    pipe.close()
                except Exception:
                    pass

        t_out = threading.Thread(target=_pump_stream, args=(proc.stdout, "stdout", stdout_chunks), daemon=True)
        t_err = threading.Thread(target=_pump_stream, args=(proc.stderr, "stderr", stderr_chunks), daemon=True)
        t_out.start()
        t_err.start()

        try:
            proc.wait(timeout=timeout_sec)
        except subprocess.TimeoutExpired:
            with self._lock:
                self._timed_out_ids.add(task_id)
            error_message = f"Task exceeded timeout of {timeout_sec}s and was terminated."
            self._terminate_process(proc)
        except Exception as exc:
            error_message = f"Process monitoring error: {exc}"
            self._terminate_process(proc)

        t_out.join(timeout=3.0)
        t_err.join(timeout=3.0)
        stdout_text = "".join(stdout_chunks)
        stderr_text = "".join(stderr_chunks)

        exit_code = proc.returncode
        ended_at = utc_now_iso()

        with self._lock:
            self._active_processes.pop(task_id, None)
            self._task_sessions.pop(task_id, None)
            self._interactive_task_ids.discard(task_id)
            was_cancelled = task_id in self._cancelled_ids
            was_timed_out = task_id in self._timed_out_ids
            self._cancelled_ids.discard(task_id)
            self._timed_out_ids.discard(task_id)

        if was_cancelled:
            status = "cancelled"
        elif was_timed_out:
            status = "failed"
        elif exit_code == 0 and not error_message:
            status = "completed"
        else:
            status = "failed"

        # Save full output to task log file
        log_content = (
            f"=== TASK {task_id} | status={status} | exit_code={exit_code} | ended_at={ended_at} ===\n"
            f"--- STDOUT ---\n{stdout_text}\n"
            f"--- STDERR ---\n{stderr_text}\n"
        )
        if error_message:
            log_content += f"--- ERROR ---\n{error_message}\n"
        try:
            log_path.write_text(log_content, encoding="utf-8")
        except Exception as exc:
            self._logger.exception("Failed writing task log %s: %s", log_path, exc)

        max_prev = self._config.max_task_output_preview_chars
        self._db.update_task(
            task_id,
            status=status,
            exit_code=exit_code,
            stdout_preview=stdout_text[:max_prev],
            stderr_preview=stderr_text[:max_prev],
            ended_at=ended_at,
            error_message=error_message,
        )
        self._event_bus.publish(
            "task.finished",
            {
                "request_id": request_id,
                "session_id": session_id,
                "task_id": task_id,
                "status": status,
                "exit_code": exit_code,
                "stdout": stdout_text[: min(8192, max_prev)],
                "stderr": stderr_text[: min(4096, max_prev)],
                "stdout_preview": stdout_text[:max_prev],
                "stderr_preview": stderr_text[:max_prev],
                "ended_at": ended_at,
                "error_message": error_message,
                "ack_state": status,
            },
        )
        if job is not None:
            job.close()
        cleanup_sandbox_dir(sb_dir)

    @staticmethod
    def _terminate_process(proc: subprocess.Popen[str]) -> None:
        if proc.poll() is not None:
            return
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    def cancel_task(self, task_id: str) -> dict[str, Any]:
        """Cancel a running task owned and tracked by this agent."""
        with self._lock:
            proc = self._active_processes.get(task_id)
            if proc is None:
                task = self._db.get_task(task_id)
                if task is None:
                    raise LookupError(f"Task '{task_id}' not found.")
                raise TaskError(f"Task '{task_id}' is not actively running (status={task['status']}).")
            self._cancelled_ids.add(task_id)

        self._terminate_process(proc)
        # Wait briefly for monitor thread to finalize DB state
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            task = self.get_task(task_id)
            if task["status"] in ("cancelled", "completed", "failed"):
                return task
            time.sleep(0.05)
        return self.get_task(task_id)

    def get_task(self, task_id: str) -> dict[str, Any]:
        task = self._db.get_task(task_id)
        if task is None:
            raise LookupError(f"Task '{task_id}' not found.")
        return task

    def get_task_output(self, task_id: str, since_seq: int | None = None) -> dict[str, Any]:
        task = self.get_task(task_id)
        log_path = Path(task["log_path"])
        full_log = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
        with self._lock:
            chunks = list(self._task_chunks.get(task_id, ()))
        if since_seq is not None:
            chunks = [c for c in chunks if int(c.get("seq", 0)) > int(since_seq)]
        latest_seq = int(chunks[-1]["seq"]) if chunks else (int(since_seq) if since_seq is not None else 0)
        return {
            "task_id": task_id,
            "status": task["status"],
            "pid": task.get("pid"),
            "cwd": task.get("working_dir"),
            "exit_code": task["exit_code"],
            "stdout": task["stdout_preview"],
            "stderr": task["stderr_preview"],
            "stdout_preview": task["stdout_preview"],
            "stderr_preview": task["stderr_preview"],
            "chunks": chunks,
            "latest_seq": latest_seq,
            "full_log": full_log,
        }

    def send_input(
        self,
        task_id: str,
        input_text: str | None = None,
        eof: bool = False,
        signal_name: str | None = None,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        """Write UTF-8 stdin or send a supported control signal to an active interactive task."""
        with self._lock:
            proc = self._active_processes.get(task_id)
            owner_sid = self._task_sessions.get(task_id)
            is_interactive = task_id in self._interactive_task_ids
        if proc is None:
            task = self._db.get_task(task_id)
            if task is None:
                raise LookupError(f"Task '{task_id}' not found.")
            raise TaskError(f"Task '{task_id}' is not actively running (status={task['status']}).")
        if session_id is not None and owner_sid is not None and owner_sid != session_id:
            raise PermissionDeniedError("Task belongs to a different controller session.")

        if signal_name == "ctrl_c":
            self._terminate_process(proc)
            return {"task_id": task_id, "delivered": True, "signal": "ctrl_c", "bytes_written": 0}

        if not is_interactive or proc.stdin is None:
            raise TaskError(f"Task '{task_id}' does not accept interactive stdin.")

        written = 0
        if input_text is not None:
            if not isinstance(input_text, str):
                raise ValueError("input must be a string.")
            proc.stdin.write(input_text)
            proc.stdin.flush()
            written = len(input_text.encode("utf-8"))
        if eof:
            try:
                proc.stdin.close()
            except Exception:
                pass
        return {"task_id": task_id, "delivered": True, "eof": bool(eof), "bytes_written": written}

    def list_tasks(
        self,
        project_name: str | None = None,
        status: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        return self._db.list_tasks(project_name=project_name, status=status, limit=limit)

    def shutdown_session_interactive_tasks(self, session_id: str | None = None) -> int:
        """Terminate interactive stdin-enabled tasks associated with a disconnecting session."""
        with self._lock:
            targets: list[tuple[str, subprocess.Popen[str]]] = []
            for tid, proc in self._active_processes.items():
                if tid not in self._interactive_task_ids:
                    continue
                owner = self._task_sessions.get(tid)
                if session_id is None or owner == session_id:
                    self._cancelled_ids.add(tid)
                    targets.append((tid, proc))
        for _, proc in targets:
            self._terminate_process(proc)
        return len(targets)

    def shutdown_all_active(self) -> None:
        """Terminate all active agent-owned processes during agent shutdown."""
        with self._lock:
            items = list(self._active_processes.items())
            for tid, _ in items:
                self._cancelled_ids.add(tid)
        for _, proc in items:
            self._terminate_process(proc)
