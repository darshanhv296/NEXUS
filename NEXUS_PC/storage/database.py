"""Thread-safe SQLite persistence layer for NEXUS."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


class Database:
    """Thread-safe SQLite database wrapper for projects, tasks, audit logs, and request dedup."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            timeout=30.0,
        )
        self._conn.row_factory = sqlite3.Row
        self._initialize()

    def _initialize(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS projects (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    path TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS tasks (
                    task_id TEXT PRIMARY KEY,
                    request_id TEXT DEFAULT '',
                    project_id INTEGER,
                    project_name TEXT NOT NULL,
                    command_category TEXT NOT NULL,
                    executable TEXT NOT NULL,
                    args_json TEXT NOT NULL,
                    working_dir TEXT NOT NULL,
                    status TEXT NOT NULL,
                    pid INTEGER,
                    exit_code INTEGER,
                    stdout_preview TEXT DEFAULT '',
                    stderr_preview TEXT DEFAULT '',
                    log_path TEXT NOT NULL,
                    timeout_sec INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    started_at TEXT,
                    ended_at TEXT,
                    error_message TEXT DEFAULT '',
                    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE SET NULL
                );

                CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status);
                CREATE INDEX IF NOT EXISTS idx_tasks_project_id ON tasks(project_id);

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    request_id TEXT,
                    operation TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    status TEXT NOT NULL,
                    details_json TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp);

                CREATE TABLE IF NOT EXISTS processed_requests (
                    request_id TEXT PRIMARY KEY,
                    operation TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS paired_devices (
                    device_id TEXT PRIMARY KEY,
                    device_name TEXT NOT NULL,
                    secret_hash TEXT NOT NULL,
                    secret_salt TEXT NOT NULL,
                    hmac_key_enc TEXT NOT NULL,
                    ed25519_public_key_b64 TEXT DEFAULT '',
                    is_revoked INTEGER NOT NULL DEFAULT 0,
                    paired_at TEXT NOT NULL,
                    last_seen_at TEXT
                );

                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    device_id TEXT NOT NULL,
                    token_hash TEXT NOT NULL UNIQUE,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    last_heartbeat_at TEXT NOT NULL,
                    FOREIGN KEY (device_id) REFERENCES paired_devices(device_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_sessions_device_id ON sessions(device_id);

                CREATE TABLE IF NOT EXISTS schema_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS connection_history (
                    connection_id TEXT PRIMARY KEY,
                    device_id TEXT,
                    transport TEXT NOT NULL DEFAULT 'render',
                    started_at TEXT NOT NULL,
                    ended_at TEXT,
                    duration_sec REAL,
                    result TEXT NOT NULL DEFAULT 'connected',
                    disconnect_reason TEXT DEFAULT '',
                    reconnect_count INTEGER NOT NULL DEFAULT 0,
                    last_state TEXT NOT NULL DEFAULT 'connected',
                    FOREIGN KEY (device_id) REFERENCES paired_devices(device_id) ON DELETE SET NULL
                );

                CREATE INDEX IF NOT EXISTS idx_conn_hist_device_id ON connection_history(device_id);
                CREATE INDEX IF NOT EXISTS idx_conn_hist_started_at ON connection_history(started_at);

                CREATE TABLE IF NOT EXISTS security_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    device_id TEXT,
                    session_id TEXT,
                    summary TEXT NOT NULL,
                    recommended_action TEXT DEFAULT ''
                );

                CREATE INDEX IF NOT EXISTS idx_sec_events_ts ON security_events(timestamp);
                CREATE INDEX IF NOT EXISTS idx_sec_events_sev ON security_events(severity);
                CREATE INDEX IF NOT EXISTS idx_sec_events_dev ON security_events(device_id);

                CREATE TABLE IF NOT EXISTS activity_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    category TEXT NOT NULL,
                    action TEXT NOT NULL,
                    device_id TEXT,
                    session_id TEXT,
                    status TEXT NOT NULL,
                    detail TEXT DEFAULT ''
                );

                CREATE INDEX IF NOT EXISTS idx_act_hist_ts ON activity_history(timestamp);
                CREATE INDEX IF NOT EXISTS idx_act_hist_cat ON activity_history(category);
                CREATE INDEX IF NOT EXISTS idx_act_hist_dev ON activity_history(device_id);

                CREATE TABLE IF NOT EXISTS terminal_session_history (
                    terminal_id TEXT PRIMARY KEY,
                    session_id TEXT,
                    device_id TEXT,
                    shell TEXT NOT NULL,
                    cwd TEXT NOT NULL,
                    status TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    ended_at TEXT,
                    last_activity_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_term_hist_started ON terminal_session_history(started_at);

                CREATE TABLE IF NOT EXISTS file_transfer_history (
                    transfer_id TEXT PRIMARY KEY,
                    device_id TEXT,
                    direction TEXT NOT NULL,
                    file_name TEXT NOT NULL,
                    file_size INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL,
                    verified INTEGER NOT NULL DEFAULT 0,
                    error_category TEXT DEFAULT '',
                    started_at TEXT NOT NULL,
                    completed_at TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_ft_hist_started ON file_transfer_history(started_at);

                CREATE TABLE IF NOT EXISTS dashboard_audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT DEFAULT '',
                    status TEXT NOT NULL,
                    detail TEXT DEFAULT ''
                );

                CREATE INDEX IF NOT EXISTS idx_dash_audit_ts ON dashboard_audit_log(timestamp);
                """
            )
            cols = {r[1] for r in self._conn.execute("PRAGMA table_info(paired_devices)").fetchall()}
            if "ed25519_public_key_b64" not in cols:
                self._conn.execute("ALTER TABLE paired_devices ADD COLUMN ed25519_public_key_b64 TEXT DEFAULT ''")
            if "device_type" not in cols:
                self._conn.execute("ALTER TABLE paired_devices ADD COLUMN device_type TEXT DEFAULT 'android'")
            if "last_auth_at" not in cols:
                self._conn.execute("ALTER TABLE paired_devices ADD COLUMN last_auth_at TEXT")
            if "revoked_at" not in cols:
                self._conn.execute("ALTER TABLE paired_devices ADD COLUMN revoked_at TEXT")
            if "revocation_reason" not in cols:
                self._conn.execute("ALTER TABLE paired_devices ADD COLUMN revocation_reason TEXT DEFAULT ''")
            task_cols = {r[1] for r in self._conn.execute("PRAGMA table_info(tasks)").fetchall()}
            if "request_id" not in task_cols:
                self._conn.execute("ALTER TABLE tasks ADD COLUMN request_id TEXT DEFAULT ''")
            self._conn.execute(
                "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('schema_version', '2')"
            )
            self._conn.execute(
                "INSERT OR IGNORE INTO schema_meta (key, value) VALUES ('last_migration_at', ?)",
                (utc_now_iso(),),
            )
            self._conn.commit()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Acquire lock and yield SQLite connection inside a transaction."""
        with self._lock:
            try:
                yield self._conn
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def close(self) -> None:
        """Close the database connection."""
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------
    # Request Deduplication
    # ------------------------------------------------------------------
    def record_request_if_new(self, request_id: str, operation: str) -> bool:
        """Return True if request_id was not seen before and record it; False if duplicate."""
        with self._lock:
            try:
                self._conn.execute(
                    "INSERT INTO processed_requests (request_id, operation, created_at) VALUES (?, ?, ?)",
                    (request_id, operation, utc_now_iso()),
                )
                self._conn.commit()
                return True
            except sqlite3.IntegrityError:
                return False

    # ------------------------------------------------------------------
    # Audit Log
    # ------------------------------------------------------------------
    def insert_audit(
        self,
        operation: str,
        status: str,
        details: dict[str, Any] | None = None,
        request_id: str | None = None,
        actor: str = "local_user",
    ) -> int:
        """Insert an audit log record and return its row id."""
        payload = json.dumps(details or {}, default=str)
        with self.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO audit_log (timestamp, request_id, operation, actor, status, details_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (utc_now_iso(), request_id, operation, actor, status, payload),
            )
            return int(cur.lastrowid)

    def list_audit_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        """Return recent audit log entries ordered newest first."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Projects
    # ------------------------------------------------------------------
    def insert_project(self, name: str, canonical_path: str) -> dict[str, Any]:
        """Register a new project."""
        now = utc_now_iso()
        with self.transaction() as conn:
            cur = conn.execute(
                "INSERT INTO projects (name, path, created_at, updated_at) VALUES (?, ?, ?, ?)",
                (name, canonical_path, now, now),
            )
            row = conn.execute("SELECT * FROM projects WHERE id = ?", (cur.lastrowid,)).fetchone()
            return dict(row)

    def get_project_by_name(self, name: str) -> dict[str, Any] | None:
        """Fetch a project by name."""
        with self._lock:
            row = self._conn.execute("SELECT * FROM projects WHERE name = ?", (name,)).fetchone()
            return dict(row) if row else None

    def get_project_by_id(self, project_id: int) -> dict[str, Any] | None:
        """Fetch a project by ID."""
        with self._lock:
            row = self._conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
            return dict(row) if row else None

    def list_projects(self) -> list[dict[str, Any]]:
        """List all registered projects."""
        with self._lock:
            rows = self._conn.execute("SELECT * FROM projects ORDER BY name ASC").fetchall()
            return [dict(r) for r in rows]

    def delete_project(self, name: str) -> bool:
        """Delete a project registration by name."""
        with self.transaction() as conn:
            cur = conn.execute("DELETE FROM projects WHERE name = ?", (name,))
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Tasks
    # ------------------------------------------------------------------
    def create_task(self, task_data: dict[str, Any]) -> dict[str, Any]:
        """Insert a new task record."""
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO tasks (
                    task_id, request_id, project_id, project_name, command_category, executable,
                    args_json, working_dir, status, pid, exit_code,
                    stdout_preview, stderr_preview, log_path, timeout_sec,
                    created_at, started_at, ended_at, error_message
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    task_data["task_id"],
                    task_data.get("request_id") or "",
                    task_data["project_id"],
                    task_data["project_name"],
                    task_data["command_category"],
                    task_data["executable"],
                    json.dumps(task_data.get("args", [])),
                    task_data["working_dir"],
                    task_data["status"],
                    task_data.get("pid"),
                    task_data.get("exit_code"),
                    task_data.get("stdout_preview", ""),
                    task_data.get("stderr_preview", ""),
                    task_data["log_path"],
                    task_data["timeout_sec"],
                    task_data["created_at"],
                    task_data.get("started_at"),
                    task_data.get("ended_at"),
                    task_data.get("error_message", ""),
                ),
            )
            row = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_data["task_id"],)).fetchone()
            return dict(row)

    def update_task(self, task_id: str, **fields: Any) -> dict[str, Any] | None:
        """Update allowed fields on a task record."""
        allowed = {
            "status",
            "pid",
            "exit_code",
            "stdout_preview",
            "stderr_preview",
            "started_at",
            "ended_at",
            "error_message",
        }
        updates = {k: v for k, v in fields.items() if k in allowed}
        if not updates:
            return self.get_task(task_id)
        set_clause = ", ".join(f"{k} = ?" for k in updates)
        values = list(updates.values()) + [task_id]
        with self.transaction() as conn:
            conn.execute(f"UPDATE tasks SET {set_clause} WHERE task_id = ?", values)
            row = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
            return dict(row) if row else None

    def get_task(self, task_id: str) -> dict[str, Any] | None:
        """Get a task by task_id."""
        with self._lock:
            row = self._conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
            return dict(row) if row else None

    def list_tasks(
        self,
        project_name: str | None = None,
        status: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """List tasks with optional filtering."""
        query = "SELECT * FROM tasks WHERE 1=1"
        params: list[Any] = []
        if project_name:
            query += " AND project_name = ?"
            params.append(project_name)
        if status:
            query += " AND status = ?"
            params.append(status)
        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]

    def find_active_duplicate_task(
        self,
        project_id: int | None,
        command_category: str,
        args: list[str],
    ) -> dict[str, Any] | None:
        """Check if an identical task is currently pending or running."""
        args_json = json.dumps(args)
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM tasks
                WHERE project_id IS ?
                  AND command_category = ?
                  AND args_json = ?
                  AND status IN ('pending', 'running')
                LIMIT 1
                """,
                (project_id, command_category, args_json),
            ).fetchone()
            return dict(row) if row else None

    def mark_stale_tasks_interrupted(self) -> int:
        """Mark any tasks left in pending/running state from a previous session as interrupted.

        Ensures agent restarts never replay or misreport old tasks as still running.
        """
        now = utc_now_iso()
        with self.transaction() as conn:
            cur = conn.execute(
                """
                UPDATE tasks
                SET status = 'interrupted',
                    ended_at = ?,
                    error_message = 'Agent restarted before task completion; not replayed.'
                WHERE status IN ('pending', 'running')
                """,
                (now,),
            )
            return cur.rowcount

    # ------------------------------------------------------------------
    # Paired Devices & Sessions (V2)
    # ------------------------------------------------------------------
    def upsert_paired_device(
        self,
        device_id: str,
        device_name: str,
        secret_hash: str,
        secret_salt: str,
        hmac_key_enc: str,
        ed25519_public_key_b64: str = "",
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO paired_devices (
                    device_id, device_name, secret_hash, secret_salt, hmac_key_enc,
                    ed25519_public_key_b64, is_revoked, paired_at, last_seen_at
                ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)
                ON CONFLICT(device_id) DO UPDATE SET
                    device_name = excluded.device_name,
                    secret_hash = excluded.secret_hash,
                    secret_salt = excluded.secret_salt,
                    hmac_key_enc = excluded.hmac_key_enc,
                    ed25519_public_key_b64 = excluded.ed25519_public_key_b64,
                    is_revoked = 0,
                    paired_at = excluded.paired_at,
                    last_seen_at = excluded.last_seen_at
                """,
                (device_id, device_name, secret_hash, secret_salt, hmac_key_enc, ed25519_public_key_b64, now, now),
            )
            row = conn.execute("SELECT * FROM paired_devices WHERE device_id = ?", (device_id,)).fetchone()
            return dict(row)

    def get_paired_device(self, device_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM paired_devices WHERE device_id = ?", (device_id,)).fetchone()
            return dict(row) if row else None

    def list_paired_devices(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT device_id, device_name, is_revoked, paired_at, last_seen_at FROM paired_devices ORDER BY paired_at DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    def revoke_paired_device(self, device_id: str) -> bool:
        with self.transaction() as conn:
            cur = conn.execute("UPDATE paired_devices SET is_revoked = 1 WHERE device_id = ?", (device_id,))
            conn.execute("UPDATE sessions SET status = 'revoked' WHERE device_id = ?", (device_id,))
            return cur.rowcount > 0

    def unpair_paired_device(self, device_id: str) -> bool:
        with self.transaction() as conn:
            conn.execute("UPDATE sessions SET status = 'revoked' WHERE device_id = ?", (device_id,))
            cur = conn.execute(
                "DELETE FROM paired_devices WHERE device_id = ? AND is_revoked = 0",
                (device_id,),
            )
            return cur.rowcount > 0

    def touch_device_last_seen(self, device_id: str) -> None:
        with self.transaction() as conn:
            conn.execute("UPDATE paired_devices SET last_seen_at = ? WHERE device_id = ?", (utc_now_iso(), device_id))

    def create_session(
        self,
        session_id: str,
        device_id: str,
        token_hash: str,
        expires_at: str,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO sessions (session_id, device_id, token_hash, status, created_at, expires_at, last_heartbeat_at)
                VALUES (?, ?, ?, 'active', ?, ?, ?)
                """,
                (session_id, device_id, token_hash, now, expires_at, now),
            )
            row = conn.execute("SELECT * FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
            return dict(row)

    def get_session_by_token_hash(self, token_hash: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM sessions WHERE token_hash = ?", (token_hash,)).fetchone()
            return dict(row) if row else None

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
            return dict(row) if row else None

    def touch_session_heartbeat(self, session_id: str) -> None:
        with self.transaction() as conn:
            conn.execute("UPDATE sessions SET last_heartbeat_at = ? WHERE session_id = ?", (utc_now_iso(), session_id))

    def close_session(self, session_id: str, status: str = "disconnected") -> bool:
        with self.transaction() as conn:
            cur = conn.execute("UPDATE sessions SET status = ? WHERE session_id = ?", (status, session_id))
            return cur.rowcount > 0

    def list_sessions_recent(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT session_id, device_id, status, created_at, expires_at, last_heartbeat_at FROM sessions ORDER BY created_at DESC LIMIT ?",
                (max(1, min(int(limit), 500)),),
            ).fetchall()
            return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Extended Security, Connection, Activity & Dashboard History
    # ------------------------------------------------------------------
    def record_connection_start(
        self,
        connection_id: str,
        device_id: str | None = None,
        transport: str = "render",
        reconnect_count: int = 0,
        last_state: str = "connected",
    ) -> None:
        now = utc_now_iso()
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO connection_history
                (connection_id, device_id, transport, started_at, result, reconnect_count, last_state)
                VALUES (?, ?, ?, ?, 'active', ?, ?)
                """,
                (connection_id, device_id, transport, now, int(reconnect_count), last_state),
            )

    def record_connection_end(
        self,
        connection_id: str,
        *,
        result: str = "disconnected",
        disconnect_reason: str = "",
        duration_sec: float | None = None,
        last_state: str = "disconnected",
    ) -> None:
        with self.transaction() as conn:
            conn.execute(
                """
                UPDATE connection_history
                SET ended_at = ?, duration_sec = ?, result = ?, disconnect_reason = ?, last_state = ?
                WHERE connection_id = ?
                """,
                (utc_now_iso(), duration_sec, result, disconnect_reason[:240], last_state, connection_id),
            )

    def list_connection_history(self, limit: int = 100, device_id: str | None = None) -> list[dict[str, Any]]:
        lim = max(1, min(int(limit), 500))
        with self._lock:
            if device_id:
                rows = self._conn.execute(
                    "SELECT * FROM connection_history WHERE device_id = ? ORDER BY started_at DESC LIMIT ?",
                    (device_id, lim),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM connection_history ORDER BY started_at DESC LIMIT ?",
                    (lim,),
                ).fetchall()
            return [dict(r) for r in rows]

    def record_security_event(
        self,
        *,
        severity: str,
        event_type: str,
        summary: str,
        device_id: str | None = None,
        session_id: str | None = None,
        recommended_action: str = "",
    ) -> int:
        with self.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO security_events (timestamp, severity, event_type, device_id, session_id, summary, recommended_action)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    utc_now_iso(),
                    severity[:16].lower(),
                    event_type[:64],
                    device_id,
                    session_id,
                    summary[:400],
                    recommended_action[:240],
                ),
            )
            return int(cur.lastrowid)

    def list_security_events(
        self,
        *,
        limit: int = 100,
        severity: str | None = None,
        device_id: str | None = None,
        event_type: str | None = None,
    ) -> list[dict[str, Any]]:
        lim = max(1, min(int(limit), 500))
        clauses: list[str] = []
        params: list[Any] = []
        if severity:
            clauses.append("severity = ?")
            params.append(severity.lower())
        if device_id:
            clauses.append("device_id = ?")
            params.append(device_id)
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(lim)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM security_events {where} ORDER BY id DESC LIMIT ?",
                params,
            ).fetchall()
            return [dict(r) for r in rows]

    def record_activity(
        self,
        *,
        category: str,
        action: str,
        status: str,
        device_id: str | None = None,
        session_id: str | None = None,
        detail: str = "",
    ) -> int:
        with self.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO activity_history (timestamp, category, action, device_id, session_id, status, detail)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (utc_now_iso(), category[:48], action[:80], device_id, session_id, status[:32], detail[:300]),
            )
            return int(cur.lastrowid)

    def list_activity_history(
        self,
        *,
        limit: int = 100,
        category: str | None = None,
        search: str | None = None,
    ) -> list[dict[str, Any]]:
        lim = max(1, min(int(limit), 500))
        clauses: list[str] = []
        params: list[Any] = []
        if category:
            clauses.append("category = ?")
            params.append(category)
        if search:
            clauses.append("(action LIKE ? OR detail LIKE ?)")
            like = f"%{search[:80]}%"
            params.extend([like, like])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(lim)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM activity_history {where} ORDER BY id DESC LIMIT ?",
                params,
            ).fetchall()
            return [dict(r) for r in rows]

    def record_dashboard_audit(
        self,
        *,
        action: str,
        status: str,
        target: str = "",
        detail: str = "",
        actor: str = "local_owner",
    ) -> int:
        with self.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO dashboard_audit_log (timestamp, actor, action, target, status, detail)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (utc_now_iso(), actor[:64], action[:80], target[:128], status[:32], detail[:300]),
            )
            return int(cur.lastrowid)

    def list_dashboard_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        lim = max(1, min(int(limit), 500))
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM dashboard_audit_log ORDER BY id DESC LIMIT ?",
                (lim,),
            ).fetchall()
            return [dict(r) for r in rows]

    def list_file_transfer_history(self, limit: int = 100) -> list[dict[str, Any]]:
        lim = max(1, min(int(limit), 500))
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM file_transfer_history ORDER BY started_at DESC LIMIT ?",
                (lim,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_dashboard_db_summary(self) -> dict[str, Any]:
        with self._lock:
            def _cnt(tbl: str) -> int:
                return int(self._conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])

            meta = {
                r["key"]: r["value"]
                for r in self._conn.execute("SELECT key, value FROM schema_meta").fetchall()
            }
            last_write = self._conn.execute(
                "SELECT MAX(ts) FROM (SELECT MAX(timestamp) AS ts FROM audit_log UNION ALL SELECT MAX(timestamp) AS ts FROM security_events)"
            ).fetchone()[0]
            return {
                "status": "ok",
                "db_name": self.db_path.name,
                "schema_version": int(meta.get("schema_version", "2")),
                "last_migration_at": meta.get("last_migration_at"),
                "last_write_at": last_write,
                "retention_max_rows_per_table": 10000,
                "counts": {
                    "paired_devices": _cnt("paired_devices"),
                    "sessions": _cnt("sessions"),
                    "connections": _cnt("connection_history"),
                    "security_events": _cnt("security_events"),
                    "activity_events": _cnt("activity_history"),
                    "audit_logs": _cnt("audit_log"),
                    "tasks": _cnt("tasks"),
                    "file_transfers": _cnt("file_transfer_history"),
                    "dashboard_audits": _cnt("dashboard_audit_log"),
                },
            }

    def run_integrity_check(self) -> dict[str, Any]:
        with self._lock:
            res = self._conn.execute("PRAGMA integrity_check;").fetchone()[0]
            fk_issues = self._conn.execute("PRAGMA foreign_key_check;").fetchall()
            return {
                "ok": str(res).lower() == "ok" and len(fk_issues) == 0,
                "integrity_check": str(res),
                "foreign_key_violations": len(fk_issues),
                "checked_at": utc_now_iso(),
            }

    def enforce_retention(self, max_rows: int = 10000) -> dict[str, int]:
        cap = max(100, int(max_rows))
        deleted: dict[str, int] = {}
        with self.transaction() as conn:
            for tbl in ("audit_log", "security_events", "activity_history", "dashboard_audit_log"):
                cur = conn.execute(
                    f"DELETE FROM {tbl} WHERE id NOT IN (SELECT id FROM {tbl} ORDER BY id DESC LIMIT ?)",
                    (cap,),
                )
                deleted[tbl] = cur.rowcount
        return deleted
