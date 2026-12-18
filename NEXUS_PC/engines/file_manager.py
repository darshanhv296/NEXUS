"""Project-scoped file management engine for NEXUS."""

from __future__ import annotations

import base64
import hashlib
import math
import os
import shutil
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config import AgentConfig
from core.event_bus import EventBus
from core.permissions import PermissionDeniedError, PermissionManager, PermissionScope
from engines.project_manager import ProjectManager


class FileTransferError(ValueError):
    """Raised when a chunked file transfer fails validation, checksum, or limits."""


@dataclass
class _TransferSession:
    transfer_id: str
    request_id: str | None
    session_id: str | None
    project_name: str
    relative_path: str
    direction: str  # "upload" | "download"
    target_path: Path
    part_path: Path | None
    file_size: int
    chunk_size: int
    total_chunks: int
    expected_sha256: str
    mime_type: str
    created_at: float
    expires_at: float
    received_chunks: set[int] = field(default_factory=set)
    bytes_transferred: int = 0


class FileManager:
    """Provides strictly project-scoped file operations and chunked transfers."""

    def __init__(
        self,
        config: AgentConfig,
        projects: ProjectManager,
        permissions: PermissionManager,
        event_bus: EventBus | None = None,
    ) -> None:
        self._config = config
        self._projects = projects
        self._permissions = permissions
        self._event_bus = event_bus
        self._lock = threading.RLock()
        self._transfers: dict[str, _TransferSession] = {}

    def list_files(
        self,
        project_name: str | None = None,
        relative_dir: str = ".",
        root_path: str | None = None,
    ) -> list[dict[str, Any]]:
        target, root, _ = self._projects.resolve_target_path(
            project_name,
            relative_dir,
            must_exist=True,
            root_path=root_path,
        )
        if not target.is_dir():
            raise NotADirectoryError(f"Path is not a directory: {relative_dir}")
        entries: list[dict[str, Any]] = []
        for item in sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
            try:
                if self._projects._is_blocked_system_or_agent_path(item.resolve()):
                    continue
                stat = item.stat()
                entries.append(
                    {
                        "name": item.name,
                        "relative_path": str(item.relative_to(root)).replace("\\", "/"),
                        "is_dir": item.is_dir(),
                        "size": stat.st_size,
                        "modified_at": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
                    }
                )
            except (PermissionError, OSError):
                continue
        return entries

    def list_files_response(
        self,
        project_name: str | None = None,
        relative_dir: str = ".",
        root_path: str | None = None,
    ) -> dict[str, Any]:
        target, root, scope_name = self._projects.resolve_target_path(
            project_name,
            relative_dir,
            must_exist=True,
            root_path=root_path,
        )
        entries = self.list_files(project_name, relative_dir=relative_dir, root_path=root_path)
        rel_cur = str(target.relative_to(root)).replace("\\", "/")
        return {
            "entries": entries,
            "project_name": scope_name,
            "browse_mode": scope_name == "__pc__",
            "current_dir": "." if rel_cur == "" else rel_cur,
            "root": str(root),
            "approved_roots": [str(r) for r in self._projects.get_approved_browse_roots()],
        }

    def get_metadata(
        self,
        project_name: str | None,
        relative_path: str,
        root_path: str | None = None,
    ) -> dict[str, Any]:
        target, root, _ = self._projects.resolve_target_path(
            project_name,
            relative_path,
            must_exist=True,
            root_path=root_path,
        )
        stat = target.stat()
        return {
            "name": target.name,
            "relative_path": str(target.relative_to(root)).replace("\\", "/"),
            "is_dir": target.is_dir(),
            "is_file": target.is_file(),
            "size": stat.st_size,
            "extension": target.suffix.lower(),
            "modified_at": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
        }

    def read_text(
        self,
        project_name: str | None,
        relative_path: str,
        encoding: str = "utf-8",
        root_path: str | None = None,
    ) -> dict[str, Any]:
        target, _, _ = self._projects.resolve_target_path(
            project_name,
            relative_path,
            must_exist=True,
            root_path=root_path,
        )
        if not target.is_file():
            raise IsADirectoryError(f"Cannot read directory as text: {relative_path}")
        size = target.stat().st_size
        if size > self._config.max_text_file_read_bytes:
            raise ValueError(
                f"File size ({size} bytes) exceeds max_text_file_read_bytes ({self._config.max_text_file_read_bytes})."
            )
        content = target.read_text(encoding=encoding)
        return {"relative_path": relative_path, "size": size, "content": content}

    def write_text(
        self,
        project_name: str | None,
        relative_path: str,
        content: str,
        encoding: str = "utf-8",
        create_parents: bool = True,
        root_path: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(content, str):
            raise ValueError("content must be a string.")
        target, _, _ = self._projects.resolve_target_path(
            project_name,
            relative_path,
            must_exist=False,
            root_path=root_path,
        )
        if target.exists() and target.is_dir():
            raise IsADirectoryError(f"Target is a directory: {relative_path}")
        if create_parents:
            target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding=encoding)
        return {"relative_path": relative_path, "bytes_written": len(content.encode(encoding))}

    def create_folder(
        self,
        project_name: str | None,
        relative_path: str,
        root_path: str | None = None,
    ) -> dict[str, Any]:
        target, _, _ = self._projects.resolve_target_path(
            project_name,
            relative_path,
            must_exist=False,
            root_path=root_path,
        )
        target.mkdir(parents=True, exist_ok=True)
        return {"relative_path": relative_path, "created": True}

    def rename_file(
        self,
        project_name: str | None,
        source_rel: str,
        dest_rel: str,
        root_path: str | None = None,
    ) -> dict[str, Any]:
        src, _, _ = self._projects.resolve_target_path(
            project_name,
            source_rel,
            must_exist=True,
            root_path=root_path,
        )
        dst, _, _ = self._projects.resolve_target_path(
            project_name,
            dest_rel,
            must_exist=False,
            root_path=root_path,
        )
        dst.parent.mkdir(parents=True, exist_ok=True)
        src.rename(dst)
        return {"source": source_rel, "destination": dest_rel}

    def copy_file(
        self,
        project_name: str | None,
        source_rel: str,
        dest_rel: str,
        root_path: str | None = None,
    ) -> dict[str, Any]:
        src, _, _ = self._projects.resolve_target_path(
            project_name,
            source_rel,
            must_exist=True,
            root_path=root_path,
        )
        if not src.is_file():
            raise IsADirectoryError(f"Source must be a file: {source_rel}")
        dst, _, _ = self._projects.resolve_target_path(
            project_name,
            dest_rel,
            must_exist=False,
            root_path=root_path,
        )
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        return {"source": source_rel, "destination": dest_rel}

    def delete_file(
        self,
        project_name: str | None,
        relative_path: str,
        confirmation_token: str | None = None,
        root_path: str | None = None,
    ) -> dict[str, Any]:
        target, root, scope_name = self._projects.resolve_target_path(
            project_name,
            relative_path,
            must_exist=True,
            root_path=root_path,
        )
        if target == root:
            raise PermissionError("Cannot delete the registered root directory.")

        expected_target = f"{scope_name}:{relative_path}"
        self._permissions.consume_confirmation(
            confirmation_token,
            expected_action="file.delete",
            expected_target=expected_target,
        )

        if target.is_dir():
            shutil.rmtree(target)
        else:
            target.unlink()
        return {"relative_path": relative_path, "deleted": True}

    # ------------------------------------------------------------------
    # Secure Chunked File Transfer (Phase 5)
    # ------------------------------------------------------------------
    def _purge_expired_transfers_locked(self, now: float) -> None:
        expired_ids = [tid for tid, sess in self._transfers.items() if sess.expires_at <= now]
        for tid in expired_ids:
            sess = self._transfers.pop(tid)
            if sess.part_path and sess.part_path.exists():
                sess.part_path.unlink(missing_ok=True)

    def initiate_transfer(
        self,
        project_name: str | None,
        relative_path: str,
        direction: str,
        file_size: int | None = None,
        sha256: str | None = None,
        mime_type: str = "application/octet-stream",
        chunk_size: int | None = None,
        request_id: str | None = None,
        session_id: str | None = None,
        root_path: str | None = None,
    ) -> dict[str, Any]:
        if direction not in ("upload", "download"):
            raise FileTransferError("direction must be 'upload' or 'download'.")

        if direction == "upload":
            self._permissions.assert_scope(PermissionScope.FILE_WRITE)
        else:
            self._permissions.assert_scope(PermissionScope.FILE_READ)

        c_size = int(chunk_size or self._config.file_chunk_size_bytes)
        if not (1024 <= c_size <= self._config.file_chunk_size_bytes):
            raise FileTransferError(
                f"chunk_size must be between 1024 and {self._config.file_chunk_size_bytes} bytes."
            )

        now = time.monotonic()
        with self._lock:
            self._purge_expired_transfers_locked(now)
            if len(self._transfers) >= self._config.max_active_file_transfers:
                raise FileTransferError(
                    f"Maximum active file transfers ({self._config.max_active_file_transfers}) reached."
                )

            if direction == "upload":
                if isinstance(file_size, bool) or not isinstance(file_size, int) or file_size < 0:
                    raise FileTransferError("upload requires a non-negative integer file_size.")
                if file_size > self._config.max_file_transfer_bytes:
                    raise FileTransferError(
                        f"file_size ({file_size}) exceeds max_file_transfer_bytes ({self._config.max_file_transfer_bytes})."
                    )
                if not isinstance(sha256, str) or len(sha256.strip()) != 64:
                    raise FileTransferError("upload requires a 64-char hex sha256 checksum.")
                target, _, scope_name = self._projects.resolve_target_path(
                    project_name,
                    relative_path,
                    must_exist=False,
                    root_path=root_path,
                )
                if target.exists() and target.is_dir():
                    raise IsADirectoryError(f"Target is a directory: {relative_path}")
                if target.is_symlink():
                    raise FileTransferError("Refusing to write to a symlink destination.")
                free_bytes = shutil.disk_usage(target.parent if target.parent.exists() else Path.cwd()).free
                if file_size > free_bytes:
                    raise FileTransferError(
                        f"Insufficient disk space ({free_bytes} bytes free) for upload ({file_size} bytes)."
                    )
                target.parent.mkdir(parents=True, exist_ok=True)
                transfer_id = f"xfer_{uuid.uuid4().hex[:12]}"
                part_path = target.with_name(f".{target.name}.{transfer_id}.part")
                # Pre-create empty staging file
                part_path.write_bytes(b"")
                total_chunks = max(1, math.ceil(file_size / c_size)) if file_size > 0 else 0
                expected_sha = sha256.strip().lower()
                actual_size = file_size
            else:
                target, _, scope_name = self._projects.resolve_target_path(
                    project_name,
                    relative_path,
                    must_exist=True,
                    root_path=root_path,
                )
                if not target.is_file():
                    raise IsADirectoryError(f"Source is not a file: {relative_path}")
                actual_size = target.stat().st_size
                if actual_size > self._config.max_file_transfer_bytes:
                    raise FileTransferError(
                        f"File size ({actual_size}) exceeds max_file_transfer_bytes ({self._config.max_file_transfer_bytes})."
                    )
                h = hashlib.sha256()
                with target.open("rb") as fh:
                    while True:
                        blk = fh.read(c_size)
                        if not blk:
                            break
                        h.update(blk)
                expected_sha = h.hexdigest()
                transfer_id = f"xfer_{uuid.uuid4().hex[:12]}"
                part_path = None
                total_chunks = max(1, math.ceil(actual_size / c_size)) if actual_size > 0 else 0

            sess = _TransferSession(
                transfer_id=transfer_id,
                request_id=request_id,
                session_id=session_id,
                project_name=scope_name,
                relative_path=relative_path,
                direction=direction,
                target_path=target,
                part_path=part_path,
                file_size=actual_size,
                chunk_size=c_size,
                total_chunks=total_chunks,
                expected_sha256=expected_sha,
                mime_type=mime_type,
                created_at=now,
                expires_at=now + self._config.file_transfer_timeout_sec,
            )
            self._transfers[transfer_id] = sess

        return {
            "accepted": True,
            "transfer_id": transfer_id,
            "direction": direction,
            "file_name": target.name,
            "file_size": actual_size,
            "chunk_size": c_size,
            "total_chunks": total_chunks,
            "sha256": expected_sha,
            "mime_type": mime_type,
        }

    @staticmethod
    def _assert_session_owner(sess: _TransferSession, session_id: str | None) -> None:
        if sess.session_id is not None and session_id != sess.session_id:
            raise PermissionDeniedError("Transfer session belongs to a different controller session.")

    def handle_upload_chunk(
        self,
        transfer_id: str,
        chunk_index: int,
        chunk_sha256: str,
        data_bytes: bytes | None = None,
        data_b64: str | None = None,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        self._permissions.assert_scope(PermissionScope.FILE_WRITE)
        if data_bytes is None:
            if not isinstance(data_b64, str):
                raise FileTransferError("Chunk requires raw bytes or data_b64.")
            try:
                data_bytes = base64.b64decode(data_b64)
            except Exception as exc:
                raise FileTransferError("Invalid base64 chunk data.") from exc

        if not isinstance(chunk_sha256, str) or len(chunk_sha256.strip()) != 64:
            raise FileTransferError("chunk_sha256 must be a 64-char hex SHA-256 digest.")

        actual_chunk_sha = hashlib.sha256(data_bytes).hexdigest()
        if actual_chunk_sha != chunk_sha256.strip().lower():
            raise FileTransferError(f"Chunk {chunk_index} checksum mismatch.")

        now = time.monotonic()
        with self._lock:
            self._purge_expired_transfers_locked(now)
            sess = self._transfers.get(transfer_id)
            if sess is None:
                raise LookupError(f"Transfer '{transfer_id}' not found or expired.")
            self._assert_session_owner(sess, session_id)
            if sess.direction != "upload" or sess.part_path is None:
                raise FileTransferError("Transfer is not an upload session.")
            if isinstance(chunk_index, bool) or not isinstance(chunk_index, int) or not (0 <= chunk_index < sess.total_chunks):
                raise FileTransferError(f"chunk_index {chunk_index} out of range 0..{sess.total_chunks - 1}.")
            if len(data_bytes) > sess.chunk_size:
                raise FileTransferError("Chunk exceeds negotiated chunk_size.")

            # Idempotent retry handling without duplicate writes
            if chunk_index not in sess.received_chunks:
                offset = chunk_index * sess.chunk_size
                if offset + len(data_bytes) > sess.file_size:
                    raise FileTransferError("Chunk write exceeds declared file_size.")
                with sess.part_path.open("r+b") as fh:
                    fh.seek(offset)
                    fh.write(data_bytes)
                sess.received_chunks.add(chunk_index)
                sess.bytes_transferred += len(data_bytes)
            sess.expires_at = now + self._config.file_transfer_timeout_sec

            progress = {
                "request_id": sess.request_id,
                "transfer_id": transfer_id,
                "chunk_index": chunk_index,
                "received_chunks": len(sess.received_chunks),
                "total_chunks": sess.total_chunks,
                "bytes_transferred": sess.bytes_transferred,
                "file_size": sess.file_size,
            }
        if self._event_bus is not None:
            self._event_bus.publish("file.transfer_progress", progress)
        return progress

    def read_download_chunk(self, transfer_id: str, chunk_index: int, session_id: str | None = None) -> dict[str, Any]:
        self._permissions.assert_scope(PermissionScope.FILE_READ)
        now = time.monotonic()
        with self._lock:
            self._purge_expired_transfers_locked(now)
            sess = self._transfers.get(transfer_id)
            if sess is None:
                raise LookupError(f"Transfer '{transfer_id}' not found or expired.")
            self._assert_session_owner(sess, session_id)
            if sess.direction != "download":
                raise FileTransferError("Transfer is not a download session.")
            if isinstance(chunk_index, bool) or not isinstance(chunk_index, int) or not (0 <= chunk_index < sess.total_chunks):
                raise FileTransferError(f"chunk_index {chunk_index} out of range.")
            offset = chunk_index * sess.chunk_size
            with sess.target_path.open("rb") as fh:
                fh.seek(offset)
                raw = fh.read(sess.chunk_size)
            sess.expires_at = now + self._config.file_transfer_timeout_sec
            return {
                "transfer_id": transfer_id,
                "chunk_index": chunk_index,
                "total_chunks": sess.total_chunks,
                "chunk_sha256": hashlib.sha256(raw).hexdigest(),
                "data_b64": base64.b64encode(raw).decode("ascii"),
            }

    def complete_transfer(self, transfer_id: str, session_id: str | None = None) -> dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            self._purge_expired_transfers_locked(now)
            sess = self._transfers.get(transfer_id)
            if sess is None:
                raise LookupError(f"Transfer '{transfer_id}' not found or expired.")
            self._assert_session_owner(sess, session_id)
            req_scope = PermissionScope.FILE_WRITE if sess.direction == "upload" else PermissionScope.FILE_READ
            self._permissions.assert_scope(req_scope)
            sess = self._transfers.pop(transfer_id)

        if sess.direction == "download":
            return {"transfer_id": transfer_id, "completed": True, "sha256": sess.expected_sha256}

        assert sess.part_path is not None
        try:
            if len(sess.received_chunks) != sess.total_chunks:
                raise FileTransferError(
                    f"Incomplete upload: received {len(sess.received_chunks)}/{sess.total_chunks} chunks."
                )
            h = hashlib.sha256()
            with sess.part_path.open("rb") as fh:
                while True:
                    blk = fh.read(sess.chunk_size)
                    if not blk:
                        break
                    h.update(blk)
            actual_sha = h.hexdigest()
            if actual_sha != sess.expected_sha256:
                raise FileTransferError("Final file SHA-256 verification failed.")
            if sess.target_path.is_symlink():
                raise FileTransferError("Refusing to overwrite a symlink destination.")
            os.replace(sess.part_path, sess.target_path)
            return {
                "transfer_id": transfer_id,
                "completed": True,
                "relative_path": sess.relative_path,
                "file_size": sess.file_size,
                "sha256": actual_sha,
            }
        except Exception:
            sess.part_path.unlink(missing_ok=True)
            raise

    def cancel_transfer(self, transfer_id: str, session_id: str | None = None) -> dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            self._purge_expired_transfers_locked(now)
            sess = self._transfers.get(transfer_id)
            if sess is None:
                raise LookupError(f"Transfer '{transfer_id}' not found.")
            self._assert_session_owner(sess, session_id)
            req_scope = PermissionScope.FILE_WRITE if sess.direction == "upload" else PermissionScope.FILE_READ
            self._permissions.assert_scope(req_scope)
            sess = self._transfers.pop(transfer_id)
        if sess.part_path and sess.part_path.exists():
            sess.part_path.unlink(missing_ok=True)
        return {"transfer_id": transfer_id, "cancelled": True}

    def active_transfer_count(self) -> int:
        now = time.monotonic()
        with self._lock:
            self._purge_expired_transfers_locked(now)
            return len(self._transfers)

    def cleanup_all_transfers(self) -> int:
        """Abort all active transfers and remove any .part staging files on disconnect."""
        with self._lock:
            sessions = list(self._transfers.values())
            self._transfers.clear()
        for sess in sessions:
            if sess.part_path and sess.part_path.exists():
                sess.part_path.unlink(missing_ok=True)
        return len(sessions)
