"""Local logging and persistent audit trail for NEXUS."""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from storage.database import Database


def setup_logging(logs_dir: Path, debug: bool = False, max_bytes: int = 5 * 1024 * 1024, backup_count: int = 5) -> logging.Logger:
    """Configure rotating file logging and optional console output for debug mode."""
    logs_dir.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("remote296")
    logger.setLevel(logging.DEBUG if debug else logging.INFO)
    logger.handlers.clear()
    logger.propagate = False

    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    file_handler = RotatingFileHandler(
        filename=str(logs_dir / "agent.log"),
        maxBytes=max_bytes,
        backupCount=backup_count,
        encoding="utf-8",
    )
    file_handler.setLevel(logging.DEBUG if debug else logging.INFO)
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    if debug:
        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.DEBUG)
        console_handler.setFormatter(formatter)
        logger.addHandler(console_handler)

    return logger


_SENSITIVE_DETAIL_KEYS = frozenset(
    {"password", "secret", "token", "key", "proof", "signature", "private_key", "input", "text", "command_preview"}
)


def _redact_details(details: dict[str, Any] | None) -> str:
    if not details:
        return ""
    safe = {
        k: ("[REDACTED]" if k.lower() in _SENSITIVE_DETAIL_KEYS else v)
        for k, v in details.items()
    }
    return str(safe)[:280]


class AuditLogger:
    """Records security-relevant operations to both SQLite audit_log and local log file."""

    def __init__(self, db: Database, logger: logging.Logger | None = None) -> None:
        self._db = db
        self._logger = logger or logging.getLogger("remote296.audit")

    def record(
        self,
        operation: str,
        status: str,
        details: dict[str, Any] | None = None,
        request_id: str | None = None,
        actor: str = "local_user",
    ) -> int:
        """Persist an audit event and emit a structured log line."""
        row_id = self._db.insert_audit(
            operation=operation,
            status=status,
            details=details,
            request_id=request_id,
            actor=actor,
        )
        det = details or {}
        dev_id = str(det.get("apk_id") or det.get("device_id") or "") or None
        sess_id = str(det.get("session_id") or "") or None
        safe_summary = _redact_details(det)

        if operation.startswith("security.") or operation.startswith("relay.") or status in ("denied", "rejected", "failed"):
            sev = "high" if status in ("denied", "rejected") and ("blocked" in operation or "auth" in operation or "replay" in operation or "sig" in operation) else ("medium" if status in ("denied", "rejected", "failed") else "info")
            try:
                self._db.record_security_event(
                    severity=sev,
                    event_type=operation,
                    summary=f"{operation} ({status}): {safe_summary}" if safe_summary else f"{operation} ({status})",
                    device_id=dev_id,
                    session_id=sess_id,
                )
            except Exception:
                pass

        category = operation.split(".", 1)[0] if "." in operation else "agent"
        try:
            self._db.record_activity(
                category=category,
                action=operation,
                status=status,
                device_id=dev_id,
                session_id=sess_id,
                detail=safe_summary,
            )
        except Exception:
            pass

        self._logger.info(
            "AUDIT id=%s op=%s status=%s req=%s actor=%s details=%s",
            row_id,
            operation,
            status,
            request_id or "-",
            actor,
            det,
        )
        return row_id

    def recent(self, limit: int = 100) -> list[dict[str, Any]]:
        """Return recent audit records."""
        return self._db.list_audit_logs(limit=limit)
