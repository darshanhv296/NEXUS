"""Persistent DPAPI + HMAC integrity-checked authentication cooldown guard."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from pathlib import Path
from typing import Any

from core.audit import AuditLogger
from core.dpapi import dpapi_protect, dpapi_unprotect


class AuthCooldownError(PermissionError):
    """Raised when too many incorrect password attempts trigger a persistent cooldown."""


class PersistentAuthCooldown:
    """Enforces 3 incorrect-password attempts -> 5-minute persistent cooldown across restarts.

    Tracks failures globally across all connections/devices so opening another connection
    or changing device_id cannot bypass cooldown. Only actual incorrect password proofs
    increment the failure counter; network timeouts or missing files do not.
    """

    def __init__(
        self,
        state_dir: Path,
        audit: AuditLogger,
        max_failures: int = 3,
        cooldown_sec: int = 300,
    ) -> None:
        self._state_dir = Path(state_dir)
        self._state_dir.mkdir(parents=True, exist_ok=True)
        self._state_file = self._state_dir / "auth_cooldown.dpapi"
        self._key_file = self._state_dir / "auth_cooldown_hmac.dpapi"
        self._audit = audit
        self._max_failures = int(max_failures)
        self._cooldown_sec = int(cooldown_sec)
        self._lock = threading.RLock()
        self._hmac_key = self._load_or_create_key()

    def _load_or_create_key(self) -> bytes:
        if self._key_file.exists():
            return dpapi_unprotect(self._key_file.read_bytes())
        key = secrets.token_bytes(32)
        self._key_file.write_bytes(dpapi_protect(key))
        return key

    def _sign(self, state: dict[str, Any]) -> str:
        canonical = json.dumps(
            {
                "failed_attempts": int(state["failed_attempts"]),
                "cooldown_until": float(state["cooldown_until"]),
            },
            sort_keys=True,
        ).encode("utf-8")
        return hmac.new(self._hmac_key, canonical, hashlib.sha256).hexdigest()

    def _load_state(self) -> dict[str, Any]:
        if not self._state_file.exists():
            return {"failed_attempts": 0, "cooldown_until": 0.0}
        try:
            raw = dpapi_unprotect(self._state_file.read_bytes())
            data = json.loads(raw.decode("utf-8"))
            tag = str(data.get("hmac", ""))
            expected = self._sign(data)
            if not hmac.compare_digest(tag, expected):
                # Fail closed on tampering with a full cooldown
                return {"failed_attempts": self._max_failures, "cooldown_until": time.time() + self._cooldown_sec}
            return {
                "failed_attempts": int(data.get("failed_attempts", 0)),
                "cooldown_until": float(data.get("cooldown_until", 0.0)),
            }
        except Exception:
            return {"failed_attempts": self._max_failures, "cooldown_until": time.time() + self._cooldown_sec}

    def _save_state(self, state: dict[str, Any]) -> None:
        payload = {
            "failed_attempts": int(state["failed_attempts"]),
            "cooldown_until": float(state["cooldown_until"]),
        }
        payload["hmac"] = self._sign(payload)
        protected = dpapi_protect(json.dumps(payload).encode("utf-8"))
        tmp = self._state_file.with_suffix(".tmp")
        tmp.write_bytes(protected)
        os.replace(tmp, self._state_file)

    def assert_allowed(self, device_id: str = "") -> None:
        """Raise AuthCooldownError if persistent cooldown is currently active."""
        now = time.time()
        with self._lock:
            state = self._load_state()
            until = state["cooldown_until"]
            if until > now:
                remaining = int(until - now) + 1
                self._audit.record(
                    "auth.cooldown_blocked",
                    "denied",
                    {"device_id": device_id, "retry_after_sec": remaining},
                )
                raise AuthCooldownError(
                    f"Authentication temporarily locked after {self._max_failures} failed attempts. Retry in {remaining}s."
                )
            if until > 0.0 and until <= now:
                # Cooldown expired: reset state cleanly
                self._save_state({"failed_attempts": 0, "cooldown_until": 0.0})

    def record_failure(self, device_id: str = "", source: str = "password") -> dict[str, Any]:
        """Increment failure count; trigger 5-minute persistent cooldown on reaching max_failures."""
        now = time.time()
        with self._lock:
            state = self._load_state()
            if state["cooldown_until"] > now:
                remaining = int(state["cooldown_until"] - now) + 1
                return {"locked": True, "attempts": state["failed_attempts"], "retry_after_sec": remaining}
            attempts = int(state["failed_attempts"]) + 1
            if attempts >= self._max_failures:
                until = now + self._cooldown_sec
                self._save_state({"failed_attempts": attempts, "cooldown_until": until})
                self._audit.record(
                    "auth.cooldown_triggered",
                    "denied",
                    {"device_id": device_id, "source": source, "cooldown_sec": self._cooldown_sec},
                )
                return {"locked": True, "attempts": attempts, "retry_after_sec": self._cooldown_sec}
            self._save_state({"failed_attempts": attempts, "cooldown_until": 0.0})
            self._audit.record(
                "auth.failed_attempt",
                "denied",
                {"device_id": device_id, "source": source, "attempt": attempts, "max_attempts": self._max_failures},
            )
            return {"locked": False, "attempts": attempts, "remaining_attempts": self._max_failures - attempts}

    def reset(self) -> None:
        """Clear failed attempts after a valid credential authentication."""
        with self._lock:
            if self._state_file.exists():
                self._save_state({"failed_attempts": 0, "cooldown_until": 0.0})

    def get_status(self) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            state = self._load_state()
            until = state["cooldown_until"]
            locked = until > now
            return {
                "locked": locked,
                "failed_attempts": state["failed_attempts"],
                "max_failures": self._max_failures,
                "retry_after_sec": (int(until - now) + 1) if locked else 0,
            }
