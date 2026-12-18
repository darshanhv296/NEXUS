"""Layer 2: Manual Password Authentication for NEXUS.

Note on OPAQUE:
    Python lacks a widely maintained, prebuilt Windows-compatible OPAQUE PAKE wheel.
    Therefore, this module implements a standard PBKDF2-HMAC-SHA256 verifier +
    transcript-bound HMAC-SHA256 challenge-response proof inside the authenticated
    X25519/TLS channel. Plaintext passwords are never transmitted over the network,
    never stored in SQLite, never logged, and never used as application encryption keys.
    The interface is isolated so an OPAQUE library can replace this verifier later.
"""

from __future__ import annotations

import hashlib
import hmac
import threading
import time
from typing import Any

from core.audit import AuditLogger
from core.auth_cooldown import AuthCooldownError, PersistentAuthCooldown


class ManualAuthError(PermissionError):
    """Raised when manual password configuration or verification fails."""


class ManualPasswordAuthenticator:
    """Validates manual password proofs with rate limiting and temporary lockout."""

    MIN_PASSWORD_LENGTH = 8

    def __init__(
        self,
        configured_password: str,
        audit: AuditLogger,
        max_failures: int = 3,
        lockout_seconds: int = 300,
        cooldown: PersistentAuthCooldown | None = None,
    ) -> None:
        self._audit = audit
        self._max_failures = max_failures
        self._lockout_seconds = lockout_seconds
        self._cooldown = cooldown
        self._lock = threading.RLock()
        self._failures: dict[str, int] = {}
        self._locked_until: dict[str, float] = {}

        # Derive an in-memory verifier key (never store or expose the raw password)
        self._configured = bool(configured_password and len(configured_password) >= self.MIN_PASSWORD_LENGTH)
        self._weak_or_missing_reason = (
            "MANUAL_PASSWORD is not configured."
            if not configured_password
            else f"MANUAL_PASSWORD must be at least {self.MIN_PASSWORD_LENGTH} characters."
            if len(configured_password) < self.MIN_PASSWORD_LENGTH
            else ""
        )
        if self._configured:
            self._verifier_key = hashlib.pbkdf2_hmac(
                "sha256",
                configured_password.encode("utf-8"),
                b"REMOTE296-MANUAL-AUTH-VERIFIER-V2",
                120_000,
            )
        else:
            self._verifier_key = b""

    @property
    def is_configured(self) -> bool:
        return self._configured

    def ensure_configured(self) -> None:
        if not self._configured:
            raise ManualAuthError(self._weak_or_missing_reason or "Manual password authentication is not configured.")

    @staticmethod
    def compute_client_proof(
        plaintext_password: str,
        device_id: str,
        session_id: str,
        challenge_nonce: str,
        protocol_version: str = "2.0",
    ) -> str:
        """Helper for clients/tests to compute a zero-plaintext challenge proof."""
        verifier_key = hashlib.pbkdf2_hmac(
            "sha256",
            plaintext_password.encode("utf-8"),
            b"REMOTE296-MANUAL-AUTH-VERIFIER-V2",
            120_000,
        )
        transcript = f"REMOTE296|{protocol_version}|{device_id}|{session_id}|{challenge_nonce}".encode("utf-8")
        return hmac.new(verifier_key, transcript, hashlib.sha256).hexdigest()

    def verify_proof(
        self,
        device_id: str,
        session_id: str,
        challenge_nonce: str,
        client_proof_hex: str,
        protocol_version: str = "2.0",
    ) -> dict[str, Any]:
        """Verify challenge-response proof without ever receiving or logging the plaintext password."""
        self.ensure_configured()
        if not isinstance(client_proof_hex, str) or not client_proof_hex.strip():
            raise ManualAuthError("Missing manual password proof.")

        now = time.monotonic()
        if self._cooldown is not None:
            try:
                self._cooldown.assert_allowed(device_id)
            except AuthCooldownError as exc:
                raise ManualAuthError(str(exc)) from exc
        else:
            with self._lock:
                until = self._locked_until.get(device_id, 0.0)
                if now < until:
                    remaining = int(until - now) + 1
                    self._audit.record(
                        "auth.manual_password.locked",
                        "denied",
                        {"device_id": device_id, "retry_after_sec": remaining},
                    )
                    raise ManualAuthError(f"Manual authentication temporarily locked. Retry in {remaining}s.")

        transcript = f"REMOTE296|{protocol_version}|{device_id}|{session_id}|{challenge_nonce}".encode("utf-8")
        expected = hmac.new(self._verifier_key, transcript, hashlib.sha256).hexdigest()
        ok = hmac.compare_digest(expected, client_proof_hex.strip().lower())

        if self._cooldown is not None:
            if ok:
                self._cooldown.reset()
                self._audit.record("auth.manual_password", "ok", {"device_id": device_id, "session_id": session_id})
                return {"verified": True}
            cd = self._cooldown.record_failure(device_id, source="manual_password")
            if cd.get("locked"):
                raise ManualAuthError(
                    f"Manual authentication temporarily locked. Retry in {cd.get('retry_after_sec', self._lockout_seconds)}s."
                )
            raise ManualAuthError("Invalid manual password proof.")

        with self._lock:
            if ok:
                self._failures.pop(device_id, None)
                self._locked_until.pop(device_id, None)
                self._audit.record("auth.manual_password", "ok", {"device_id": device_id, "session_id": session_id})
                return {"verified": True}

            count = self._failures.get(device_id, 0) + 1
            self._failures[device_id] = count
            if count >= self._max_failures:
                self._locked_until[device_id] = now + self._lockout_seconds
                self._failures[device_id] = 0
                self._audit.record(
                    "auth.manual_password.lockout",
                    "denied",
                    {"device_id": device_id, "lockout_sec": self._lockout_seconds},
                )
            else:
                self._audit.record(
                    "auth.manual_password",
                    "denied",
                    {"device_id": device_id, "attempt": count},
                )
        raise ManualAuthError("Invalid manual password proof.")
