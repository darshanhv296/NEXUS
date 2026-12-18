"""Device pairing, session authentication, HMAC integrity, and rate limiting for NEXUS."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import socket
import threading
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from config import AgentConfig
from core.audit import AuditLogger
from core.auth_cooldown import AuthCooldownError, PersistentAuthCooldown
from core.crypto_channel import (
    CryptoChannelError,
    SessionCryptoChannel,
    compute_handshake_transcript_hash,
    derive_x25519_shared_secret,
    generate_ephemeral_x25519,
)
from core.dpapi import dpapi_protect, dpapi_unprotect
from core.manual_auth import ManualPasswordAuthenticator
from core.rotating_auth import RotatingCredentialManager
from storage.database import Database


class AuthenticationError(PermissionError):
    """Raised when device pairing, session token, or signature verification fails."""


class RateLimitExceededError(RuntimeError):
    """Raised when a client exceeds the configured request rate limit."""


class ControllerBusyError(PermissionError):
    """Raised when a second controller attempts to connect while another controller is active."""


class RemoteDisabledError(PermissionError):
    """Raised when Remote control is turned OFF on the PC."""


@dataclass
class PendingPairing:
    """In-memory, short-lived local pairing code."""

    code: str
    expires_at: float


@dataclass
class PendingHandshake:
    """In-memory, short-lived X25519/Ed25519 handshake state."""

    session_id: str
    device_id: str
    server_nonce: str
    client_nonce: str
    pc_x25519_priv: Any
    pc_x25519_pub_b64: str
    expires_at: float


class RateLimiter:
    """Thread-safe sliding-window rate limiter with bounded bucket eviction."""

    def __init__(self, max_requests: int = 120, window_sec: int = 60, max_buckets: int = 1024) -> None:
        self._max_requests = max_requests
        self._window_sec = window_sec
        self._max_buckets = max(64, int(max_buckets))
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def _prune_stale_locked(self, cutoff: float) -> None:
        if len(self._buckets) < self._max_buckets:
            return
        stale_keys = [k for k, dq in self._buckets.items() if not dq or dq[-1] <= cutoff]
        for k in stale_keys:
            del self._buckets[k]
        if len(self._buckets) >= self._max_buckets:
            overflow = len(self._buckets) - self._max_buckets + 1
            oldest = sorted(self._buckets.items(), key=lambda kv: kv[1][-1] if kv[1] else 0.0)[:overflow]
            for k, _ in oldest:
                self._buckets.pop(k, None)

    def check(self, key: str) -> None:
        now = time.monotonic()
        cutoff = now - self._window_sec
        with self._lock:
            if key not in self._buckets:
                self._prune_stale_locked(cutoff)
            q = self._buckets[key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self._max_requests:
                raise RateLimitExceededError(
                    f"Rate limit exceeded ({self._max_requests} requests per {self._window_sec}s)."
                )
            q.append(now)


def classify_action_rate_category(action: str | None) -> str:
    """Map an AgentRequest action/operation to its traffic rate-limit category."""
    op = (action or "").strip().lower()
    if op.startswith("mouse.") or op.startswith("keyboard."):
        return "input"
    if op.startswith("desktop.") or op in ("app.capture_window", "app.icon"):
        return "stream"
    if op.startswith("file."):
        return "file_transfer"
    if op == "auth.heartbeat":
        return "heartbeat"
    return "control"


class SecurityManager:
    """Manages device pairing, session lifecycle, secret storage, and message integrity."""

    def __init__(self, config: AgentConfig, db: Database, audit: AuditLogger) -> None:
        self._config = config
        self._db = db
        self._audit = audit
        self._lock = threading.RLock()
        self._pending_pairings: dict[str, PendingPairing] = {}
        self._rate_limiter = RateLimiter(
            max_requests=config.rate_limit_max_requests,
            window_sec=config.rate_limit_window_sec,
        )
        cat_win = max(1, int(getattr(config, "rate_limit_category_window_sec", 10)))
        self._category_limiters: dict[str, RateLimiter] = {
            "input": RateLimiter(
                max_requests=max(60, int(getattr(config, "rate_limit_input_max_requests", 1200))),
                window_sec=cat_win,
            ),
            "stream": RateLimiter(
                max_requests=max(30, int(getattr(config, "rate_limit_stream_max_requests", 800))),
                window_sec=cat_win,
            ),
            "file_transfer": RateLimiter(
                max_requests=max(20, int(getattr(config, "rate_limit_file_max_requests", 400))),
                window_sec=cat_win,
            ),
            "heartbeat": RateLimiter(
                max_requests=max(10, int(getattr(config, "rate_limit_heartbeat_max_requests", 60))),
                window_sec=cat_win,
            ),
            "control": RateLimiter(
                max_requests=max(10, int(getattr(config, "rate_limit_control_max_requests", config.rate_limit_max_requests))),
                window_sec=max(1, int(config.rate_limit_window_sec)),
            ),
        }
        self._fernet = self._load_or_create_fernet()
        self._pc_device_id = self._load_or_create_pc_device_id(config.render_device_id)
        self._pc_device_name = self._load_or_create_pc_device_name()
        self._pc_ed25519_priv = self._load_or_create_pc_identity()
        self._cooldown = PersistentAuthCooldown(
            state_dir=config.secrets_dir,
            audit=audit,
            max_failures=config.auth_max_failures,
            cooldown_sec=config.auth_cooldown_sec,
        )
        self._manual_auth = ManualPasswordAuthenticator(
            config.manual_password,
            audit,
            max_failures=config.auth_max_failures,
            lockout_seconds=config.auth_cooldown_sec,
            cooldown=self._cooldown,
        )
        self._rotating_auth = RotatingCredentialManager(
            credential_file=config.rotating_password_file,
            state_dir=config.secrets_dir,
            audit=audit,
            mode=config.rotating_credential_mode,
            policy=config.rotating_policy,
            wrap_around=config.rotating_wraparound,
            cooldown=self._cooldown,
            pattern=config.rotation_pattern,
        )

        # Single active controller & Remote ON/OFF state
        self._remote_enabled = True
        self._active_controller_session_id: str | None = None
        self._pending_handshakes: dict[str, PendingHandshake] = {}
        self._session_channels: dict[str, SessionCryptoChannel] = {}
        self._disconnect_hooks: list[Callable[[str], None]] = []
        self._remote_state_hooks: list[Callable[[bool], None]] = []
        self._last_activity_mono: float = time.monotonic()

    def _load_or_create_pc_device_id(self, configured_id: str) -> str:
        """Return configured device_id or load/persist a stable local PC device_id."""
        if configured_id and configured_id.strip():
            return configured_id.strip()
        self._config.ensure_directories()
        id_path = self._config.secrets_dir / "pc_device_id.txt"
        if id_path.exists():
            existing = id_path.read_text(encoding="utf-8").strip()
            if existing:
                return existing
        id_path.write_text("remote296-pc-local", encoding="utf-8")
        return "remote296-pc-local"

    def _load_or_create_pc_device_name(self) -> str:
        """Persist a stable PC name so Render and Android see a consistent device name across restarts."""
        self._config.ensure_directories()
        name_path = self._config.secrets_dir / "pc_device_name.txt"
        if name_path.exists():
            existing = name_path.read_text(encoding="utf-8").strip()
            if existing:
                return existing
        raw_host = socket.gethostname().strip() or "REMOTE296-PC"
        clean_name = re.sub(r"[^A-Za-z0-9_.-]", "-", raw_host)[:64] or "REMOTE296-PC"
        name_path.write_text(clean_name, encoding="utf-8")
        return clean_name

    def _load_or_create_pc_identity(self) -> ed25519.Ed25519PrivateKey:
        """Load persistent DPAPI-protected PC Ed25519 identity or create it once."""
        self._config.ensure_directories()
        id_file = self._config.secrets_dir / "pc_identity.dpapi"
        if id_file.exists():
            raw = dpapi_unprotect(id_file.read_bytes())
            return ed25519.Ed25519PrivateKey.from_private_bytes(raw)
        priv = ed25519.Ed25519PrivateKey.generate()
        raw = priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        tmp = id_file.with_suffix(".tmp")
        tmp.write_bytes(dpapi_protect(raw))
        os.replace(tmp, id_file)
        return priv

    @property
    def pc_device_id(self) -> str:
        return self._pc_device_id

    @property
    def pc_device_name(self) -> str:
        return self._pc_device_name

    @property
    def auth_cooldown(self) -> PersistentAuthCooldown:
        return self._cooldown

    @property
    def pc_public_key_b64(self) -> str:
        raw = self._pc_ed25519_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return base64.b64encode(raw).decode("ascii")

    def sign_relay_registration(self, nonce: str, timestamp: int, device_type: str = "pc") -> str:
        """Sign the Render relay registration transcript using the persistent PC Ed25519 key."""
        payload = f"REMOTE296:REGISTER:{device_type}:{self._pc_device_id}:{nonce}:{int(timestamp)}".encode("utf-8")
        sig = self._pc_ed25519_priv.sign(payload)
        return base64.b64encode(sig).decode("ascii")

    @property
    def manual_auth(self) -> ManualPasswordAuthenticator:
        return self._manual_auth

    @property
    def rotating_auth(self) -> RotatingCredentialManager:
        return self._rotating_auth

    @property
    def remote_enabled(self) -> bool:
        with self._lock:
            return self._remote_enabled

    @property
    def active_controller_session_id(self) -> str | None:
        with self._lock:
            return self._active_controller_session_id

    def register_disconnect_hook(self, hook: Callable[[str], None]) -> None:
        """Register cleanup callback (release inputs, stop stream, etc.) on disconnect/lock."""
        with self._lock:
            self._disconnect_hooks.append(hook)

    def register_remote_state_hook(self, hook: Callable[[bool], None]) -> None:
        """Register callback invoked when remote control is enabled/disabled."""
        with self._lock:
            self._remote_state_hooks.append(hook)

    def set_remote_enabled(self, enabled: bool) -> dict[str, Any]:
        """Turn PC Remote ON or OFF. Turning OFF immediately disconnects and locks."""
        with self._lock:
            self._remote_enabled = bool(enabled)
            hooks = list(self._remote_state_hooks)
        if not enabled:
            self.disconnect_and_lock(reason="remote_off")
        else:
            self._audit.record("security.remote_on", "ok", {})
            for hook in hooks:
                try:
                    hook(True)
                except Exception:
                    pass
        return {"remote_enabled": self._remote_enabled}

    def disconnect_and_lock(self, reason: str = "disconnect") -> dict[str, Any]:
        """Immediately lock remote authorization, destroy session keys, and run cleanup hooks."""
        with self._lock:
            active_sid = self._active_controller_session_id
            self._active_controller_session_id = None
            channels = list(self._session_channels.values())
            self._session_channels.clear()
            self._pending_handshakes.clear()
            hooks = list(self._disconnect_hooks)

        for ch in channels:
            ch.destroy()

        if active_sid:
            self._db.close_session(active_sid, status="disconnected")

        for hook in hooks:
            try:
                hook(reason)
            except Exception:
                pass

        self._audit.record("security.disconnect_and_lock", "ok", {"reason": reason, "session_id": active_sid})
        return {"locked": True, "reason": reason, "closed_session_id": active_sid}

    def _load_or_create_fernet(self) -> Fernet:
        self._config.ensure_directories()
        ks = self._config.keystore_file
        marker = b"DPAPIv1:"
        if ks.exists():
            raw = ks.read_bytes()
            if raw.startswith(marker):
                key = dpapi_unprotect(raw[len(marker) :]).strip()
            else:
                key = raw.strip()
                # Seamlessly migrate legacy plaintext Fernet key to DPAPI-sealed storage
                try:
                    tmp = ks.with_name(f".{ks.name}.tmp")
                    tmp.write_bytes(marker + dpapi_protect(key))
                    os.replace(tmp, ks)
                except OSError:
                    pass
        else:
            key = Fernet.generate_key()
            tmp = ks.with_name(f".{ks.name}.tmp")
            tmp.write_bytes(marker + dpapi_protect(key))
            os.replace(tmp, ks)
        return Fernet(key)

    @staticmethod
    def _hash_secret(secret: str, salt_hex: str) -> str:
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            secret.encode("utf-8"),
            bytes.fromhex(salt_hex),
            120_000,
        )
        return dk.hex()

    @staticmethod
    def _hash_token(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    # ------------------------------------------------------------------
    # Pairing
    # ------------------------------------------------------------------
    def initiate_pairing(self) -> dict[str, Any]:
        """Create a single-use, time-bounded pairing code for local device onboarding."""
        now = time.monotonic()
        with self._lock:
            expired = [c for c, rec in self._pending_pairings.items() if rec.expires_at <= now]
            for c in expired:
                del self._pending_pairings[c]
            code = secrets.token_hex(6).upper()
            self._pending_pairings[code] = PendingPairing(
                code=code,
                expires_at=now + self._config.pairing_code_ttl_sec,
            )
        self._audit.record("security.pairing_initiated", "ok", {"ttl_sec": self._config.pairing_code_ttl_sec})
        return {"pairing_code": code, "expires_in_sec": self._config.pairing_code_ttl_sec}

    def complete_pairing(
        self,
        device_id: str,
        device_name: str,
        pairing_code: str,
        ed25519_public_key_b64: str = "",
    ) -> dict[str, Any]:
        """Verify pairing code, register device in SQLite, and issue one-time device_secret + hmac_key."""
        if not self._config.device_pairing_enabled or not self._config.device_registration_enabled:
            raise AuthenticationError("Device pairing or registration is disabled by configuration.")
        if not isinstance(device_id, str) or not (3 <= len(device_id.strip()) <= 128):
            raise ValueError("device_id must be 3-128 characters.")
        if not isinstance(device_name, str) or not (1 <= len(device_name.strip()) <= 128):
            raise ValueError("device_name must be 1-128 characters.")
        if not isinstance(pairing_code, str) or not pairing_code.strip():
            raise AuthenticationError("Invalid pairing code.")

        self._rate_limiter.check("pairing:complete")
        clean_code = pairing_code.strip().upper()
        now = time.monotonic()
        with self._lock:
            matched_key: str | None = None
            for code, rec in self._pending_pairings.items():
                if hmac.compare_digest(code, clean_code):
                    if rec.expires_at > now:
                        matched_key = code
                    break
            if matched_key is None:
                self._audit.record("security.pairing_failed", "denied", {"device_id": device_id})
                raise AuthenticationError("Invalid or expired pairing code.")
            del self._pending_pairings[matched_key]

        device_secret = secrets.token_urlsafe(32)
        salt_hex = secrets.token_hex(16)
        secret_hash = self._hash_secret(device_secret, salt_hex)

        hmac_key_bytes = secrets.token_bytes(32)
        hmac_key_b64 = base64.b64encode(hmac_key_bytes).decode("ascii")
        hmac_key_enc = self._fernet.encrypt(hmac_key_bytes).decode("ascii")

        self._db.upsert_paired_device(
            device_id=device_id.strip(),
            device_name=device_name.strip(),
            secret_hash=secret_hash,
            secret_salt=salt_hex,
            hmac_key_enc=hmac_key_enc,
            ed25519_public_key_b64=ed25519_public_key_b64.strip() if ed25519_public_key_b64 else "",
        )
        self._audit.record(
            "security.pairing_completed",
            "ok",
            {"device_id": device_id.strip(), "device_name": device_name.strip()},
        )
        return {
            "device_id": device_id.strip(),
            "device_name": device_name.strip(),
            "device_secret": device_secret,
            "hmac_key_base64": hmac_key_b64,
            "pc_device_id": self._pc_device_id,
            "pc_ed25519_public_key_b64": self.pc_public_key_b64,
        }

    def list_paired_devices(self) -> list[dict[str, Any]]:
        return self._db.list_paired_devices()

    def register_relay_pairing(
        self,
        device_id: str,
        device_name: str,
        ed25519_public_key_b64: str,
    ) -> dict[str, Any]:
        """Register a PC-authorized APK identity from Render pairing into the local paired-device DB."""
        if not self._config.device_pairing_enabled or not self._config.device_registration_enabled:
            raise AuthenticationError("Device pairing or registration is disabled by configuration.")
        clean_id = (device_id or "").strip()
        clean_name = (device_name or "").strip()
        clean_pub = (ed25519_public_key_b64 or "").strip()
        if not (3 <= len(clean_id) <= 128):
            raise ValueError("device_id must be 3-128 characters.")
        if not (1 <= len(clean_name) <= 128):
            raise ValueError("device_name must be 1-128 characters.")
        try:
            pub_bytes = base64.b64decode(clean_pub, validate=True)
            if len(pub_bytes) != 32:
                raise ValueError("Ed25519 public key must be 32 bytes.")
            ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
        except Exception as exc:
            raise AuthenticationError(f"Invalid APK Ed25519 public key: {exc}") from exc

        existing = self._db.get_paired_device(clean_id)
        if existing is not None:
            if existing["is_revoked"]:
                self._audit.record("security.relay_pairing_rejected", "denied", {"device_id": clean_id, "reason": "revoked"})
                raise AuthenticationError("APK identity is revoked on this PC.")
            existing_pub = (existing.get("ed25519_public_key_b64") or "").strip()
            if existing_pub and not hmac.compare_digest(existing_pub, clean_pub):
                self._audit.record(
                    "security.relay_pairing_rejected",
                    "denied",
                    {"device_id": clean_id, "reason": "public_key_mismatch"},
                )
                raise AuthenticationError("Duplicate device_id with mismatched Ed25519 public key.")

        device_secret = secrets.token_urlsafe(32)
        salt_hex = secrets.token_hex(16)
        secret_hash = self._hash_secret(device_secret, salt_hex)
        hmac_key_bytes = secrets.token_bytes(32)
        hmac_key_enc = self._fernet.encrypt(hmac_key_bytes).decode("ascii")

        self._db.upsert_paired_device(
            device_id=clean_id,
            device_name=clean_name,
            secret_hash=secret_hash,
            secret_salt=salt_hex,
            hmac_key_enc=hmac_key_enc,
            ed25519_public_key_b64=clean_pub,
        )
        self._audit.record(
            "security.relay_pairing_approved",
            "ok",
            {"device_id": clean_id, "device_name": clean_name},
        )
        return {
            "device_id": clean_id,
            "device_name": clean_name,
            "ed25519_public_key_b64": clean_pub,
            "pc_device_id": self._pc_device_id,
            "pc_ed25519_public_key_b64": self.pc_public_key_b64,
        }

    def process_first_connection_pairing(self, msg: dict[str, Any]) -> dict[str, Any]:
        """Authorize a first-connection Android pairing request using Ed25519 + rotating credentials."""
        if not self._config.device_pairing_enabled or not self._config.device_registration_enabled:
            raise AuthenticationError("Device pairing or registration is disabled by configuration.")
        if not self.remote_enabled:
            raise RemoteDisabledError("Remote control is currently turned OFF.")
        if not isinstance(msg, dict):
            raise ValueError("malformed_request")

        request_id = msg.get("request_id")
        target_pc_id = msg.get("pc_id") or msg.get("target_pc_id") or msg.get("target_id")
        apk_id = msg.get("apk_id") or msg.get("device_id")
        apk_name = msg.get("apk_name") or msg.get("device_name") or apk_id
        apk_pub = msg.get("apk_public_key") or msg.get("public_key")
        nonce = msg.get("nonce")
        ts = msg.get("timestamp")
        sig_b64 = msg.get("signature")
        rot_proof = msg.get("rotating_credential_proof")

        if (
            not isinstance(request_id, str)
            or not (1 <= len(request_id.strip()) <= 128)
            or not isinstance(apk_id, str)
            or not re.match(r"^[A-Za-z0-9_.-]{3,64}$", apk_id.strip())
            or not isinstance(apk_name, str)
            or not (1 <= len(apk_name.strip()) <= 128)
            or not isinstance(apk_pub, str)
            or not isinstance(nonce, str)
            or len(nonce.strip()) < 8
            or isinstance(ts, bool)
            or not isinstance(ts, int)
            or not isinstance(sig_b64, str)
        ):
            raise ValueError("malformed_pairing_request")

        request_id = request_id.strip()
        apk_id = apk_id.strip()
        apk_name = apk_name.strip()
        apk_pub = apk_pub.strip()
        nonce = nonce.strip()

        if not isinstance(target_pc_id, str) or target_pc_id.strip() != self._pc_device_id:
            self._audit.record(
                "security.pairing_wrong_destination",
                "denied",
                {"apk_id": apk_id, "target_pc_id": str(target_pc_id)},
            )
            raise AuthenticationError("wrong_destination_pc")

        # Validate Ed25519 public key format & verify device signature
        try:
            pub_bytes = base64.b64decode(apk_pub, validate=True)
            if len(pub_bytes) != 32:
                raise ValueError("Ed25519 public key must be 32 bytes.")
            apk_ed_pub = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
            canonical = f"REMOTE296:PAIR_AUTH:{self._pc_device_id}:{apk_id}:{request_id}:{nonce}:{ts}".encode("utf-8")
            apk_ed_pub.verify(base64.b64decode(sig_b64, validate=True), canonical)
        except (InvalidSignature, Exception) as exc:
            self._audit.record("security.pairing_bad_signature", "denied", {"apk_id": apk_id})
            raise AuthenticationError("invalid_device_signature") from exc

        # Validate timestamp replay window (300s)
        if abs(int(time.time()) - ts) > 300:
            raise AuthenticationError("pairing_request_expired")

        # Anti-replay check (survives restarts in SQLite)
        if not self._db.record_request_if_new(f"pair:{apk_id}:{request_id}:{nonce}", "pairing.first_connect"):
            self._audit.record("security.pairing_replay", "denied", {"apk_id": apk_id, "request_id": request_id})
            raise AuthenticationError("replay_detected")

        # Check revocation / key spoofing against existing record
        existing = self._db.get_paired_device(apk_id)
        if existing is not None:
            if existing["is_revoked"]:
                raise AuthenticationError("device_revoked")
            existing_pub = (existing.get("ed25519_public_key_b64") or "").strip()
            if existing_pub and not hmac.compare_digest(existing_pub, apk_pub):
                raise AuthenticationError("public_key_mismatch")

        # Cooldown check BEFORE validating rotating credential
        self._cooldown.assert_allowed(apk_id)

        rot_res: dict[str, Any] = {"skipped": True}
        if self._rotating_auth.is_enabled:
            rot_res = self._rotating_auth.verify_and_consume(
                device_id=apk_id,
                session_id=request_id,
                challenge_nonce=nonce,
                client_proof_hex=str(rot_proof or ""),
                reset_to_initial=(existing is None),
            )

        reg = self.register_relay_pairing(
            device_id=apk_id,
            device_name=apk_name,
            ed25519_public_key_b64=apk_pub,
        )
        self._audit.record(
            "security.first_connection_pairing_authorized",
            "ok",
            {"apk_id": apk_id, "pc_device_id": self._pc_device_id, "request_id": request_id},
        )
        return {
            "authorized": True,
            "request_id": request_id,
            "apk_id": apk_id,
            "apk_name": apk_name,
            "pc_device_id": self._pc_device_id,
            "pc_public_key": reg["pc_ed25519_public_key_b64"],
            "rotation": rot_res,
        }

    def inspect_apk_trust(self, device_id: str, ed25519_public_key_b64: str) -> str:
        """Inspect persisted pairing trust without creating or modifying records.

        Returns one of: 'trusted', 'unknown', 'revoked', 'key_mismatch'.
        Database errors propagate so callers fail closed.
        """
        dev = self._db.get_paired_device((device_id or "").strip())
        if dev is None:
            return "unknown"
        if dev["is_revoked"]:
            return "revoked"
        stored_pub = (dev.get("ed25519_public_key_b64") or "").strip()
        incoming_pub = (ed25519_public_key_b64 or "").strip()
        if not stored_pub or not incoming_pub or not hmac.compare_digest(stored_pub, incoming_pub):
            return "key_mismatch"
        return "trusted"

    def verify_paired_apk_identity(self, device_id: str, ed25519_public_key_b64: str) -> dict[str, Any]:
        """Verify that an APK is paired locally, not revoked, and its Ed25519 key matches."""
        dev = self._db.get_paired_device((device_id or "").strip())
        if dev is None:
            raise AuthenticationError("APK is not paired on this PC.")
        if dev["is_revoked"]:
            raise AuthenticationError("APK pairing has been revoked on this PC.")
        stored_pub = (dev.get("ed25519_public_key_b64") or "").strip()
        if not stored_pub or not hmac.compare_digest(stored_pub, (ed25519_public_key_b64 or "").strip()):
            raise AuthenticationError("APK Ed25519 public key mismatch.")
        return dev

    def revoke_device(self, device_id: str) -> bool:
        ok = self._db.revoke_paired_device(device_id)
        if ok:
            with self._lock:
                active_sid = self._active_controller_session_id
            if active_sid:
                sess = self._db.get_session(active_sid)
                if sess and sess["device_id"] == device_id:
                    self.disconnect_and_lock(reason="device_revoked")
        self._audit.record("security.device_revoked", "ok" if ok else "not_found", {"device_id": device_id})
        return ok

    def unpair_device(self, device_id: str) -> bool:
        ok = self._db.unpair_paired_device(device_id)
        if ok:
            with self._lock:
                active_sid = self._active_controller_session_id
            if active_sid:
                sess = self._db.get_session(active_sid)
                if sess and sess["device_id"] == device_id:
                    self.disconnect_and_lock(reason="device_unpaired")
        self._audit.record("security.device_unpaired", "ok" if ok else "not_found", {"device_id": device_id})
        return ok

    # ------------------------------------------------------------------
    # Sessions & Rate Limiting
    # ------------------------------------------------------------------
    def create_session(self, device_id: str, device_secret: str) -> dict[str, Any]:
        """Authenticate a paired device (dev-only when APP_ENCRYPTION_ENABLED=false)."""
        if self._config.app_encryption_enabled:
            raise AuthenticationError(
                "Legacy device-secret session creation is disabled when APP_ENCRYPTION_ENABLED=true."
            )
        if self._config.env == "production":
            raise AuthenticationError("Legacy session creation is prohibited in production.")
        self._rate_limiter.check(f"auth:{device_id}")
        with self._lock:
            if not self._remote_enabled:
                raise RemoteDisabledError("Remote control is currently turned OFF.")
            if self._active_controller_session_id is not None:
                active = self._db.get_session(self._active_controller_session_id)
                if active and active["status"] == "active":
                    raise ControllerBusyError("Another controller is already active on this PC.")
                self._active_controller_session_id = None

        device = self._db.get_paired_device(device_id)
        if device is None:
            self._audit.record("auth.session_failed", "denied", {"device_id": device_id, "reason": "unknown_device"})
            raise AuthenticationError("Device is not paired.")
        if device["is_revoked"]:
            self._audit.record("auth.session_failed", "denied", {"device_id": device_id, "reason": "revoked"})
            raise AuthenticationError("Device pairing has been revoked.")

        candidate_hash = self._hash_secret(device_secret, device["secret_salt"])
        if not hmac.compare_digest(candidate_hash, device["secret_hash"]):
            self._audit.record("auth.session_failed", "denied", {"device_id": device_id, "reason": "bad_secret"})
            raise AuthenticationError("Invalid device credentials.")

        session_id = f"sess_{uuid.uuid4().hex[:16]}"
        session_token = secrets.token_urlsafe(36)
        token_hash = self._hash_token(session_token)
        expires_dt = datetime.now(timezone.utc) + timedelta(seconds=self._config.session_ttl_sec)
        expires_at = expires_dt.isoformat()

        with self._lock:
            if not self._remote_enabled:
                raise RemoteDisabledError("Remote control is currently turned OFF.")
            if self._active_controller_session_id is not None:
                raise ControllerBusyError("Another controller is already active on this PC.")
            self._db.create_session(
                session_id=session_id,
                device_id=device_id,
                token_hash=token_hash,
                expires_at=expires_at,
            )
            self._active_controller_session_id = session_id

        self._db.touch_device_last_seen(device_id)
        self._audit.record("auth.session_created", "ok", {"device_id": device_id, "session_id": session_id})
        return {
            "session_id": session_id,
            "session_token": session_token,
            "device_id": device_id,
            "expires_at": expires_at,
        }

    # ------------------------------------------------------------------
    # Multi-Layer Handshake (Ed25519 + Manual Password + Rotating + X25519)
    # ------------------------------------------------------------------
    def initiate_handshake(self, device_id: str, client_nonce: str) -> dict[str, Any]:
        """Start a fresh ephemeral X25519 + Ed25519 authenticated handshake."""
        self._cooldown.assert_allowed(device_id)
        self._rate_limiter.check(f"handshake:{device_id}")
        with self._lock:
            if not self._remote_enabled:
                raise RemoteDisabledError("Remote control is currently turned OFF.")
            if self._active_controller_session_id is not None:
                active = self._db.get_session(self._active_controller_session_id)
                if active and active["status"] == "active":
                    raise ControllerBusyError("Another controller is already active on this PC.")
                self._active_controller_session_id = None

        device = self._db.get_paired_device(device_id)
        if device is None or device["is_revoked"]:
            raise AuthenticationError("Device is not registered or has been revoked.")
        if not isinstance(client_nonce, str) or len(client_nonce) < 8:
            raise ValueError("client_nonce must be at least 8 characters.")

        session_id = f"sess_{uuid.uuid4().hex[:16]}"
        server_nonce = secrets.token_hex(16)
        pc_priv, pc_pub_b64 = generate_ephemeral_x25519()

        sign_msg = f"REMOTE296|2.0|{session_id}|{self._pc_device_id}|{device_id}|{pc_pub_b64}|{server_nonce}|{client_nonce}".encode(
            "utf-8"
        )
        pc_sig_b64 = base64.b64encode(self._pc_ed25519_priv.sign(sign_msg)).decode("ascii")

        with self._lock:
            now = time.monotonic()
            expired = [sid for sid, hs in self._pending_handshakes.items() if hs.expires_at <= now]
            for sid in expired:
                del self._pending_handshakes[sid]
            self._pending_handshakes[session_id] = PendingHandshake(
                session_id=session_id,
                device_id=device_id,
                server_nonce=server_nonce,
                client_nonce=client_nonce,
                pc_x25519_priv=pc_priv,
                pc_x25519_pub_b64=pc_pub_b64,
                expires_at=now + 60.0,
            )

        return {
            "session_id": session_id,
            "pc_device_id": self._pc_device_id,
            "pc_ed25519_public_key_b64": self.pc_public_key_b64,
            "pc_x25519_pub_b64": pc_pub_b64,
            "server_nonce": server_nonce,
            "pc_signature_b64": pc_sig_b64,
        }

    def complete_handshake(
        self,
        session_id: str,
        device_id: str,
        client_x25519_pub_b64: str,
        client_signature_b64: str,
        encrypted_credentials: dict[str, Any],
        require_manual_password: bool = True,
    ) -> dict[str, Any]:
        """Complete multi-layer handshake: Ed25519 -> X25519/HKDF -> decrypt proofs -> verify."""
        now = time.monotonic()
        with self._lock:
            if not self._remote_enabled:
                raise RemoteDisabledError("Remote control is currently turned OFF.")
            if self._active_controller_session_id is not None:
                active = self._db.get_session(self._active_controller_session_id)
                if active and active["status"] == "active":
                    raise ControllerBusyError("Another controller is already active on this PC.")
                self._active_controller_session_id = None

            hs = self._pending_handshakes.pop(session_id, None)

        if hs is None or hs.expires_at <= now or hs.device_id != device_id:
            raise AuthenticationError("Invalid or expired handshake session.")

        device = self._db.get_paired_device(device_id)
        if device is None or device["is_revoked"]:
            raise AuthenticationError("Device is not registered or has been revoked.")

        # Layer 1: Verify client Ed25519 signature over full handshake binding
        pub_b64 = device.get("ed25519_public_key_b64", "")
        if not pub_b64:
            raise AuthenticationError("Device has no registered Ed25519 public key.")
        try:
            client_ed_pub = ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64))
            verify_msg = (
                f"REMOTE296|2.0|{session_id}|{device_id}|{self._pc_device_id}|"
                f"{client_x25519_pub_b64}|{hs.server_nonce}|{hs.client_nonce}"
            ).encode("utf-8")
            client_ed_pub.verify(base64.b64decode(client_signature_b64), verify_msg)
        except (InvalidSignature, Exception) as exc:
            self._audit.record("auth.handshake.ed25519_failed", "denied", {"device_id": device_id})
            raise AuthenticationError("Client Ed25519 signature verification failed.") from exc

        # Layer 4 & 5: Derive ephemeral X25519 + HKDF-SHA256 SessionCryptoChannel BEFORE verifying proofs
        shared_secret = derive_x25519_shared_secret(hs.pc_x25519_priv, client_x25519_pub_b64)
        hs.pc_x25519_priv = None
        salt = hashlib.sha256((hs.server_nonce + hs.client_nonce).encode("utf-8")).digest()
        transcript_hash = compute_handshake_transcript_hash(
            session_id=session_id,
            pc_device_id=self._pc_device_id,
            client_device_id=device_id,
            pc_x25519_pub_b64=hs.pc_x25519_pub_b64,
            client_x25519_pub_b64=client_x25519_pub_b64,
            server_nonce=hs.server_nonce,
            client_nonce=hs.client_nonce,
        )

        channel = SessionCryptoChannel(
            session_id=session_id,
            pc_device_id=self._pc_device_id,
            client_device_id=device_id,
            shared_secret=shared_secret,
            salt=salt,
            transcript_hash=transcript_hash,
            local_role="pc",
            outer_enabled=self._config.outer_encryption_enabled,
        )

        try:
            # Decrypt authentication proofs inside the authenticated X25519/AES-GCM channel
            if not isinstance(encrypted_credentials, dict) or "ciphertext_b64" not in encrypted_credentials:
                raise CryptoChannelError("encrypted_credentials must be an AES-256-GCM encrypted envelope.")
            creds_payload = channel.decrypt_message(encrypted_credentials)
            if not isinstance(creds_payload, dict):
                raise CryptoChannelError("Decrypted credentials payload must be a JSON object.")
            manual_password_proof = creds_payload.get("manual_password_proof")
            rotating_credential_proof = creds_payload.get("rotating_credential_proof")

            # Layer 2: Manual Password Proof
            if require_manual_password or self._manual_auth.is_configured:
                self._manual_auth.verify_proof(
                    device_id=device_id,
                    session_id=session_id,
                    challenge_nonce=hs.server_nonce,
                    client_proof_hex=manual_password_proof or "",
                )

            # Re-verify controller & remote state BEFORE committing rotating password advancement
            with self._lock:
                if not self._remote_enabled:
                    raise RemoteDisabledError("Remote control is currently turned OFF.")
                if self._active_controller_session_id is not None:
                    raise ControllerBusyError("Another controller is already active on this PC.")

            # Layer 3: Rotating One-Time Credential (only after manual auth and session availability confirmed)
            if self._rotating_auth.is_enabled:
                self._rotating_auth.verify_and_consume(
                    device_id=device_id,
                    session_id=session_id,
                    challenge_nonce=hs.server_nonce,
                    client_proof_hex=rotating_credential_proof or "",
                )
        except Exception:
            channel.destroy()
            raise

        session_token = secrets.token_urlsafe(36)
        token_hash = self._hash_token(session_token)
        expires_at = (datetime.now(timezone.utc) + timedelta(seconds=self._config.session_ttl_sec)).isoformat()

        with self._lock:
            if not self._remote_enabled:
                channel.destroy()
                raise RemoteDisabledError("Remote control was turned OFF during handshake.")
            if self._active_controller_session_id is not None:
                channel.destroy()
                raise ControllerBusyError("Another controller became active during handshake.")
            self._db.create_session(
                session_id=session_id,
                device_id=device_id,
                token_hash=token_hash,
                expires_at=expires_at,
            )
            self._active_controller_session_id = session_id
            self._session_channels[session_id] = channel
            self._last_activity_mono = time.monotonic()

        self._db.touch_device_last_seen(device_id)
        self._audit.record("auth.handshake.completed", "ok", {"device_id": device_id, "session_id": session_id})
        return {
            "session_id": session_id,
            "session_token": session_token,
            "device_id": device_id,
            "expires_at": expires_at,
            "app_encryption_enabled": self._config.app_encryption_enabled,
            "outer_encryption_enabled": self._config.outer_encryption_enabled,
        }

    def get_session_channel(self, session_id: str) -> SessionCryptoChannel:
        with self._lock:
            ch = self._session_channels.get(session_id)
            if ch is None or ch.is_destroyed:
                raise CryptoChannelError("No active encryption channel for session.")
            return ch

    def is_session_valid(self, session_id: str) -> bool:
        """Return True iff session exists, is active, non-revoked, non-expired, and has a live channel."""
        if not session_id:
            return False
        with self._lock:
            ch = self._session_channels.get(session_id)
            if ch is None or ch.is_destroyed:
                return False
        sess = self._db.get_session(session_id)
        if sess is None or sess["status"] != "active":
            return False
        dev = self._db.get_paired_device(sess["device_id"])
        if dev is None or dev["is_revoked"]:
            return False
        expires_dt = datetime.fromisoformat(sess["expires_at"])
        if expires_dt.tzinfo is None:
            expires_dt = expires_dt.replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) >= expires_dt:
            self.disconnect_and_lock(reason="session_expired")
            self._db.close_session(session_id, status="expired")
            return False
        return True

    def check_session_rate_limit(
        self,
        session_id: str,
        action: str | None = None,
        category: str | None = None,
    ) -> str:
        """Enforce category-specific sliding-window rate limits for a session."""
        cat = category if category in self._category_limiters else classify_action_rate_category(action)
        limiter = self._category_limiters.get(cat, self._rate_limiter)
        limiter.check(f"{cat}:{session_id}")
        return cat

    def validate_session_token(
        self,
        token: str | None,
        required_session_id: str | None = None,
        check_rate_limit: bool = True,
        rate_category: str = "control",
    ) -> dict[str, Any]:
        """Validate Bearer/WebSocket session token and enforce expiry and rate limits."""
        if not token or not isinstance(token, str):
            raise AuthenticationError("Missing session token.")
        token_hash = self._hash_token(token.strip())
        sess = self._db.get_session_by_token_hash(token_hash)
        if sess is None:
            raise AuthenticationError("Invalid session token.")
        if sess["status"] != "active":
            raise AuthenticationError(f"Session is not active (status={sess['status']}).")

        device = self._db.get_paired_device(sess["device_id"])
        if device is None or device["is_revoked"]:
            raise AuthenticationError("Device is revoked or missing.")

        expires_dt = datetime.fromisoformat(sess["expires_at"])
        if expires_dt.tzinfo is None:
            expires_dt = expires_dt.replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) >= expires_dt:
            self.disconnect_and_lock(reason="session_expired")
            self._db.close_session(sess["session_id"], status="expired")
            raise AuthenticationError("Session has expired.")

        if required_session_id is not None and required_session_id != sess["session_id"]:
            raise AuthenticationError("session_id does not match authenticated session token.")

        if check_rate_limit:
            self.check_session_rate_limit(sess["session_id"], category=rate_category)

        return sess

    def verify_hmac_signature(
        self,
        device_id: str,
        timestamp_str: str,
        payload_bytes: bytes,
        signature_hex: str,
        max_skew_sec: int = 60,
    ) -> None:
        """Verify HMAC-SHA256(timestamp + '.' + payload) for message integrity & replay protection."""
        try:
            req_ts = float(timestamp_str)
        except (TypeError, ValueError) as exc:
            raise AuthenticationError("Invalid X-Request-Timestamp.") from exc

        now_ts = time.time()
        if abs(now_ts - req_ts) > max_skew_sec:
            raise AuthenticationError("Request timestamp outside allowed replay window.")

        device = self._db.get_paired_device(device_id)
        if device is None or device["is_revoked"]:
            raise AuthenticationError("Unknown or revoked device.")

        hmac_key = self._fernet.decrypt(device["hmac_key_enc"].encode("ascii"))
        msg = timestamp_str.encode("utf-8") + b"." + payload_bytes
        expected = hmac.new(hmac_key, msg, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, signature_hex.strip().lower()):
            raise AuthenticationError("Invalid HMAC message signature.")

    def touch_activity(self) -> None:
        with self._lock:
            self._last_activity_mono = time.monotonic()

    def idle_seconds(self) -> float:
        with self._lock:
            return max(0.0, time.monotonic() - self._last_activity_mono)

    def heartbeat_session(self, session_id: str) -> dict[str, Any]:
        if not self.is_session_valid(session_id):
            raise AuthenticationError("Session expired or invalid.")
        self._db.touch_session_heartbeat(session_id)
        self.touch_activity()
        sess = self._db.get_session(session_id)
        if sess is None:
            raise AuthenticationError("Session not found.")
        return sess

    def disconnect_session(self, session_id: str, reason: str = "client_disconnect") -> bool:
        with self._lock:
            is_active = self._active_controller_session_id == session_id
            ch = self._session_channels.pop(session_id, None)
        if ch is not None:
            ch.destroy()
        if is_active:
            self.disconnect_and_lock(reason=reason or "client_disconnect")
            return True
        ok = self._db.close_session(session_id, status="disconnected")
        self._audit.record(
            "auth.disconnected",
            "ok" if ok else "not_found",
            {"session_id": session_id, "reason": reason},
        )
        return ok
