from __future__ import annotations

import asyncio
import base64
from collections import defaultdict, deque
from dataclasses import dataclass, field
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import sqlite3
import threading
import time
from typing import Any, Literal, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, ValidationError

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


def _env_int(
    name: str,
    default: int,
    minimum: int = 1,
    maximum: int | None = None,
) -> int:
    raw = os.getenv(name, str(default)).strip()
    try:
        val = int(raw)
    except ValueError:
        logging.getLogger("nexus_relay").warning(
            "Invalid integer for %s; using the safe default %s", name, default
        )
        return default
    bounded = max(minimum, val)
    if maximum is not None:
        bounded = min(maximum, bounded)
    if bounded != val:
        logging.getLogger("nexus_relay").warning(
            "Value for %s is outside the allowed range; clamping to %s",
            name,
            bounded,
        )
    return bounded


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    normalized = raw.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    logging.getLogger("nexus_relay").warning(
        "Invalid boolean for %s; using the safe default %s", name, default
    )
    return default


def _parse_allowed_origins(raw: str) -> tuple[str, ...]:
    origins: list[str] = []
    for part in raw.split(","):
        cleaned = part.strip().rstrip("/").lower()
        if not cleaned or cleaned == "*":
            continue
        if cleaned not in origins:
            origins.append(cleaned)
    return tuple(origins)


@dataclass(frozen=True)
class RelayConfig:
    render_env: str = os.getenv("RENDER_ENV", "production")
    host: str = os.getenv("HOST", "0.0.0.0")
    port: int = _env_int("PORT", 8000, minimum=1, maximum=65535)
    database_path: str = os.getenv("DATABASE_PATH", "./data/nexus_relay.db")
    heartbeat_interval: int = _env_int("HEARTBEAT_INTERVAL", 20, minimum=1)
    heartbeat_timeout: int = _env_int("HEARTBEAT_TIMEOUT", 60, minimum=2)
    pairing_code_ttl: int = _env_int("PAIRING_CODE_TTL", 120, minimum=10)
    pairing_max_attempts: int = _env_int("PAIRING_MAX_ATTEMPTS", 5, minimum=1)
    max_message_bytes: int = _env_int(
        "MAX_MESSAGE_BYTES", 65536, minimum=1024, maximum=1048576
    )
    render_auth_required: bool = _env_bool("RENDER_AUTH_REQUIRED", True)
    auth_clock_skew_sec: int = _env_int("AUTH_CLOCK_SKEW_SEC", 120, minimum=10)
    first_pairing_clock_skew_sec: int = _env_int("FIRST_PAIRING_CLOCK_SKEW_SEC", 300, minimum=30, maximum=900)
    rate_limit_window_sec: int = _env_int("RATE_LIMIT_WINDOW_SEC", 10, minimum=1)
    rate_limit_max_msgs: int = _env_int("RATE_LIMIT_MAX_MSGS", 120, minimum=10)
    rate_limit_encrypted_max_msgs: int = _env_int("RATE_LIMIT_ENCRYPTED_MAX_MSGS", 2400, minimum=60)
    rate_limit_heartbeat_max_msgs: int = _env_int("RATE_LIMIT_HEARTBEAT_MAX_MSGS", 60, minimum=10)
    rate_limit_control_max_msgs: int = _env_int("RATE_LIMIT_CONTROL_MAX_MSGS", 300, minimum=20)
    rate_limit_subscribe_max_msgs: int = _env_int("RATE_LIMIT_SUBSCRIBE_MAX_MSGS", 30, minimum=5, maximum=1000)
    rate_limit_first_pairing_max_msgs: int = _env_int("RATE_LIMIT_FIRST_PAIRING_MAX_MSGS", 10, minimum=1, maximum=200)
    pairing_fail_cooldown_sec: int = _env_int("PAIRING_FAIL_COOLDOWN_SEC", 60, minimum=5)
    pairing_fail_max_per_ip: int = _env_int("PAIRING_FAIL_MAX_PER_IP", 15, minimum=3, maximum=500)
    auth_fail_max_per_ip: int = _env_int("AUTH_FAIL_MAX_PER_IP", 20, minimum=3, maximum=500)
    max_invalid_msgs_per_conn: int = _env_int("MAX_INVALID_MSGS_PER_CONN", 20, minimum=5, maximum=500)
    send_queue_maxsize: int = _env_int(
        "SEND_QUEUE_MAXSIZE", 512, minimum=16, maximum=4096
    )
    control_queue_maxsize: int = _env_int(
        "CONTROL_QUEUE_MAXSIZE", 256, minimum=16, maximum=4096
    )
    temp_connection_ttl_sec: int = _env_int(
        "TEMP_CONNECTION_TTL_SEC", 300, minimum=10, maximum=3600
    )
    max_total_connections: int = _env_int("MAX_TOTAL_CONNECTIONS", 200, minimum=10, maximum=10000)
    max_temp_connections: int = _env_int("MAX_TEMP_CONNECTIONS", 100, minimum=5, maximum=5000)
    max_connections_per_ip: int = _env_int("MAX_CONNECTIONS_PER_IP", 20, minimum=2, maximum=1000)
    max_temp_connections_per_ip: int = _env_int("MAX_TEMP_CONNECTIONS_PER_IP", 8, minimum=2, maximum=1000)
    ip_conn_rate_max: int = _env_int("IP_CONN_RATE_MAX", 60, minimum=5, maximum=5000)
    ip_conn_rate_window_sec: int = _env_int("IP_CONN_RATE_WINDOW_SEC", 60, minimum=5, maximum=3600)
    trust_proxy_headers: bool = _env_bool("TRUST_PROXY_HEADERS", True)
    trusted_proxy_hops: int = _env_int("TRUST_PROXY_HOPS", 1, minimum=1, maximum=5)
    allowed_ws_origins: tuple[str, ...] = field(
        default_factory=lambda: _parse_allowed_origins(os.getenv("ALLOWED_WS_ORIGINS", ""))
    )
    max_pending_first_pairings_per_pc: int = _env_int("MAX_PENDING_FIRST_PAIRINGS_PER_PC", 5, minimum=1, maximum=100)
    max_pending_first_pairings_per_apk: int = _env_int("MAX_PENDING_FIRST_PAIRINGS_PER_APK", 3, minimum=1, maximum=50)
    max_pending_first_pairings_global: int = _env_int("MAX_PENDING_FIRST_PAIRINGS_GLOBAL", 200, minimum=5, maximum=5000)

    def validate_security(self) -> None:
        env_norm = self.render_env.strip().lower()
        if env_norm not in {"test", "dev", "development", "local"} and not self.render_auth_required:
            raise RuntimeError(
                f"RENDER_AUTH_REQUIRED must be enabled outside test/dev environments (RENDER_ENV={env_norm!r})."
            )

    @classmethod
    def from_env(cls) -> "RelayConfig":
        return cls(
            render_env=os.getenv("RENDER_ENV", "production"),
            host=os.getenv("HOST", "0.0.0.0"),
            port=_env_int("PORT", 8000, minimum=1, maximum=65535),
            database_path=os.getenv("DATABASE_PATH", "./data/nexus_relay.db"),
            heartbeat_interval=_env_int("HEARTBEAT_INTERVAL", 20, minimum=1),
            heartbeat_timeout=_env_int("HEARTBEAT_TIMEOUT", 60, minimum=2),
            pairing_code_ttl=_env_int("PAIRING_CODE_TTL", 120, minimum=10),
            pairing_max_attempts=_env_int("PAIRING_MAX_ATTEMPTS", 5, minimum=1),
            max_message_bytes=_env_int(
                "MAX_MESSAGE_BYTES", 65536, minimum=1024, maximum=1048576
            ),
            render_auth_required=_env_bool("RENDER_AUTH_REQUIRED", True),
            auth_clock_skew_sec=_env_int("AUTH_CLOCK_SKEW_SEC", 120, minimum=10),
            first_pairing_clock_skew_sec=_env_int("FIRST_PAIRING_CLOCK_SKEW_SEC", 300, minimum=30, maximum=900),
            rate_limit_window_sec=_env_int("RATE_LIMIT_WINDOW_SEC", 10, minimum=1),
            rate_limit_max_msgs=_env_int("RATE_LIMIT_MAX_MSGS", 120, minimum=10),
            rate_limit_encrypted_max_msgs=_env_int("RATE_LIMIT_ENCRYPTED_MAX_MSGS", 2400, minimum=60),
            rate_limit_heartbeat_max_msgs=_env_int("RATE_LIMIT_HEARTBEAT_MAX_MSGS", 60, minimum=10),
            rate_limit_control_max_msgs=_env_int("RATE_LIMIT_CONTROL_MAX_MSGS", 300, minimum=20),
            rate_limit_subscribe_max_msgs=_env_int("RATE_LIMIT_SUBSCRIBE_MAX_MSGS", 30, minimum=5, maximum=1000),
            rate_limit_first_pairing_max_msgs=_env_int("RATE_LIMIT_FIRST_PAIRING_MAX_MSGS", 10, minimum=1, maximum=200),
            pairing_fail_cooldown_sec=_env_int("PAIRING_FAIL_COOLDOWN_SEC", 60, minimum=5),
            pairing_fail_max_per_ip=_env_int("PAIRING_FAIL_MAX_PER_IP", 15, minimum=3, maximum=500),
            auth_fail_max_per_ip=_env_int("AUTH_FAIL_MAX_PER_IP", 20, minimum=3, maximum=500),
            max_invalid_msgs_per_conn=_env_int("MAX_INVALID_MSGS_PER_CONN", 20, minimum=5, maximum=500),
            send_queue_maxsize=_env_int(
                "SEND_QUEUE_MAXSIZE", 512, minimum=16, maximum=4096
            ),
            control_queue_maxsize=_env_int(
                "CONTROL_QUEUE_MAXSIZE", 256, minimum=16, maximum=4096
            ),
            temp_connection_ttl_sec=_env_int(
                "TEMP_CONNECTION_TTL_SEC", 300, minimum=10, maximum=3600
            ),
            max_total_connections=_env_int("MAX_TOTAL_CONNECTIONS", 200, minimum=10, maximum=10000),
            max_temp_connections=_env_int("MAX_TEMP_CONNECTIONS", 100, minimum=5, maximum=5000),
            max_connections_per_ip=_env_int("MAX_CONNECTIONS_PER_IP", 20, minimum=2, maximum=1000),
            max_temp_connections_per_ip=_env_int("MAX_TEMP_CONNECTIONS_PER_IP", 8, minimum=2, maximum=1000),
            ip_conn_rate_max=_env_int("IP_CONN_RATE_MAX", 60, minimum=5, maximum=5000),
            ip_conn_rate_window_sec=_env_int("IP_CONN_RATE_WINDOW_SEC", 60, minimum=5, maximum=3600),
            trust_proxy_headers=_env_bool("TRUST_PROXY_HEADERS", True),
            trusted_proxy_hops=_env_int("TRUST_PROXY_HOPS", 1, minimum=1, maximum=5),
            allowed_ws_origins=_parse_allowed_origins(os.getenv("ALLOWED_WS_ORIGINS", "")),
            max_pending_first_pairings_per_pc=_env_int("MAX_PENDING_FIRST_PAIRINGS_PER_PC", 5, minimum=1, maximum=100),
            max_pending_first_pairings_per_apk=_env_int("MAX_PENDING_FIRST_PAIRINGS_PER_APK", 3, minimum=1, maximum=50),
            max_pending_first_pairings_global=_env_int("MAX_PENDING_FIRST_PAIRINGS_GLOBAL", 200, minimum=5, maximum=5000),
        )


logger = logging.getLogger("nexus_relay")
if not logger.handlers:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{3,64}$")
PAIRING_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # Excludes 0/O/1/I/L


# ---------------------------------------------------------------------------
# Storage Interface & SQLite Implementation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DeviceRecord:
    device_id: str
    device_type: Literal["pc", "apk"]
    public_key: str
    device_name: str
    revoked: bool
    created_at: int
    updated_at: int


class StorageBackend(Protocol):
    def init(self) -> None: ...
    def close(self) -> None: ...
    def get_device(self, device_id: str) -> DeviceRecord | None: ...
    def upsert_device(
        self,
        device_id: str,
        device_type: Literal["pc", "apk"],
        public_key: str,
        device_name: str,
        now: int,
    ) -> DeviceRecord: ...
    def revoke_device(self, device_id: str, now: int) -> bool: ...
    def create_pairing(self, pc_id: str, apk_id: str, now: int) -> None: ...
    def delete_pairing(self, pc_id: str, apk_id: str) -> bool: ...
    def is_paired(self, pc_id: str, apk_id: str) -> bool: ...
    def list_paired_pcs_for_apk(self, apk_id: str) -> list[DeviceRecord]: ...
    def list_paired_apks_for_pc(self, pc_id: str) -> list[DeviceRecord]: ...
    def list_paired_pc_ids(self) -> set[str]: ...


class SQLiteStorage:
    """Thread-safe SQLite persistence for device identities and pairings only."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        self._conn: sqlite3.Connection | None = None
        self.mutation_seq: int = 0

    def init(self) -> None:
        with self._lock:
            if self._conn is not None:
                return
            if self.db_path != ":memory:":
                parent = os.path.dirname(os.path.abspath(self.db_path))
                if parent:
                    os.makedirs(parent, exist_ok=True)
            conn = sqlite3.connect(self.db_path, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
            if self.db_path != ":memory:":
                conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    device_id TEXT PRIMARY KEY,
                    device_type TEXT NOT NULL CHECK (device_type IN ('pc', 'apk')),
                    public_key TEXT NOT NULL,
                    device_name TEXT NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS pairings (
                    pc_id TEXT NOT NULL,
                    apk_id TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY (pc_id, apk_id),
                    FOREIGN KEY (pc_id) REFERENCES devices(device_id) ON DELETE CASCADE,
                    FOREIGN KEY (apk_id) REFERENCES devices(device_id) ON DELETE CASCADE
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_pairings_apk ON pairings(apk_id);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_pairings_pc ON pairings(pc_id);"
            )
            conn.commit()
            self._conn = conn

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def _db(self) -> sqlite3.Connection:
        if self._conn is None:
            self.init()
        assert self._conn is not None
        return self._conn

    @staticmethod
    def _row_to_device(row: sqlite3.Row) -> DeviceRecord:
        return DeviceRecord(
            device_id=row["device_id"],
            device_type=row["device_type"],
            public_key=row["public_key"],
            device_name=row["device_name"],
            revoked=bool(row["revoked"]),
            created_at=int(row["created_at"]),
            updated_at=int(row["updated_at"]),
        )

    def get_device(self, device_id: str) -> DeviceRecord | None:
        with self._lock:
            row = self._db().execute(
                "SELECT * FROM devices WHERE device_id = ?",
                (device_id,),
            ).fetchone()
            return self._row_to_device(row) if row else None

    def upsert_device(
        self,
        device_id: str,
        device_type: Literal["pc", "apk"],
        public_key: str,
        device_name: str,
        now: int,
    ) -> DeviceRecord:
        with self._lock:
            conn = self._db()
            existing = self.get_device(device_id)
            if existing is None:
                conn.execute(
                    """
                    INSERT INTO devices (
                        device_id, device_type, public_key, device_name,
                        revoked, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, 0, ?, ?)
                    """,
                    (device_id, device_type, public_key, device_name, now, now),
                )
            else:
                conn.execute(
                    """
                    UPDATE devices
                    SET device_name = ?, updated_at = ?
                    WHERE device_id = ?
                    """,
                    (device_name, now, device_id),
                )
            conn.commit()
            self.mutation_seq += 1
            rec = self.get_device(device_id)
            assert rec is not None
            return rec

    def revoke_device(self, device_id: str, now: int) -> bool:
        with self._lock:
            conn = self._db()
            cur = conn.execute(
                "UPDATE devices SET revoked = 1, updated_at = ? WHERE device_id = ?",
                (now, device_id),
            )
            conn.execute(
                "DELETE FROM pairings WHERE pc_id = ? OR apk_id = ?",
                (device_id, device_id),
            )
            conn.commit()
            self.mutation_seq += 1
            return cur.rowcount > 0

    def create_pairing(self, pc_id: str, apk_id: str, now: int) -> None:
        with self._lock:
            conn = self._db()
            conn.execute(
                """
                INSERT INTO pairings (pc_id, apk_id, created_at)
                VALUES (?, ?, ?)
                ON CONFLICT(pc_id, apk_id) DO UPDATE SET created_at = excluded.created_at
                """,
                (pc_id, apk_id, now),
            )
            conn.commit()
            self.mutation_seq += 1

    def delete_pairing(self, pc_id: str, apk_id: str) -> bool:
        with self._lock:
            conn = self._db()
            cur = conn.execute(
                "DELETE FROM pairings WHERE pc_id = ? AND apk_id = ?",
                (pc_id, apk_id),
            )
            conn.commit()
            self.mutation_seq += 1
            return cur.rowcount > 0

    def is_paired(self, pc_id: str, apk_id: str) -> bool:
        with self._lock:
            row = self._db().execute(
                """
                SELECT 1 FROM pairings p
                JOIN devices pc ON pc.device_id = p.pc_id AND pc.revoked = 0
                JOIN devices apk ON apk.device_id = p.apk_id AND apk.revoked = 0
                WHERE p.pc_id = ? AND p.apk_id = ?
                """,
                (pc_id, apk_id),
            ).fetchone()
            return row is not None

    def list_paired_pcs_for_apk(self, apk_id: str) -> list[DeviceRecord]:
        with self._lock:
            rows = self._db().execute(
                """
                SELECT pc.* FROM devices pc
                JOIN pairings p ON p.pc_id = pc.device_id
                JOIN devices apk ON apk.device_id = p.apk_id
                WHERE p.apk_id = ? AND pc.revoked = 0 AND apk.revoked = 0
                ORDER BY pc.device_name ASC, pc.device_id ASC
                """,
                (apk_id,),
            ).fetchall()
            return [self._row_to_device(r) for r in rows]

    def list_paired_apks_for_pc(self, pc_id: str) -> list[DeviceRecord]:
        with self._lock:
            rows = self._db().execute(
                """
                SELECT apk.* FROM devices apk
                JOIN pairings p ON p.apk_id = apk.device_id
                JOIN devices pc ON pc.device_id = p.pc_id
                WHERE p.pc_id = ? AND pc.revoked = 0 AND apk.revoked = 0
                ORDER BY apk.device_id ASC
                """,
                (pc_id,),
            ).fetchall()
            return [self._row_to_device(r) for r in rows]

    def list_paired_pc_ids(self) -> set[str]:
        with self._lock:
            rows = self._db().execute(
                """
                SELECT DISTINCT p.pc_id FROM pairings p
                JOIN devices pc ON pc.device_id = p.pc_id
                JOIN devices apk ON apk.device_id = p.apk_id
                WHERE pc.revoked = 0 AND apk.revoked = 0
                """
            ).fetchall()
            return {str(r[0]) for r in rows}


# ---------------------------------------------------------------------------
# Cryptography Helpers (Ed25519 Proof of Possession)
# ---------------------------------------------------------------------------


def decode_b64_exact(value: str, expected_len: int) -> bytes:
    raw = base64.b64decode(value.encode("ascii"), validate=True)
    if len(raw) != expected_len:
        raise ValueError(f"Expected {expected_len} bytes, got {len(raw)}")
    return raw


def verify_ed25519_signature(
    public_key_b64: str,
    signature_b64: str,
    message: bytes,
) -> bool:
    try:
        pub_bytes = decode_b64_exact(public_key_b64, 32)
        sig_bytes = decode_b64_exact(signature_b64, 64)
        pub = Ed25519PublicKey.from_public_bytes(pub_bytes)
        pub.verify(sig_bytes, message)
        return True
    except (ValueError, InvalidSignature, Exception):
        return False


def build_registration_signing_payload(
    device_type: Literal["pc", "apk"],
    device_id: str,
    nonce: str,
    timestamp: int,
) -> bytes:
    return f"REMOTE296:REGISTER:{device_type}:{device_id}:{nonce}:{timestamp}".encode(
        "utf-8"
    )


def build_first_pairing_signing_payload(
    pc_id: str,
    apk_id: str,
    request_id: str,
    nonce: str,
    timestamp: int,
) -> bytes:
    return f"REMOTE296:PAIR_AUTH:{pc_id}:{apk_id}:{request_id}:{nonce}:{timestamp}".encode(
        "utf-8"
    )


def pubkey_fingerprint(public_key_b64: str) -> str:
    return hashlib.sha256(public_key_b64.strip().encode("utf-8")).hexdigest()[:16]


def _is_trusted_proxy_ip(raw_ip: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(raw_ip.strip())
        return bool(ip_obj.is_private or ip_obj.is_loopback)
    except ValueError:
        return False


def extract_trusted_client_ip(websocket: WebSocket, config: RelayConfig) -> str:
    client = getattr(websocket, "client", None)
    direct_host = str(getattr(client, "host", "") or "").strip()
    if config.trust_proxy_headers and direct_host and _is_trusted_proxy_ip(direct_host):
        headers = getattr(websocket, "headers", {}) or {}
        raw_xff = headers.get("x-forwarded-for") or headers.get("X-Forwarded-For") or ""
        if raw_xff:
            valid_ips: list[str] = []
            for part in str(raw_xff).split(","):
                cand = part.strip()
                if not cand:
                    continue
                try:
                    valid_ips.append(str(ipaddress.ip_address(cand)))
                except ValueError:
                    continue
            if valid_ips:
                trimmed = list(valid_ips)
                while len(trimmed) > 1 and _is_trusted_proxy_ip(trimmed[-1]):
                    trimmed.pop()
                idx = max(0, len(trimmed) - max(1, int(config.trusted_proxy_hops)))
                return trimmed[idx]
    if direct_host:
        try:
            return str(ipaddress.ip_address(direct_host))
        except ValueError:
            return direct_host[:64]
    return "unknown"


def is_allowed_ws_origin(websocket: WebSocket, config: RelayConfig) -> bool:
    headers = getattr(websocket, "headers", {}) or {}
    origin = headers.get("origin") or headers.get("Origin")
    if origin is None or not str(origin).strip():
        # Native mobile/desktop WebSocket clients (Android OkHttp, Python websockets) omit Origin.
        return True
    norm = str(origin).strip().rstrip("/").lower()
    return norm in config.allowed_ws_origins


def normalize_pairing_code(code: str) -> str:
    return re.sub(r"[^A-Z0-9]", "", code.upper().strip())


def generate_pairing_code() -> str:
    raw = "".join(secrets.choice(PAIRING_ALPHABET) for _ in range(8))
    return f"{raw[:4]}-{raw[4:]}"


# ---------------------------------------------------------------------------
# Pydantic Message Schemas (Pydantic v1 & v2 compatible)
# ---------------------------------------------------------------------------


class StrictModel(BaseModel):
    class Config:
        extra = "forbid"


def _validate_model(model_cls: type[StrictModel], data: dict[str, Any]) -> Any:
    model_validate = getattr(model_cls, "model_validate", None)
    if model_validate is not None:
        return model_validate(data)
    return model_cls.parse_obj(data)


class BaseWSMessage(StrictModel):
    type: str


class RegisterPCMessage(StrictModel):
    type: Literal["register_pc"]
    device_id: str = Field(min_length=3, max_length=64)
    device_name: str = Field(min_length=1, max_length=64)
    public_key: str = Field(min_length=40, max_length=64)
    nonce: str = Field(min_length=16, max_length=128)
    timestamp: int
    signature: str = Field(min_length=80, max_length=128)
    remote_enabled: bool = False
    busy: bool = False


class RegisterAPKMessage(StrictModel):
    type: Literal["register_apk"]
    device_id: str = Field(min_length=3, max_length=64)
    device_name: str = Field(min_length=1, max_length=64)
    public_key: str = Field(min_length=40, max_length=64)
    nonce: str = Field(min_length=16, max_length=128)
    timestamp: int
    signature: str = Field(min_length=80, max_length=128)


class PairingRequestMessage(StrictModel):
    type: Literal["pairing_request"]
    ttl_seconds: int | None = Field(default=None, ge=10, le=300)


class PairingCompleteMessage(StrictModel):
    type: Literal["pairing_complete"]
    pairing_code: str = Field(min_length=4, max_length=32)
    pc_id: str | None = Field(default=None, min_length=3, max_length=64)


class SubscribeDevicesMessage(StrictModel):
    type: Literal["subscribe_devices"]


class DeviceStatusUpdateMessage(StrictModel):
    type: Literal["device_status"]
    remote_enabled: bool | None = None
    busy: bool | None = None


class SelectDeviceMessage(StrictModel):
    type: Literal["select_device"]
    pc_id: str = Field(min_length=3, max_length=64)


class ConnectRequestMessage(StrictModel):
    type: Literal["connect_request"]
    pc_id: str = Field(min_length=3, max_length=64)
    payload: dict[str, Any] | str | None = None


class ConnectAcceptedMessage(StrictModel):
    type: Literal["connect_accepted"]
    apk_id: str = Field(min_length=3, max_length=64)
    payload: dict[str, Any] | str | None = None


class ConnectRejectedMessage(StrictModel):
    type: Literal["connect_rejected"]
    apk_id: str = Field(min_length=3, max_length=64)
    reason: str = Field(default="rejected_by_pc", max_length=256)


class EncryptedMessage(StrictModel):
    type: Literal["encrypted_message"]
    target_id: str = Field(min_length=3, max_length=64)
    payload: dict[str, Any] | str


class HeartbeatMessage(StrictModel):
    type: Literal["heartbeat"]
    timestamp: int | None = None


class DisconnectMessage(StrictModel):
    type: Literal["disconnect"]
    target_id: str | None = Field(default=None, min_length=3, max_length=64)
    reason: str = Field(default="client_disconnect", max_length=128)


class RevokeDeviceMessage(StrictModel):
    type: Literal["revoke_device"]
    device_id: str = Field(min_length=3, max_length=64)


class UnpairDeviceMessage(StrictModel):
    type: Literal["unpair_device"]
    pc_id: str | None = Field(default=None, min_length=3, max_length=64)
    apk_id: str | None = Field(default=None, min_length=3, max_length=64)


class FirstConnectionPairingRequestMessage(StrictModel):
    type: Literal["first_connection_pairing_request"]
    request_id: str = Field(min_length=1, max_length=128)
    pc_id: str = Field(min_length=3, max_length=64)
    apk_id: str = Field(min_length=3, max_length=64)
    apk_name: str = Field(default="", max_length=128)
    apk_public_key: str = Field(min_length=40, max_length=64)
    nonce: str = Field(min_length=8, max_length=128)
    timestamp: int
    signature: str = Field(min_length=80, max_length=128)
    rotating_credential_proof: str | None = Field(default=None, max_length=256)


class FirstConnectionPairingAuthorizedMessage(StrictModel):
    type: Literal["first_connection_pairing_authorized"]
    request_id: str = Field(min_length=1, max_length=128)
    apk_id: str = Field(min_length=3, max_length=64)
    pc_device_id: str = Field(min_length=3, max_length=64)
    pc_public_key: str = Field(min_length=40, max_length=64)
    status: Literal["authorized"]


class FirstConnectionPairingRejectedMessage(StrictModel):
    type: Literal["first_connection_pairing_rejected"]
    request_id: str = Field(min_length=1, max_length=128)
    apk_id: str = Field(min_length=3, max_length=64)
    pc_device_id: str = Field(min_length=3, max_length=64)
    reason: str = Field(min_length=1, max_length=256)


# ---------------------------------------------------------------------------
# In-Memory Connection & Relay State
# ---------------------------------------------------------------------------


@dataclass(eq=False)
class ConnectionContext:
    websocket: WebSocket
    auth_nonce: str
    connected_at: float
    last_seen: float
    send_queue: asyncio.Queue[dict[str, Any]]
    sender_task: asyncio.Task[None] | None = None
    authenticated: bool = False
    device_id: str | None = None
    device_type: Literal["pc", "apk"] | None = None
    device_name: str | None = None
    public_key: str | None = None
    remote_enabled: bool = False
    busy: bool = False
    selected_pc_id: str | None = None
    msg_timestamps: deque[float] = field(default_factory=deque)
    category_timestamps: dict[str, deque[float]] = field(default_factory=lambda: defaultdict(deque))
    control_send_queue: asyncio.Queue[dict[str, Any]] | None = None
    wakeup_event: asyncio.Event | None = None
    closing: bool = False
    disconnect_task: asyncio.Task[None] | None = None
    temp_connection_id: str = ""
    temp_expires_at: float = 0.0
    client_ip: str = "unknown"
    invalid_msg_count: int = 0
    auth_challenge_used: bool = False
    counted_in_limits: bool = False


@dataclass
class PairingChallenge:
    challenge_id: str
    code_norm: str
    code_display: str
    pc_id: str
    pc_name: str
    pc_public_key: str
    created_at: float
    expires_at: float
    attempts: int = 0
    used: bool = False


@dataclass
class PendingFirstConnectionPairing:
    request_id: str
    pc_id: str
    apk_id: str
    apk_name: str
    apk_public_key: str
    apk_ctx: ConnectionContext
    created_at: float
    expires_at: float
    was_authenticated: bool = False


class RelayManager:
    """In-memory connection registry, pairing challenges, and active routing."""

    SEND_QUEUE_PUT_TIMEOUT_SEC = 1.0
    WEBSOCKET_SEND_TIMEOUT_SEC = 10.0
    WEBSOCKET_CLOSE_TIMEOUT_SEC = 2.0
    MAX_TRACKED_KEYS = 4096

    def __init__(self, config: RelayConfig, storage: StorageBackend) -> None:
        self.config = config
        self.storage = storage
        self._lock = asyncio.Lock()
        self.connections: set[ConnectionContext] = set()
        self.temp_connections: dict[str, ConnectionContext] = {}
        self.pcs: dict[str, ConnectionContext] = {}
        self.apks: dict[str, ConnectionContext] = {}
        # Active controller mapping: pc_id -> apk_id
        self.active_sessions: dict[str, str] = {}
        # Pending PC approval: pc_id -> apk_id
        self.pending_connects: dict[str, str] = {}
        # Pairing challenges keyed by normalized code
        self.pairing_by_code: dict[str, PairingChallenge] = {}
        # Pending Android-initiated first-connection pairing requests keyed by (pc_id, request_id)
        self.pending_first_pairings: dict[tuple[str, str], PendingFirstConnectionPairing] = {}
        # Rate-limit failed pairing attempts per APK device_id, IP, and pubkey fingerprint
        self.pairing_failures: dict[str, deque[float]] = defaultdict(deque)
        self.ip_pairing_failures: dict[str, deque[float]] = defaultdict(deque)
        self.pubkey_pairing_failures: dict[str, deque[float]] = defaultdict(deque)
        self.ip_auth_failures: dict[str, deque[float]] = defaultdict(deque)
        self.ip_conn_attempts: dict[str, deque[float]] = defaultdict(deque)
        self.ip_first_pairing_attempts: dict[str, deque[float]] = defaultdict(deque)
        self.apk_first_pairing_attempts: dict[str, deque[float]] = defaultdict(deque)
        self.ip_connections: dict[str, set[ConnectionContext]] = defaultdict(set)
        self.ip_temp_connections: dict[str, set[ConnectionContext]] = defaultdict(set)
        self.first_pairing_replay_cache: dict[tuple[str, str, str], float] = {}
        self._pairing_cache: dict[tuple[str, str], tuple[bool, int]] = {}
        self._watchdog_task: asyncio.Task[None] | None = None

    def _prune_dq_map_locked(
        self, mapping: dict[str, deque[float]], cutoff: float
    ) -> None:
        empty_keys: list[str] = []
        for k, dq in mapping.items():
            while dq and dq[0] < cutoff:
                dq.popleft()
            if not dq:
                empty_keys.append(k)
        for k in empty_keys:
            mapping.pop(k, None)
        while len(mapping) > self.MAX_TRACKED_KEYS:
            oldest_key = next(iter(mapping))
            mapping.pop(oldest_key, None)

    def _record_sliding_event_locked(
        self, mapping: dict[str, deque[float]], key: str, now: float, window_sec: float, limit: int
    ) -> bool:
        cutoff = now - window_sec
        dq = mapping[key]
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= limit:
            if len(mapping) > self.MAX_TRACKED_KEYS:
                self._prune_dq_map_locked(mapping, cutoff)
            return False
        dq.append(now)
        if len(mapping) > self.MAX_TRACKED_KEYS:
            self._prune_dq_map_locked(mapping, cutoff)
        return True

    def _count_recent_events_locked(
        self, mapping: dict[str, deque[float]], key: str, now: float, window_sec: float
    ) -> int:
        dq = mapping.get(key)
        if not dq:
            return 0
        cutoff = now - window_sec
        while dq and dq[0] < cutoff:
            dq.popleft()
        if not dq:
            mapping.pop(key, None)
            return 0
        return len(dq)

    def _append_bounded_failure_locked(
        self, mapping: dict[str, deque[float]], key: str, now: float, window_sec: float
    ) -> None:
        cutoff = now - window_sec
        dq = mapping[key]
        while dq and dq[0] < cutoff:
            dq.popleft()
        dq.append(now)
        if len(mapping) > self.MAX_TRACKED_KEYS:
            self._prune_dq_map_locked(mapping, cutoff)

    def _prune_security_state_locked(self, now: float) -> None:
        self._prune_dq_map_locked(self.pairing_failures, now - self.config.pairing_fail_cooldown_sec)
        self._prune_dq_map_locked(self.ip_pairing_failures, now - self.config.pairing_fail_cooldown_sec)
        self._prune_dq_map_locked(self.pubkey_pairing_failures, now - self.config.pairing_fail_cooldown_sec)
        self._prune_dq_map_locked(self.ip_auth_failures, now - self.config.pairing_fail_cooldown_sec)
        self._prune_dq_map_locked(self.ip_conn_attempts, now - self.config.ip_conn_rate_window_sec)
        self._prune_dq_map_locked(self.ip_first_pairing_attempts, now - 60.0)
        self._prune_dq_map_locked(self.apk_first_pairing_attempts, now - 60.0)
        expired_replay = [k for k, exp in self.first_pairing_replay_cache.items() if now >= exp]
        for k in expired_replay:
            self.first_pairing_replay_cache.pop(k, None)
        while len(self.first_pairing_replay_cache) > self.MAX_TRACKED_KEYS:
            oldest = next(iter(self.first_pairing_replay_cache))
            self.first_pairing_replay_cache.pop(oldest, None)
        mut_seq = getattr(self.storage, "mutation_seq", 0)
        stale_cache = [k for k, (_, seq) in self._pairing_cache.items() if seq != mut_seq]
        for k in stale_cache:
            self._pairing_cache.pop(k, None)
        while len(self._pairing_cache) > self.MAX_TRACKED_KEYS:
            oldest_pc = next(iter(self._pairing_cache))
            self._pairing_cache.pop(oldest_pc, None)

    def now(self) -> float:
        return time.time()

    async def start_watchdog(self) -> None:
        if self._watchdog_task is None or self._watchdog_task.done():
            self._watchdog_task = asyncio.create_task(self._watchdog_loop())

    async def stop_watchdog(self) -> None:
        if self._watchdog_task is not None and not self._watchdog_task.done():
            self._watchdog_task.cancel()
            try:
                await self._watchdog_task
            except asyncio.CancelledError:
                pass
            self._watchdog_task = None

    async def _watchdog_loop(self) -> None:
        interval = max(1, min(5, self.config.heartbeat_interval // 2))
        while True:
            await asyncio.sleep(interval)
            await self.sweep_stale_connections()

    async def sweep_stale_connections(self) -> None:
        now = self.now()
        stale: list[ConnectionContext] = []
        expired_temp: list[ConnectionContext] = []
        async with self._lock:
            for ctx in list(self.connections):
                if now - ctx.last_seen > self.config.heartbeat_timeout:
                    stale.append(ctx)
                elif (
                    not ctx.authenticated
                    and ctx.temp_expires_at > 0
                    and now >= ctx.temp_expires_at
                ):
                    expired_temp.append(ctx)
            # Also prune expired pairing challenges
            expired_codes = [
                k for k, ch in self.pairing_by_code.items() if now >= ch.expires_at
            ]
            for k in expired_codes:
                self.pairing_by_code.pop(k, None)
            expired_fp = [
                k for k, fp in self.pending_first_pairings.items() if now >= fp.expires_at
            ]
            for k in expired_fp:
                self.pending_first_pairings.pop(k, None)
            self._prune_security_state_locked(now)

        for ctx in stale:
            logger.info(
                "Heartbeat timeout for device=%s; closing connection",
                ctx.device_id or ctx.temp_connection_id or "unauthenticated",
            )
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": "heartbeat_timeout",
                    "message": "Connection timed out due to missing heartbeat.",
                },
            )
            await asyncio.sleep(0.05)
            await self._close_connection(ctx, reason="heartbeat_timeout", code=4008)

        for ctx in expired_temp:
            logger.info(
                "Temporary connection expired for conn=%s; closing connection",
                ctx.temp_connection_id or "unauthenticated",
            )
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": "temp_connection_expired",
                    "message": "Temporary connection expired before device registration.",
                },
            )
            await asyncio.sleep(0.05)
            await self._close_connection(ctx, reason="temp_connection_expired", code=4008)

    PRIORITY_CONTROL_TYPES = frozenset(
        {"auth_challenge", "register_pc", "register_apk", "heartbeat", "error"}
    )
    SPILLOVER_CONTROL_TYPES = frozenset(
        {"disconnect", "device_status", "connect_request", "connect_accepted", "connect_rejected"}
    )

    async def send_json(self, ctx: ConnectionContext, payload: dict[str, Any]) -> None:
        if ctx.closing:
            return
        mtype = payload.get("type")
        use_control_lane = mtype in self.PRIORITY_CONTROL_TYPES or (
            mtype in self.SPILLOVER_CONTROL_TYPES and ctx.send_queue.full()
        )
        target_queue = ctx.send_queue
        if use_control_lane:
            if ctx.control_send_queue is None:
                ctx.control_send_queue = asyncio.Queue(maxsize=self.config.control_queue_maxsize)
            target_queue = ctx.control_send_queue
        try:
            await asyncio.wait_for(
                target_queue.put(payload),
                timeout=self.SEND_QUEUE_PUT_TIMEOUT_SEC,
            )
            if ctx.wakeup_event is not None:
                ctx.wakeup_event.set()
        except asyncio.TimeoutError:
            logger.error(
                "Send queue remained full for device=%s; closing connection",
                ctx.device_id or "unauthenticated",
            )
            self._schedule_connection_close(ctx, "send_queue_overflow")

    def _schedule_connection_close(
        self, ctx: ConnectionContext, reason: str, code: int = 1013
    ) -> None:
        ctx.closing = True
        if ctx.disconnect_task is None or ctx.disconnect_task.done():
            ctx.disconnect_task = asyncio.create_task(
                self._close_connection(ctx, reason=reason, code=code)
            )

    async def _close_connection(
        self, ctx: ConnectionContext, reason: str, code: int = 1013
    ) -> None:
        ctx.closing = True
        try:
            await asyncio.wait_for(
                ctx.websocket.close(code=code, reason=reason),
                timeout=self.WEBSOCKET_CLOSE_TIMEOUT_SEC,
            )
        except asyncio.TimeoutError:
            logger.warning(
                "Timed out closing device=%s after %s",
                ctx.device_id or "unauthenticated",
                reason,
            )
        except Exception:
            logger.debug(
                "Unable to close device=%s after %s",
                ctx.device_id or "unauthenticated",
                reason,
                exc_info=True,
            )
        await self.handle_disconnect(ctx, reason=reason)

    async def sender_worker(self, ctx: ConnectionContext) -> None:
        if ctx.control_send_queue is None:
            ctx.control_send_queue = asyncio.Queue(maxsize=self.config.control_queue_maxsize)
        if ctx.wakeup_event is None:
            ctx.wakeup_event = asyncio.Event()
        current_task = asyncio.current_task()
        is_cancelling = getattr(current_task, "cancelling", None) if current_task is not None else None
        try:
            while True:
                if callable(is_cancelling) and is_cancelling() > 0:
                    raise asyncio.CancelledError
                msg: dict[str, Any] | None = None
                from_queue: asyncio.Queue[dict[str, Any]] | None = None
                try:
                    msg = ctx.control_send_queue.get_nowait()
                    from_queue = ctx.control_send_queue
                except asyncio.QueueEmpty:
                    try:
                        msg = ctx.send_queue.get_nowait()
                        from_queue = ctx.send_queue
                    except asyncio.QueueEmpty:
                        ctx.wakeup_event.clear()
                        if ctx.control_send_queue.empty() and ctx.send_queue.empty():
                            await ctx.wakeup_event.wait()
                        continue
                try:
                    await asyncio.wait_for(
                        ctx.websocket.send_text(
                            json.dumps(msg, separators=(",", ":"))
                        ),
                        timeout=self.WEBSOCKET_SEND_TIMEOUT_SEC,
                    )
                finally:
                    assert from_queue is not None
                    from_queue.task_done()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning(
                "WebSocket send failed for device=%s: %s",
                ctx.device_id or "unauthenticated",
                exc,
            )
            self._schedule_connection_close(ctx, "send_failed")

    def compute_pc_status_payload(
        self, pc_record: DeviceRecord, paired: bool = False
    ) -> dict[str, Any]:
        pc_ctx = self.pcs.get(pc_record.device_id)
        if pc_ctx is None:
            return {
                "device_id": pc_record.device_id,
                "device_name": pc_record.device_name,
                "online": False,
                "remote_enabled": False,
                "busy": False,
                "status": "offline",
                "paired": bool(paired),
            }
        is_controlled = pc_record.device_id in self.active_sessions
        effective_busy = pc_ctx.busy or is_controlled
        if not pc_ctx.remote_enabled:
            status = "remote_disabled"
        elif effective_busy:
            status = "busy"
        else:
            status = "available"
        return {
            "device_id": pc_record.device_id,
            "device_name": pc_ctx.device_name or pc_record.device_name,
            "online": True,
            "remote_enabled": pc_ctx.remote_enabled,
            "busy": effective_busy,
            "status": status,
            "paired": bool(paired),
        }

    async def notify_paired_apks_of_pc(
        self, pc_id: str, event_reason: str | None = None
    ) -> None:
        pc_rec = self.storage.get_device(pc_id)
        if pc_rec is None or pc_rec.revoked:
            return
        paired_apks = self.storage.list_paired_apks_for_pc(pc_id)
        if not paired_apks:
            return
        status_obj = self.compute_pc_status_payload(pc_rec, paired=True)
        msg: dict[str, Any] = {"type": "device_status", **status_obj}
        if event_reason:
            msg["reason"] = event_reason
        for apk_rec in paired_apks:
            apk_ctx = self.apks.get(apk_rec.device_id)
            if apk_ctx is not None:
                await self.send_json(apk_ctx, msg)

    async def send_device_list_to_apk(self, apk_ctx: ConnectionContext) -> None:
        if not apk_ctx.authenticated or apk_ctx.device_type != "apk" or not apk_ctx.device_id:
            return
        paired_pcs = await asyncio.to_thread(
            self.storage.list_paired_pcs_for_apk, apk_ctx.device_id
        )
        by_id: dict[str, dict[str, Any]] = {
            pc.device_id: self.compute_pc_status_payload(pc, paired=True)
            for pc in paired_pcs
        }
        all_paired_pc_ids = await asyncio.to_thread(self.storage.list_paired_pc_ids)
        unpaired_candidates = [
            pc_id
            for pc_id, pc_ctx in list(self.pcs.items())
            if pc_id not in by_id
            and pc_id not in all_paired_pc_ids
            and pc_ctx.remote_enabled
        ]
        for pc_id in unpaired_candidates:
            pc_rec = await asyncio.to_thread(self.storage.get_device, pc_id)
            if pc_rec is not None and not pc_rec.revoked:
                by_id[pc_id] = self.compute_pc_status_payload(pc_rec, paired=False)
        devices = list(by_id.values())
        devices.sort(key=lambda d: (str(d.get("device_name", "")), str(d.get("device_id", ""))))
        await self.send_json(apk_ctx, {"type": "device_list", "devices": devices})

    def _check_rate_limit(self, ctx: ConnectionContext, category: str = "unauthenticated") -> bool:
        now = self.now()
        cutoff = now - self.config.rate_limit_window_sec
        if category == "unauthenticated":
            dq = ctx.msg_timestamps
            limit = self.config.rate_limit_max_msgs
        elif category == "encrypted":
            dq = ctx.category_timestamps["encrypted"]
            limit = self.config.rate_limit_encrypted_max_msgs
        elif category == "heartbeat":
            dq = ctx.category_timestamps["heartbeat"]
            limit = self.config.rate_limit_heartbeat_max_msgs
        elif category == "subscribe":
            dq = ctx.category_timestamps["subscribe"]
            limit = self.config.rate_limit_subscribe_max_msgs
        else:
            dq = ctx.category_timestamps["control"]
            limit = self.config.rate_limit_control_max_msgs
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= limit:
            return False
        dq.append(now)
        return True

    async def can_accept_connection(self, websocket: WebSocket) -> tuple[bool, str, int]:
        if not is_allowed_ws_origin(websocket, self.config):
            return False, "forbidden_origin", 403
        client_ip = extract_trusted_client_ip(websocket, self.config)
        now = self.now()
        async with self._lock:
            if len(self.connections) >= self.config.max_total_connections:
                return False, "server_capacity_exceeded", 1013
            if len(self.temp_connections) >= self.config.max_temp_connections:
                return False, "temp_capacity_exceeded", 1013
            if len(self.ip_connections.get(client_ip, ())) >= self.config.max_connections_per_ip:
                return False, "ip_connection_limit", 1008
            if len(self.ip_temp_connections.get(client_ip, ())) >= self.config.max_temp_connections_per_ip:
                return False, "ip_temp_connection_limit", 1008
            if not self._record_sliding_event_locked(
                self.ip_conn_attempts,
                client_ip,
                now,
                self.config.ip_conn_rate_window_sec,
                self.config.ip_conn_rate_max,
            ):
                return False, "ip_connection_rate_limited", 1008
        return True, "ok", 0

    async def handle_connect(self, websocket: WebSocket) -> ConnectionContext:
        await websocket.accept()
        now = self.now()
        temp_id = f"temp_{secrets.token_hex(12)}"
        temp_expires_at = now + self.config.temp_connection_ttl_sec
        client_ip = extract_trusted_client_ip(websocket, self.config)
        ctx = ConnectionContext(
            websocket=websocket,
            auth_nonce=base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
            connected_at=now,
            last_seen=now,
            send_queue=asyncio.Queue(maxsize=self.config.send_queue_maxsize),
            temp_connection_id=temp_id,
            temp_expires_at=temp_expires_at,
            client_ip=client_ip,
            counted_in_limits=True,
        )
        ctx.sender_task = asyncio.create_task(self.sender_worker(ctx))
        async with self._lock:
            self.connections.add(ctx)
            self.temp_connections[temp_id] = ctx
            self.ip_connections[client_ip].add(ctx)
            self.ip_temp_connections[client_ip].add(ctx)
        await self.send_json(
            ctx,
            {
                "type": "auth_challenge",
                "nonce": ctx.auth_nonce,
                "connection_id": ctx.temp_connection_id,
                "connection_expires_at": int(ctx.temp_expires_at),
                "server_time": int(now),
                "heartbeat_interval": self.config.heartbeat_interval,
                "heartbeat_timeout": self.config.heartbeat_timeout,
            },
        )
        return ctx

    async def handle_disconnect(
        self, ctx: ConnectionContext, reason: str = "disconnected"
    ) -> None:
        notify_pc_id: str | None = None
        notify_apk_id: str | None = None
        update_pc_status_id: str | None = None

        ctx.closing = True
        async with self._lock:
            self.connections.discard(ctx)
            if ctx.temp_connection_id:
                self.temp_connections.pop(ctx.temp_connection_id, None)
            if ctx.counted_in_limits:
                ctx.counted_in_limits = False
                ip_set = self.ip_connections.get(ctx.client_ip)
                if ip_set is not None:
                    ip_set.discard(ctx)
                    if not ip_set:
                        self.ip_connections.pop(ctx.client_ip, None)
                ip_temp_set = self.ip_temp_connections.get(ctx.client_ip)
                if ip_temp_set is not None:
                    ip_temp_set.discard(ctx)
                    if not ip_temp_set:
                        self.ip_temp_connections.pop(ctx.client_ip, None)
            stale_fp = [
                k
                for k, fp in self.pending_first_pairings.items()
                if fp.apk_ctx is ctx
                or (
                    ctx.device_type == "pc"
                    and fp.pc_id == ctx.device_id
                    and self.pcs.get(ctx.device_id) is ctx
                )
            ]
            for k in stale_fp:
                self.pending_first_pairings.pop(k, None)

            if ctx.device_type == "pc" and ctx.device_id:
                if self.pcs.get(ctx.device_id) is ctx:
                    self.pcs.pop(ctx.device_id, None)
                    self.pending_connects.pop(ctx.device_id, None)
                    # Remove unused pairing challenges for this PC
                    to_del = [
                        k
                        for k, ch in self.pairing_by_code.items()
                        if ch.pc_id == ctx.device_id
                    ]
                    for k in to_del:
                        self.pairing_by_code.pop(k, None)
                    active_apk = self.active_sessions.pop(ctx.device_id, None)
                    if active_apk:
                        notify_apk_id = active_apk
                    update_pc_status_id = ctx.device_id

            elif ctx.device_type == "apk" and ctx.device_id:
                if self.apks.get(ctx.device_id) is ctx:
                    self.apks.pop(ctx.device_id, None)
                    # Clear pending connects from this APK
                    pending_pcs = [
                        p for p, a in self.pending_connects.items() if a == ctx.device_id
                    ]
                    for p in pending_pcs:
                        self.pending_connects.pop(p, None)
                    # Clear active controller session if this APK was controlling a PC
                    controlled_pcs = [
                        p for p, a in self.active_sessions.items() if a == ctx.device_id
                    ]
                    for p in controlled_pcs:
                        self.active_sessions.pop(p, None)
                        notify_pc_id = p
                        update_pc_status_id = p

        if notify_apk_id and notify_apk_id in self.apks:
            await self.send_json(
                self.apks[notify_apk_id],
                {
                    "type": "disconnect",
                    "device_id": ctx.device_id,
                    "reason": reason,
                },
            )
        if notify_pc_id and notify_pc_id in self.pcs:
            await self.send_json(
                self.pcs[notify_pc_id],
                {
                    "type": "disconnect",
                    "device_id": ctx.device_id,
                    "reason": reason,
                },
            )
        if update_pc_status_id:
            await self.notify_paired_apks_of_pc(update_pc_status_id, event_reason=reason)

        if (
            ctx.sender_task is not None
            and ctx.sender_task is not asyncio.current_task()
            and not ctx.sender_task.done()
        ):
            ctx.sender_task.cancel()
            done, _ = await asyncio.wait({ctx.sender_task}, timeout=1.0)
            if not done:
                logger.warning(
                    "Sender task did not stop promptly for device=%s",
                    ctx.device_id or "unauthenticated",
                )

    async def handle_raw_message(self, ctx: ConnectionContext, raw_text: str) -> bool:
        """Returns False if connection should be closed."""
        raw_bytes = raw_text.encode("utf-8", errors="replace")
        if len(raw_bytes) > self.config.max_message_bytes:
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": "message_too_large",
                    "message": f"Message exceeds MAX_MESSAGE_BYTES ({self.config.max_message_bytes}).",
                },
            )
            return False

        ctx.last_seen = self.now()

        if not ctx.authenticated and not self._check_rate_limit(ctx, category="unauthenticated"):
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": "rate_limited",
                    "message": "Message rate limit exceeded.",
                },
            )
            return True

        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError:
            ctx.invalid_msg_count += 1
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": "malformed_json",
                    "message": "Invalid JSON payload.",
                },
            )
            return ctx.invalid_msg_count < self.config.max_invalid_msgs_per_conn

        if not isinstance(data, dict) or not isinstance(data.get("type"), str):
            ctx.invalid_msg_count += 1
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": "invalid_schema",
                    "message": "Message must be a JSON object with a string 'type'.",
                },
            )
            return ctx.invalid_msg_count < self.config.max_invalid_msgs_per_conn

        msg_type = data["type"]

        if ctx.authenticated:
            rate_cat = (
                "encrypted"
                if msg_type == "encrypted_message"
                else ("heartbeat" if msg_type == "heartbeat" else ("subscribe" if msg_type == "subscribe_devices" else "control"))
            )
            if not self._check_rate_limit(ctx, category=rate_cat):
                await self.send_json(
                    ctx,
                    {
                        "type": "error",
                        "code": "rate_limited",
                        "message": "Message rate limit exceeded.",
                    },
                )
                return True

        # Unauthenticated temporary connections may ONLY register, heartbeat, or submit signed first-connection pairing requests.
        if not ctx.authenticated and msg_type not in {
            "register_pc",
            "register_apk",
            "heartbeat",
            "first_connection_pairing_request",
        }:
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": "unauthenticated",
                    "message": "Device must authenticate with register_pc or register_apk first.",
                },
            )
            return True

        handlers = {
            "register_pc": self._on_register_pc,
            "register_apk": self._on_register_apk,
            "pairing_request": self._on_pairing_request,
            "pairing_complete": self._on_pairing_complete,
            "first_connection_pairing_request": self._on_first_connection_pairing_request,
            "first_connection_pairing_authorized": self._on_first_connection_pairing_authorized,
            "first_connection_pairing_rejected": self._on_first_connection_pairing_rejected,
            "subscribe_devices": self._on_subscribe_devices,
            "device_status": self._on_device_status,
            "select_device": self._on_select_device,
            "connect_request": self._on_connect_request,
            "connect_accepted": self._on_connect_accepted,
            "connect_rejected": self._on_connect_rejected,
            "encrypted_message": self._on_encrypted_message,
            "heartbeat": self._on_heartbeat,
            "disconnect": self._on_disconnect_msg,
            "revoke_device": self._on_revoke_device,
            "unpair_device": self._on_unpair_device,
        }
        handler = handlers.get(msg_type)
        if handler is None:
            ctx.invalid_msg_count += 1
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": "unknown_message_type",
                    "message": f"Unsupported message type: {msg_type}",
                },
            )
            return ctx.invalid_msg_count < self.config.max_invalid_msgs_per_conn

        return await handler(ctx, data)

    async def _verify_and_register(
        self,
        ctx: ConnectionContext,
        device_type: Literal["pc", "apk"],
        device_id: str,
        device_name: str,
        public_key: str,
        nonce: str,
        timestamp: int,
        signature: str,
    ) -> tuple[bool, str]:
        now_f = self.now()
        async with self._lock:
            recent_auth_fails = self._count_recent_events_locked(
                self.ip_auth_failures, ctx.client_ip, now_f, self.config.pairing_fail_cooldown_sec
            )
            if recent_auth_fails >= self.config.auth_fail_max_per_ip:
                return False, "auth_rate_limited"
            if ctx.auth_challenge_used:
                return False, "challenge_already_used"
            ctx.auth_challenge_used = True

        if not DEVICE_ID_RE.match(device_id):
            async with self._lock:
                self._append_bounded_failure_locked(
                    self.ip_auth_failures, ctx.client_ip, now_f, self.config.pairing_fail_cooldown_sec
                )
            return False, "invalid_device_id"

        try:
            pub_bytes = decode_b64_exact(public_key, 32)
            Ed25519PublicKey.from_public_bytes(pub_bytes)
        except Exception:
            async with self._lock:
                self._append_bounded_failure_locked(
                    self.ip_auth_failures, ctx.client_ip, now_f, self.config.pairing_fail_cooldown_sec
                )
            return False, "invalid_public_key"

        now = int(now_f)
        if self.config.render_auth_required:
            if not hmac.compare_digest(nonce, ctx.auth_nonce):
                async with self._lock:
                    self._append_bounded_failure_locked(
                        self.ip_auth_failures, ctx.client_ip, now_f, self.config.pairing_fail_cooldown_sec
                    )
                return False, "invalid_nonce"
            if abs(now - timestamp) > self.config.auth_clock_skew_sec:
                async with self._lock:
                    self._append_bounded_failure_locked(
                        self.ip_auth_failures, ctx.client_ip, now_f, self.config.pairing_fail_cooldown_sec
                    )
                return False, "timestamp_out_of_window"
            payload = build_registration_signing_payload(
                device_type=device_type,
                device_id=device_id,
                nonce=nonce,
                timestamp=timestamp,
            )
            if not verify_ed25519_signature(public_key, signature, payload):
                async with self._lock:
                    self._append_bounded_failure_locked(
                        self.ip_auth_failures, ctx.client_ip, now_f, self.config.pairing_fail_cooldown_sec
                    )
                return False, "invalid_signature"

        existing = await asyncio.to_thread(self.storage.get_device, device_id)
        if existing is not None:
            if existing.revoked:
                return False, "device_revoked"
            if existing.device_type != device_type:
                async with self._lock:
                    self._append_bounded_failure_locked(
                        self.ip_auth_failures, ctx.client_ip, now_f, self.config.pairing_fail_cooldown_sec
                    )
                return False, "device_type_mismatch"
            if not hmac.compare_digest(existing.public_key, public_key):
                async with self._lock:
                    self._append_bounded_failure_locked(
                        self.ip_auth_failures, ctx.client_ip, now_f, self.config.pairing_fail_cooldown_sec
                    )
                return False, "public_key_mismatch"

        await asyncio.to_thread(
            self.storage.upsert_device,
            device_id=device_id,
            device_type=device_type,
            public_key=public_key,
            device_name=device_name.strip(),
            now=now,
        )
        return True, "ok"

    async def _on_register_pc(self, ctx: ConnectionContext, data: dict[str, Any]) -> bool:
        if ctx.authenticated and ctx.device_type != "pc":
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": "device_type_mismatch",
                    "message": "Authenticated APK connection cannot register as a PC.",
                },
            )
            return False

        try:
            msg = _validate_model(RegisterPCMessage, data)
        except ValidationError as exc:
            await self.send_json(
                ctx, {"type": "error", "code": "invalid_schema", "message": str(exc)}
            )
            return True

        ok, reason = await self._verify_and_register(
            ctx=ctx,
            device_type="pc",
            device_id=msg.device_id,
            device_name=msg.device_name,
            public_key=msg.public_key,
            nonce=msg.nonce,
            timestamp=msg.timestamp,
            signature=msg.signature,
        )
        if not ok:
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": reason,
                    "message": f"PC registration rejected: {reason}",
                },
            )
            return False

        old_ctx: ConnectionContext | None = None
        evicted_apk_id: str | None = None
        async with self._lock:
            old_ctx = self.pcs.get(msg.device_id)
            if old_ctx is not None and old_ctx is not ctx:
                old_ctx.closing = True
            if ctx.temp_connection_id:
                self.temp_connections.pop(ctx.temp_connection_id, None)
            ip_temp_set = self.ip_temp_connections.get(ctx.client_ip)
            if ip_temp_set is not None:
                ip_temp_set.discard(ctx)
                if not ip_temp_set:
                    self.ip_temp_connections.pop(ctx.client_ip, None)
            ctx.authenticated = True
            ctx.device_id = msg.device_id
            ctx.device_type = "pc"
            ctx.device_name = msg.device_name.strip()
            ctx.public_key = msg.public_key
            ctx.remote_enabled = msg.remote_enabled
            ctx.busy = msg.busy
            self.pcs[msg.device_id] = ctx
            # Clear any stale active session on reconnect
            evicted_apk_id = self.active_sessions.pop(msg.device_id, None)
            self.pending_connects.pop(msg.device_id, None)

        await self.send_json(
            ctx,
            {
                "type": "register_pc",
                "status": "authenticated",
                "device_id": ctx.device_id,
                "device_name": ctx.device_name,
                "remote_enabled": ctx.remote_enabled,
                "busy": ctx.busy,
            },
        )
        await self.notify_paired_apks_of_pc(msg.device_id, event_reason="pc_online")

        if old_ctx is not None and old_ctx is not ctx:
            try:
                await asyncio.wait_for(
                    old_ctx.websocket.close(code=4009, reason="replaced_by_new_connection"),
                    timeout=self.WEBSOCKET_CLOSE_TIMEOUT_SEC,
                )
            except Exception:
                pass
            await self.handle_disconnect(old_ctx, reason="replaced_by_new_connection")
            if evicted_apk_id and evicted_apk_id in self.apks:
                await self.send_json(
                    self.apks[evicted_apk_id],
                    {
                        "type": "disconnect",
                        "device_id": msg.device_id,
                        "reason": "replaced_by_new_connection",
                    },
                )
        return True

    async def _on_register_apk(self, ctx: ConnectionContext, data: dict[str, Any]) -> bool:
        if ctx.authenticated and ctx.device_type != "apk":
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": "device_type_mismatch",
                    "message": "Authenticated PC connection cannot register as an APK.",
                },
            )
            return False

        try:
            msg = _validate_model(RegisterAPKMessage, data)
        except ValidationError as exc:
            await self.send_json(
                ctx, {"type": "error", "code": "invalid_schema", "message": str(exc)}
            )
            return True

        ok, reason = await self._verify_and_register(
            ctx=ctx,
            device_type="apk",
            device_id=msg.device_id,
            device_name=msg.device_name,
            public_key=msg.public_key,
            nonce=msg.nonce,
            timestamp=msg.timestamp,
            signature=msg.signature,
        )
        if not ok:
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": reason,
                    "message": f"APK registration rejected: {reason}",
                },
            )
            return False

        old_ctx: ConnectionContext | None = None
        notify_pc_ids: list[str] = []
        async with self._lock:
            old_ctx = self.apks.get(msg.device_id)
            if old_ctx is not None and old_ctx is not ctx:
                old_ctx.closing = True
                for p in [p for p, a in self.pending_connects.items() if a == msg.device_id]:
                    self.pending_connects.pop(p, None)
                for p in [p for p, a in self.active_sessions.items() if a == msg.device_id]:
                    self.active_sessions.pop(p, None)
                    notify_pc_ids.append(p)
            if ctx.temp_connection_id:
                self.temp_connections.pop(ctx.temp_connection_id, None)
            ip_temp_set = self.ip_temp_connections.get(ctx.client_ip)
            if ip_temp_set is not None:
                ip_temp_set.discard(ctx)
                if not ip_temp_set:
                    self.ip_temp_connections.pop(ctx.client_ip, None)
            ctx.authenticated = True
            ctx.device_id = msg.device_id
            ctx.device_type = "apk"
            ctx.device_name = msg.device_name.strip()
            ctx.public_key = msg.public_key
            self.apks[msg.device_id] = ctx

        await self.send_json(
            ctx,
            {
                "type": "register_apk",
                "status": "authenticated",
                "device_id": ctx.device_id,
                "device_name": ctx.device_name,
            },
        )
        await self.send_device_list_to_apk(ctx)

        if old_ctx is not None and old_ctx is not ctx:
            try:
                await asyncio.wait_for(
                    old_ctx.websocket.close(code=4009, reason="replaced_by_new_connection"),
                    timeout=self.WEBSOCKET_CLOSE_TIMEOUT_SEC,
                )
            except Exception:
                pass
            await self.handle_disconnect(old_ctx, reason="replaced_by_new_connection")
            for pc_id in notify_pc_ids:
                if pc_id in self.pcs:
                    await self.send_json(
                        self.pcs[pc_id],
                        {
                            "type": "disconnect",
                            "device_id": msg.device_id,
                            "reason": "replaced_by_new_connection",
                        },
                    )
                await self.notify_paired_apks_of_pc(pc_id, event_reason="replaced_by_new_connection")
        return True

    async def _on_pairing_request(self, ctx: ConnectionContext, data: dict[str, Any]) -> bool:
        if ctx.device_type != "pc" or not ctx.device_id or not ctx.public_key:
            await self.send_json(
                ctx,
                {
                    "type": "pairing_rejected",
                    "reason": "only_pc_can_request_pairing",
                },
            )
            return True

        try:
            msg = _validate_model(PairingRequestMessage, data)
        except ValidationError as exc:
            await self.send_json(
                ctx, {"type": "error", "code": "invalid_schema", "message": str(exc)}
            )
            return True

        ttl = msg.ttl_seconds if msg.ttl_seconds is not None else self.config.pairing_code_ttl
        now = self.now()
        expires_at = now + ttl

        async with self._lock:
            # Invalidate any prior active pairing challenge for this PC
            for k in [
                code
                for code, ch in self.pairing_by_code.items()
                if ch.pc_id == ctx.device_id
            ]:
                self.pairing_by_code.pop(k, None)

            code_display = generate_pairing_code()
            code_norm = normalize_pairing_code(code_display)
            while code_norm in self.pairing_by_code:
                code_display = generate_pairing_code()
                code_norm = normalize_pairing_code(code_display)

            challenge_id = secrets.token_hex(16)
            challenge = PairingChallenge(
                challenge_id=challenge_id,
                code_norm=code_norm,
                code_display=code_display,
                pc_id=ctx.device_id,
                pc_name=ctx.device_name or ctx.device_id,
                pc_public_key=ctx.public_key,
                created_at=now,
                expires_at=expires_at,
            )
            self.pairing_by_code[code_norm] = challenge

        qr_payload = json.dumps(
            {
                "v": 1,
                "code": code_display,
                "challenge_id": challenge_id,
                "pc_id": ctx.device_id,
                "pc_pub": ctx.public_key,
                "exp": int(expires_at),
            },
            separators=(",", ":"),
        )
        await self.send_json(
            ctx,
            {
                "type": "pairing_challenge",
                "challenge_id": challenge_id,
                "pairing_code": code_display,
                "qr_payload": qr_payload,
                "expires_at": int(expires_at),
                "ttl_seconds": ttl,
            },
        )
        return True

    async def _on_pairing_complete(self, ctx: ConnectionContext, data: dict[str, Any]) -> bool:
        if ctx.device_type != "apk" or not ctx.device_id or not ctx.public_key:
            await self.send_json(
                ctx,
                {
                    "type": "pairing_rejected",
                    "reason": "only_apk_can_complete_pairing",
                },
            )
            return True

        try:
            msg = _validate_model(PairingCompleteMessage, data)
        except ValidationError as exc:
            await self.send_json(
                ctx, {"type": "error", "code": "invalid_schema", "message": str(exc)}
            )
            return True

        now = self.now()
        code_norm = normalize_pairing_code(msg.pairing_code)
        pub_fp = pubkey_fingerprint(ctx.public_key)
        rejection_reason: str | None = None
        pc_ctx: ConnectionContext | None = None
        pc_rec: DeviceRecord | None = None
        challenge_pc_id = ""
        challenge_pc_pub = ""

        async with self._lock:
            apk_fails = self._count_recent_events_locked(
                self.pairing_failures, ctx.device_id, now, self.config.pairing_fail_cooldown_sec
            )
            ip_fails = self._count_recent_events_locked(
                self.ip_pairing_failures, ctx.client_ip, now, self.config.pairing_fail_cooldown_sec
            )
            pub_fails = self._count_recent_events_locked(
                self.pubkey_pairing_failures, pub_fp, now, self.config.pairing_fail_cooldown_sec
            )
            if (
                apk_fails >= self.config.pairing_max_attempts
                or ip_fails >= self.config.pairing_fail_max_per_ip
                or pub_fails >= self.config.pairing_max_attempts
            ):
                rejection_reason = "rate_limited"
            else:
                challenge = self.pairing_by_code.get(code_norm)
                if challenge is None:
                    self._append_bounded_failure_locked(
                        self.pairing_failures, ctx.device_id, now, self.config.pairing_fail_cooldown_sec
                    )
                    self._append_bounded_failure_locked(
                        self.ip_pairing_failures, ctx.client_ip, now, self.config.pairing_fail_cooldown_sec
                    )
                    self._append_bounded_failure_locked(
                        self.pubkey_pairing_failures, pub_fp, now, self.config.pairing_fail_cooldown_sec
                    )
                    if msg.pc_id:
                        for k, ch in list(self.pairing_by_code.items()):
                            if ch.pc_id == msg.pc_id:
                                ch.attempts += 1
                                if ch.attempts >= self.config.pairing_max_attempts:
                                    self.pairing_by_code.pop(k, None)
                    rejection_reason = "invalid_pairing_code"
                elif challenge.used:
                    self._append_bounded_failure_locked(
                        self.pairing_failures, ctx.device_id, now, self.config.pairing_fail_cooldown_sec
                    )
                    self._append_bounded_failure_locked(
                        self.ip_pairing_failures, ctx.client_ip, now, self.config.pairing_fail_cooldown_sec
                    )
                    self._append_bounded_failure_locked(
                        self.pubkey_pairing_failures, pub_fp, now, self.config.pairing_fail_cooldown_sec
                    )
                    rejection_reason = "pairing_code_already_used"
                elif now >= challenge.expires_at:
                    self.pairing_by_code.pop(code_norm, None)
                    self._append_bounded_failure_locked(
                        self.pairing_failures, ctx.device_id, now, self.config.pairing_fail_cooldown_sec
                    )
                    self._append_bounded_failure_locked(
                        self.ip_pairing_failures, ctx.client_ip, now, self.config.pairing_fail_cooldown_sec
                    )
                    self._append_bounded_failure_locked(
                        self.pubkey_pairing_failures, pub_fp, now, self.config.pairing_fail_cooldown_sec
                    )
                    rejection_reason = "pairing_code_expired"
                elif msg.pc_id and msg.pc_id != challenge.pc_id:
                    challenge.attempts += 1
                    self._append_bounded_failure_locked(
                        self.pairing_failures, ctx.device_id, now, self.config.pairing_fail_cooldown_sec
                    )
                    self._append_bounded_failure_locked(
                        self.ip_pairing_failures, ctx.client_ip, now, self.config.pairing_fail_cooldown_sec
                    )
                    self._append_bounded_failure_locked(
                        self.pubkey_pairing_failures, pub_fp, now, self.config.pairing_fail_cooldown_sec
                    )
                    if challenge.attempts >= self.config.pairing_max_attempts:
                        self.pairing_by_code.pop(code_norm, None)
                    rejection_reason = "pc_id_mismatch"
                else:
                    pc_ctx = self.pcs.get(challenge.pc_id)
                    pc_rec = await asyncio.to_thread(self.storage.get_device, challenge.pc_id)
                    if pc_ctx is None or pc_rec is None or pc_rec.revoked:
                        self.pairing_by_code.pop(code_norm, None)
                        rejection_reason = "pc_unavailable"
                    else:
                        challenge.used = True
                        self.pairing_by_code.pop(code_norm, None)
                        challenge_pc_id = challenge.pc_id
                        challenge_pc_pub = challenge.pc_public_key

        if rejection_reason is not None:
            await self.send_json(
                ctx,
                {
                    "type": "pairing_rejected",
                    "reason": rejection_reason,
                },
            )
            return True

        assert pc_ctx is not None and pc_rec is not None
        # Persist pairing relationship
        await asyncio.to_thread(self.storage.create_pairing, challenge_pc_id, ctx.device_id, int(now))

        pc_status = self.compute_pc_status_payload(pc_rec)
        await self.send_json(
            ctx,
            {
                "type": "pairing_complete",
                "pc_id": challenge_pc_id,
                "pc_name": pc_status["device_name"],
                "pc_public_key": challenge_pc_pub,
                "device": pc_status,
            },
        )
        await self.send_json(
            pc_ctx,
            {
                "type": "pairing_complete",
                "apk_id": ctx.device_id,
                "apk_name": ctx.device_name,
                "apk_public_key": ctx.public_key,
            },
        )
        await self.send_device_list_to_apk(ctx)
        return True

    async def _on_subscribe_devices(self, ctx: ConnectionContext, data: dict[str, Any]) -> bool:
        if not ctx.authenticated or ctx.device_type != "apk" or not ctx.device_id:
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": "forbidden" if ctx.authenticated else "unauthenticated",
                    "message": "Only authenticated APK clients can subscribe to device_list.",
                },
            )
            return True
        try:
            _validate_model(SubscribeDevicesMessage, data)
        except ValidationError as exc:
            await self.send_json(
                ctx, {"type": "error", "code": "invalid_schema", "message": str(exc)}
            )
            return True

        await self.send_device_list_to_apk(ctx)
        return True

    async def _on_first_connection_pairing_request(
        self, ctx: ConnectionContext, data: dict[str, Any]
    ) -> bool:
        if ctx.device_type == "pc":
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": "forbidden",
                    "message": "PC agents cannot submit first_connection_pairing_request.",
                },
            )
            return True

        try:
            msg = _validate_model(FirstConnectionPairingRequestMessage, data)
        except ValidationError as exc:
            await self.send_json(
                ctx, {"type": "error", "code": "invalid_schema", "message": str(exc)}
            )
            return True

        req_id = msg.request_id.strip()
        pc_id = msg.pc_id.strip()
        apk_id = msg.apk_id.strip()
        apk_name = msg.apk_name.strip() or apk_id
        apk_pub = msg.apk_public_key.strip()
        nonce = msg.nonce.strip()
        now = self.now()

        if not DEVICE_ID_RE.match(pc_id) or not DEVICE_ID_RE.match(apk_id):
            await self.send_json(
                ctx,
                {
                    "type": "first_connection_pairing_rejected",
                    "request_id": req_id,
                    "apk_id": apk_id,
                    "pc_device_id": pc_id,
                    "reason": "invalid_device_id",
                },
            )
            return True

        if ctx.authenticated and ctx.device_id != apk_id:
            await self.send_json(
                ctx,
                {
                    "type": "first_connection_pairing_rejected",
                    "request_id": req_id,
                    "apk_id": apk_id,
                    "pc_device_id": pc_id,
                    "reason": "apk_id_mismatch",
                },
            )
            return True

        try:
            pub_bytes = decode_b64_exact(apk_pub, 32)
            Ed25519PublicKey.from_public_bytes(pub_bytes)
        except Exception:
            await self.send_json(
                ctx,
                {
                    "type": "first_connection_pairing_rejected",
                    "request_id": req_id,
                    "apk_id": apk_id,
                    "pc_device_id": pc_id,
                    "reason": "invalid_public_key",
                },
            )
            return True

        pub_fp = pubkey_fingerprint(apk_pub)
        # Rate-limit and cooldown check BEFORE cryptographic signature / PC lookup
        async with self._lock:
            ip_ok = self._record_sliding_event_locked(
                self.ip_first_pairing_attempts,
                ctx.client_ip,
                now,
                60.0,
                self.config.rate_limit_first_pairing_max_msgs,
            )
            apk_ok = self._record_sliding_event_locked(
                self.apk_first_pairing_attempts,
                apk_id,
                now,
                60.0,
                max(self.config.pairing_max_attempts, self.config.rate_limit_first_pairing_max_msgs),
            )
            ip_fails = self._count_recent_events_locked(
                self.ip_pairing_failures, ctx.client_ip, now, self.config.pairing_fail_cooldown_sec
            )
            apk_fails = self._count_recent_events_locked(
                self.pairing_failures, apk_id, now, self.config.pairing_fail_cooldown_sec
            )
            pub_fails = self._count_recent_events_locked(
                self.pubkey_pairing_failures, pub_fp, now, self.config.pairing_fail_cooldown_sec
            )
            if (
                not ip_ok
                or not apk_ok
                or ip_fails >= self.config.pairing_fail_max_per_ip
                or apk_fails >= self.config.pairing_max_attempts
                or pub_fails >= self.config.pairing_max_attempts
            ):
                await self.send_json(
                    ctx,
                    {
                        "type": "first_connection_pairing_rejected",
                        "request_id": req_id,
                        "apk_id": apk_id,
                        "pc_device_id": pc_id,
                        "reason": "rate_limited",
                    },
                )
                return True

        if abs(int(now) - msg.timestamp) > self.config.first_pairing_clock_skew_sec:
            await self.send_json(
                ctx,
                {
                    "type": "first_connection_pairing_rejected",
                    "request_id": req_id,
                    "apk_id": apk_id,
                    "pc_device_id": pc_id,
                    "reason": "pairing_request_expired",
                },
            )
            return True

        canonical = build_first_pairing_signing_payload(
            pc_id=pc_id,
            apk_id=apk_id,
            request_id=req_id,
            nonce=nonce,
            timestamp=msg.timestamp,
        )
        if not verify_ed25519_signature(apk_pub, msg.signature, canonical):
            async with self._lock:
                self._append_bounded_failure_locked(
                    self.pairing_failures, apk_id, now, self.config.pairing_fail_cooldown_sec
                )
                self._append_bounded_failure_locked(
                    self.ip_pairing_failures, ctx.client_ip, now, self.config.pairing_fail_cooldown_sec
                )
                self._append_bounded_failure_locked(
                    self.pubkey_pairing_failures, pub_fp, now, self.config.pairing_fail_cooldown_sec
                )
            await self.send_json(
                ctx,
                {
                    "type": "first_connection_pairing_rejected",
                    "request_id": req_id,
                    "apk_id": apk_id,
                    "pc_device_id": pc_id,
                    "reason": "invalid_signature",
                },
            )
            return True

        existing = await asyncio.to_thread(self.storage.get_device, apk_id)
        if existing is not None:
            if existing.revoked:
                reason = "device_revoked"
            elif existing.device_type != "apk":
                reason = "device_type_mismatch"
            elif not hmac.compare_digest(existing.public_key, apk_pub):
                reason = "public_key_mismatch"
            else:
                reason = ""
            if reason:
                await self.send_json(
                    ctx,
                    {
                        "type": "first_connection_pairing_rejected",
                        "request_id": req_id,
                        "apk_id": apk_id,
                        "pc_device_id": pc_id,
                        "reason": reason,
                    },
                )
                return True

        pc_rec = await asyncio.to_thread(self.storage.get_device, pc_id)
        pc_ctx: ConnectionContext | None = None
        reject_reason: str | None = None
        async with self._lock:
            # Prune expired pending requests and replay cache entries first
            for k in [k for k, fp in self.pending_first_pairings.items() if now >= fp.expires_at]:
                self.pending_first_pairings.pop(k, None)
            pc_ctx = self.pcs.get(pc_id)
            replay_key = (apk_id, req_id, nonce)
            replay_exp = self.first_pairing_replay_cache.get(replay_key)
            key = (pc_id, req_id)
            existing_fp = self.pending_first_pairings.get(key)
            if pc_ctx is None or not pc_ctx.authenticated or pc_rec is None or pc_rec.revoked:
                reject_reason = "pc_offline_or_unknown"
            elif existing_fp is not None and now < existing_fp.expires_at:
                reject_reason = "duplicate_request_id"
            elif replay_exp is not None and now < replay_exp:
                reject_reason = "replay_detected"
            else:
                pc_pending_count = sum(1 for fp in self.pending_first_pairings.values() if fp.pc_id == pc_id)
                apk_pending_count = sum(
                    1 for fp in self.pending_first_pairings.values() if fp.apk_id == apk_id or fp.apk_ctx is ctx
                )
                if (
                    pc_pending_count >= self.config.max_pending_first_pairings_per_pc
                    or apk_pending_count >= self.config.max_pending_first_pairings_per_apk
                    or len(self.pending_first_pairings) >= self.config.max_pending_first_pairings_global
                ):
                    reject_reason = "too_many_pending_requests"
                else:
                    self.first_pairing_replay_cache[replay_key] = now + self.config.first_pairing_clock_skew_sec
                    while len(self.first_pairing_replay_cache) > self.MAX_TRACKED_KEYS:
                        oldest = next(iter(self.first_pairing_replay_cache))
                        self.first_pairing_replay_cache.pop(oldest, None)
                    self.pending_first_pairings[key] = PendingFirstConnectionPairing(
                        request_id=req_id,
                        pc_id=pc_id,
                        apk_id=apk_id,
                        apk_name=apk_name,
                        apk_public_key=apk_pub,
                        apk_ctx=ctx,
                        created_at=now,
                        expires_at=now + self.config.pairing_code_ttl,
                        was_authenticated=bool(ctx.authenticated),
                    )

        if reject_reason is not None or pc_ctx is None:
            await self.send_json(
                ctx,
                {
                    "type": "first_connection_pairing_rejected",
                    "request_id": req_id,
                    "apk_id": apk_id,
                    "pc_device_id": pc_id,
                    "reason": reject_reason or "pc_offline_or_unknown",
                },
            )
            return True

        forward: dict[str, Any] = {
            "type": "first_connection_pairing_request",
            "request_id": req_id,
            "pc_id": pc_id,
            "apk_id": apk_id,
            "apk_name": apk_name,
            "apk_public_key": apk_pub,
            "nonce": msg.nonce,
            "timestamp": msg.timestamp,
            "signature": msg.signature,
        }
        if msg.rotating_credential_proof is not None:
            forward["rotating_credential_proof"] = msg.rotating_credential_proof
        await self.send_json(pc_ctx, forward)
        return True

    async def _on_first_connection_pairing_authorized(
        self, ctx: ConnectionContext, data: dict[str, Any]
    ) -> bool:
        if (
            not ctx.authenticated
            or ctx.device_type != "pc"
            or not ctx.device_id
            or not ctx.public_key
        ):
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": "forbidden",
                    "message": "Only authenticated PC agents can authorize first-connection pairing.",
                },
            )
            return True

        try:
            msg = _validate_model(FirstConnectionPairingAuthorizedMessage, data)
        except ValidationError as exc:
            await self.send_json(
                ctx, {"type": "error", "code": "invalid_schema", "message": str(exc)}
            )
            return True

        if msg.pc_device_id != ctx.device_id:
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": "forbidden",
                    "message": "PC cannot authorize pairing for another PC device_id.",
                },
            )
            return True

        pc_pub_supplied = msg.pc_public_key.strip()
        try:
            decode_b64_exact(pc_pub_supplied, 32)
        except ValueError:
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": "invalid_public_key",
                    "message": "Invalid PC public key.",
                },
            )
            return True

        if not hmac.compare_digest(pc_pub_supplied, ctx.public_key):
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": "pc_public_key_mismatch",
                    "message": "Supplied pc_public_key does not match authenticated PC public key.",
                },
            )
            return True

        now = self.now()
        old_apk_ctx: ConnectionContext | None = None
        notify_pc_ids: list[str] = []
        trusted_pc_pub = ctx.public_key
        async with self._lock:
            pending = self.pending_first_pairings.pop((ctx.device_id, msg.request_id), None)
            if (
                pending is None
                or pending.pc_id != ctx.device_id
                or pending.apk_id != msg.apk_id
                or now >= pending.expires_at
                or self.pcs.get(ctx.device_id) is not ctx
                or ctx.closing
            ):
                await self.send_json(
                    ctx,
                    {
                        "type": "error",
                        "code": "no_matching_pairing_request",
                        "message": "No matching active first_connection_pairing_request.",
                    },
                )
                return True

            apk_ctx = pending.apk_ctx
            if apk_ctx.closing or apk_ctx not in self.connections:
                await self.send_json(
                    ctx,
                    {
                        "type": "error",
                        "code": "apk_unavailable_or_already_authenticated",
                        "message": "Originating Android connection is closed.",
                    },
                )
                return True

            if pending.was_authenticated:
                if (
                    not apk_ctx.authenticated
                    or apk_ctx.device_type != "apk"
                    or apk_ctx.device_id != pending.apk_id
                    or apk_ctx.public_key != pending.apk_public_key
                    or self.apks.get(pending.apk_id) is not apk_ctx
                ):
                    await self.send_json(
                        ctx,
                        {
                            "type": "error",
                            "code": "apk_unavailable_or_already_authenticated",
                            "message": "Authenticated Android connection is no longer active.",
                        },
                    )
                    return True
            else:
                if (
                    apk_ctx.authenticated
                    or not apk_ctx.temp_connection_id
                    or self.temp_connections.get(apk_ctx.temp_connection_id) is not apk_ctx
                ):
                    await self.send_json(
                        ctx,
                        {
                            "type": "error",
                            "code": "apk_unavailable_or_already_authenticated",
                            "message": "Originating Android connection is closed or already authenticated.",
                        },
                    )
                    return True

                old_apk_ctx = self.apks.get(pending.apk_id)
                if old_apk_ctx is not None and old_apk_ctx is not apk_ctx:
                    old_apk_ctx.closing = True
                    for p in [p for p, a in self.pending_connects.items() if a == pending.apk_id]:
                        self.pending_connects.pop(p, None)
                    for p in [p for p, a in self.active_sessions.items() if a == pending.apk_id]:
                        self.active_sessions.pop(p, None)
                        notify_pc_ids.append(p)
                self.temp_connections.pop(apk_ctx.temp_connection_id, None)
                ip_temp_set = self.ip_temp_connections.get(apk_ctx.client_ip)
                if ip_temp_set is not None:
                    ip_temp_set.discard(apk_ctx)
                    if not ip_temp_set:
                        self.ip_temp_connections.pop(apk_ctx.client_ip, None)
                apk_ctx.authenticated = True
                apk_ctx.device_id = pending.apk_id
                apk_ctx.device_type = "apk"
                apk_ctx.device_name = pending.apk_name
                apk_ctx.public_key = pending.apk_public_key
                self.apks[pending.apk_id] = apk_ctx

        if old_apk_ctx is not None and old_apk_ctx is not apk_ctx:
            try:
                await asyncio.wait_for(
                    old_apk_ctx.websocket.close(code=4009, reason="replaced_by_new_connection"),
                    timeout=self.WEBSOCKET_CLOSE_TIMEOUT_SEC,
                )
            except Exception:
                pass
            await self.handle_disconnect(old_apk_ctx, reason="replaced_by_new_connection")
            for pc_id in notify_pc_ids:
                if pc_id in self.pcs:
                    await self.send_json(
                        self.pcs[pc_id],
                        {
                            "type": "disconnect",
                            "device_id": pending.apk_id,
                            "reason": "replaced_by_new_connection",
                        },
                    )
                await self.notify_paired_apks_of_pc(pc_id, event_reason="replaced_by_new_connection")

        await asyncio.to_thread(
            self.storage.upsert_device,
            device_id=pending.apk_id,
            device_type="apk",
            public_key=pending.apk_public_key,
            device_name=pending.apk_name,
            now=int(now),
        )
        await asyncio.to_thread(
            self.storage.create_pairing, ctx.device_id, pending.apk_id, int(now)
        )

        await self.send_json(
            apk_ctx,
            {
                "type": "first_connection_pairing_authorized",
                "request_id": msg.request_id,
                "apk_id": pending.apk_id,
                "pc_device_id": ctx.device_id,
                "pc_public_key": trusted_pc_pub,
                "status": "authorized",
            },
        )
        await self.send_device_list_to_apk(apk_ctx)
        return True

    async def _on_first_connection_pairing_rejected(
        self, ctx: ConnectionContext, data: dict[str, Any]
    ) -> bool:
        if ctx.device_type != "pc" or not ctx.device_id:
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": "forbidden",
                    "message": "Only authenticated PC agents can reject first-connection pairing.",
                },
            )
            return True

        try:
            msg = _validate_model(FirstConnectionPairingRejectedMessage, data)
        except ValidationError as exc:
            await self.send_json(
                ctx, {"type": "error", "code": "invalid_schema", "message": str(exc)}
            )
            return True

        if msg.pc_device_id != ctx.device_id:
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": "forbidden",
                    "message": "PC cannot reject pairing for another PC device_id.",
                },
            )
            return True

        async with self._lock:
            pending = self.pending_first_pairings.pop((ctx.device_id, msg.request_id), None)
            if pending is None or pending.apk_id != msg.apk_id:
                await self.send_json(
                    ctx,
                    {
                        "type": "error",
                        "code": "no_matching_pairing_request",
                        "message": "No matching active first_connection_pairing_request.",
                    },
                )
                return True

        if not pending.apk_ctx.closing:
            await self.send_json(
                pending.apk_ctx,
                {
                    "type": "first_connection_pairing_rejected",
                    "request_id": msg.request_id,
                    "apk_id": msg.apk_id,
                    "pc_device_id": ctx.device_id,
                    "reason": msg.reason,
                },
            )
        return True

    async def _on_device_status(self, ctx: ConnectionContext, data: dict[str, Any]) -> bool:
        if ctx.device_type != "pc" or not ctx.device_id:
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": "forbidden",
                    "message": "Only PC agents can publish device_status.",
                },
            )
            return True

        try:
            msg = _validate_model(DeviceStatusUpdateMessage, data)
        except ValidationError as exc:
            await self.send_json(
                ctx, {"type": "error", "code": "invalid_schema", "message": str(exc)}
            )
            return True

        teardown_apk_id: str | None = None
        async with self._lock:
            if msg.remote_enabled is not None:
                ctx.remote_enabled = msg.remote_enabled
            if msg.busy is not None:
                ctx.busy = msg.busy

            if not ctx.remote_enabled:
                self.pending_connects.pop(ctx.device_id, None)
                active_apk = self.active_sessions.pop(ctx.device_id, None)
                if active_apk:
                    teardown_apk_id = active_apk

        if teardown_apk_id and teardown_apk_id in self.apks:
            await self.send_json(
                self.apks[teardown_apk_id],
                {
                    "type": "disconnect",
                    "device_id": ctx.device_id,
                    "reason": "remote_disabled",
                },
            )

        await self.notify_paired_apks_of_pc(ctx.device_id, event_reason="status_changed")
        return True

    async def _validate_pc_selectable(
        self, apk_id: str, pc_id: str
    ) -> tuple[bool, str, ConnectionContext | None]:
        apk_rec = self.storage.get_device(apk_id)
        if apk_rec is None or apk_rec.revoked:
            return False, "apk_revoked", None

        pc_rec = self.storage.get_device(pc_id)
        if pc_rec is None or pc_rec.revoked:
            return False, "pc_not_found_or_revoked", None

        if not self.storage.is_paired(pc_id, apk_id):
            return False, "not_paired", None

        pc_ctx = self.pcs.get(pc_id)
        if pc_ctx is None:
            return False, "pc_offline", None

        if not pc_ctx.remote_enabled:
            return False, "remote_disabled", None

        active_apk = self.active_sessions.get(pc_id)
        if active_apk is not None and active_apk != apk_id:
            return False, "pc_already_controlled", None

        if pc_ctx.busy and active_apk != apk_id:
            return False, "pc_busy", None

        return True, "ok", pc_ctx

    async def _on_select_device(self, ctx: ConnectionContext, data: dict[str, Any]) -> bool:
        if ctx.device_type != "apk" or not ctx.device_id:
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": "forbidden",
                    "message": "Only APK clients can select a PC.",
                },
            )
            return True

        try:
            msg = _validate_model(SelectDeviceMessage, data)
        except ValidationError as exc:
            await self.send_json(
                ctx, {"type": "error", "code": "invalid_schema", "message": str(exc)}
            )
            return True

        async with self._lock:
            ok, reason, pc_ctx = await self._validate_pc_selectable(ctx.device_id, msg.pc_id)
            if not ok or pc_ctx is None:
                await self.send_json(
                    ctx,
                    {
                        "type": "connect_rejected",
                        "pc_id": msg.pc_id,
                        "reason": reason,
                    },
                )
                return True
            ctx.selected_pc_id = msg.pc_id

        pc_rec = await asyncio.to_thread(self.storage.get_device, msg.pc_id)
        assert pc_rec is not None
        await self.send_json(
            ctx,
            {
                "type": "select_device",
                "status": "selected",
                "pc_id": msg.pc_id,
                "pc_public_key": pc_rec.public_key,
                "device": self.compute_pc_status_payload(pc_rec, paired=True),
            },
        )
        return True

    async def _on_connect_request(self, ctx: ConnectionContext, data: dict[str, Any]) -> bool:
        if ctx.device_type != "apk" or not ctx.device_id or not ctx.public_key:
            await self.send_json(
                ctx,
                {
                    "type": "connect_rejected",
                    "reason": "only_apk_can_request_connect",
                },
            )
            return True

        try:
            msg = _validate_model(ConnectRequestMessage, data)
        except ValidationError as exc:
            await self.send_json(
                ctx, {"type": "error", "code": "invalid_schema", "message": str(exc)}
            )
            return True

        async with self._lock:
            ok, reason, pc_ctx = await self._validate_pc_selectable(ctx.device_id, msg.pc_id)
            if not ok or pc_ctx is None:
                await self.send_json(
                    ctx,
                    {
                        "type": "connect_rejected",
                        "pc_id": msg.pc_id,
                        "reason": reason,
                    },
                )
                return True

            if msg.pc_id in self.pending_connects and self.pending_connects[msg.pc_id] != ctx.device_id:
                await self.send_json(
                    ctx,
                    {
                        "type": "connect_rejected",
                        "pc_id": msg.pc_id,
                        "reason": "pc_pending_another_controller",
                    },
                )
                return True

            self.pending_connects[msg.pc_id] = ctx.device_id
            ctx.selected_pc_id = msg.pc_id

        # Forward to PC for independent PC-side authentication & approval
        forward: dict[str, Any] = {
            "type": "connect_request",
            "apk_id": ctx.device_id,
            "apk_name": ctx.device_name,
            "apk_public_key": ctx.public_key,
        }
        if msg.payload is not None:
            forward["payload"] = msg.payload
        await self.send_json(pc_ctx, forward)
        return True

    async def _on_connect_accepted(self, ctx: ConnectionContext, data: dict[str, Any]) -> bool:
        if ctx.device_type != "pc" or not ctx.device_id or not ctx.public_key:
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": "forbidden",
                    "message": "Only PC agents can send connect_accepted.",
                },
            )
            return True

        try:
            msg = _validate_model(ConnectAcceptedMessage, data)
        except ValidationError as exc:
            await self.send_json(
                ctx, {"type": "error", "code": "invalid_schema", "message": str(exc)}
            )
            return True

        is_paired = await self._is_paired_coherent(ctx.device_id, msg.apk_id)
        async with self._lock:
            pending_apk = self.pending_connects.get(ctx.device_id)
            if pending_apk != msg.apk_id:
                await self.send_json(
                    ctx,
                    {
                        "type": "error",
                        "code": "no_matching_connect_request",
                        "message": "No pending connect_request from that APK.",
                    },
                )
                return True

            if not is_paired:
                self.pending_connects.pop(ctx.device_id, None)
                await self.send_json(
                    ctx,
                    {
                        "type": "error",
                        "code": "not_paired",
                        "message": "Devices are not paired.",
                    },
                )
                return True

            apk_ctx = self.apks.get(msg.apk_id)
            if apk_ctx is None:
                self.pending_connects.pop(ctx.device_id, None)
                await self.send_json(
                    ctx,
                    {
                        "type": "error",
                        "code": "apk_offline",
                        "message": "APK disconnected before session acceptance.",
                    },
                )
                return True

            self.pending_connects.pop(ctx.device_id, None)
            self.active_sessions[ctx.device_id] = msg.apk_id

        forward: dict[str, Any] = {
            "type": "connect_accepted",
            "pc_id": ctx.device_id,
            "pc_name": ctx.device_name,
            "pc_public_key": ctx.public_key,
        }
        if msg.payload is not None:
            forward["payload"] = msg.payload
        await self.send_json(apk_ctx, forward)
        await self.notify_paired_apks_of_pc(ctx.device_id, event_reason="session_started")
        return True

    async def _on_connect_rejected(self, ctx: ConnectionContext, data: dict[str, Any]) -> bool:
        if ctx.device_type != "pc" or not ctx.device_id:
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": "forbidden",
                    "message": "Only PC agents can send connect_rejected.",
                },
            )
            return True

        try:
            msg = _validate_model(ConnectRejectedMessage, data)
        except ValidationError as exc:
            await self.send_json(
                ctx, {"type": "error", "code": "invalid_schema", "message": str(exc)}
            )
            return True

        apk_ctx: ConnectionContext | None = None
        async with self._lock:
            if self.pending_connects.get(ctx.device_id) == msg.apk_id:
                self.pending_connects.pop(ctx.device_id, None)
            apk_ctx = self.apks.get(msg.apk_id)

        if apk_ctx is not None:
            await self.send_json(
                apk_ctx,
                {
                    "type": "connect_rejected",
                    "pc_id": ctx.device_id,
                    "reason": msg.reason,
                },
            )
        return True

    async def _is_paired_coherent(self, pc_id: str, apk_id: str) -> bool:
        mut_seq = getattr(self.storage, "mutation_seq", -1)
        cached = self._pairing_cache.get((pc_id, apk_id))
        if cached is not None and mut_seq >= 0 and cached[1] == mut_seq:
            return cached[0]
        pre_seq = mut_seq
        paired = await asyncio.to_thread(self.storage.is_paired, pc_id, apk_id)
        post_seq = getattr(self.storage, "mutation_seq", -1)
        if pre_seq >= 0 and post_seq == pre_seq:
            self._pairing_cache[(pc_id, apk_id)] = (paired, post_seq)
            while len(self._pairing_cache) > self.MAX_TRACKED_KEYS:
                oldest = next(iter(self._pairing_cache))
                self._pairing_cache.pop(oldest, None)
        else:
            self._pairing_cache.pop((pc_id, apk_id), None)
        return paired

    async def _on_encrypted_message(self, ctx: ConnectionContext, data: dict[str, Any]) -> bool:
        try:
            msg = _validate_model(EncryptedMessage, data)
        except ValidationError as exc:
            await self.send_json(
                ctx, {"type": "error", "code": "invalid_schema", "message": str(exc)}
            )
            return True

        if not ctx.device_id:
            return False

        route_err_code: str | None = None
        route_err_msg: str | None = None
        pair_pc_id = ""
        pair_apk_id = ""
        target_ctx: ConnectionContext | None = None

        async with self._lock:
            if ctx.device_type == "apk":
                pc_id = msg.target_id
                if ctx.selected_pc_id != pc_id:
                    route_err_code = "unauthorized_routing"
                    route_err_msg = "Target PC is not the selected device."
                elif self.active_sessions.get(pc_id) != ctx.device_id:
                    route_err_code = "unauthorized_routing"
                    route_err_msg = "No active authorized session with target PC."
                else:
                    pair_pc_id = pc_id
                    pair_apk_id = ctx.device_id
                    target_ctx = self.pcs.get(pc_id)
            elif ctx.device_type == "pc":
                apk_id = msg.target_id
                if self.active_sessions.get(ctx.device_id) != apk_id:
                    route_err_code = "unauthorized_routing"
                    route_err_msg = "Target APK is not the active controller for this PC."
                else:
                    pair_pc_id = ctx.device_id
                    pair_apk_id = apk_id
                    target_ctx = self.apks.get(apk_id)

        if route_err_code is not None:
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": route_err_code,
                    "message": route_err_msg or "Unauthorized routing.",
                },
            )
            return True

        if pair_pc_id and pair_apk_id:
            if not await self._is_paired_coherent(pair_pc_id, pair_apk_id):
                await self.send_json(
                    ctx,
                    {
                        "type": "error",
                        "code": "unauthorized_routing",
                        "message": "Devices are not paired.",
                    },
                )
                return True

        if target_ctx is None:
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": "target_offline",
                    "message": "Target endpoint is offline.",
                },
            )
            return True

        # Forward encrypted payload unchanged
        await self.send_json(
            target_ctx,
            {
                "type": "encrypted_message",
                "sender_id": ctx.device_id,
                "payload": msg.payload,
            },
        )
        return True

    async def _on_heartbeat(self, ctx: ConnectionContext, data: dict[str, Any]) -> bool:
        try:
            _validate_model(HeartbeatMessage, data)
        except ValidationError as exc:
            await self.send_json(
                ctx, {"type": "error", "code": "invalid_schema", "message": str(exc)}
            )
            return True

        await self.send_json(
            ctx,
            {
                "type": "heartbeat",
                "server_time": int(self.now()),
            },
        )
        return True

    async def _on_disconnect_msg(self, ctx: ConnectionContext, data: dict[str, Any]) -> bool:
        try:
            msg = _validate_model(DisconnectMessage, data)
        except ValidationError as exc:
            await self.send_json(
                ctx, {"type": "error", "code": "invalid_schema", "message": str(exc)}
            )
            return True

        if not ctx.device_id:
            return False

        # If target_id is specified, tear down only the active session while keeping WS open
        if msg.target_id:
            other_ctx: ConnectionContext | None = None
            pc_id_to_update: str | None = None
            async with self._lock:
                if ctx.device_type == "apk":
                    if self.active_sessions.get(msg.target_id) == ctx.device_id:
                        self.active_sessions.pop(msg.target_id, None)
                        other_ctx = self.pcs.get(msg.target_id)
                        pc_id_to_update = msg.target_id
                    if self.pending_connects.get(msg.target_id) == ctx.device_id:
                        self.pending_connects.pop(msg.target_id, None)
                elif ctx.device_type == "pc":
                    if self.active_sessions.get(ctx.device_id) == msg.target_id:
                        self.active_sessions.pop(ctx.device_id, None)
                        other_ctx = self.apks.get(msg.target_id)
                        pc_id_to_update = ctx.device_id
                    if self.pending_connects.get(ctx.device_id) == msg.target_id:
                        self.pending_connects.pop(ctx.device_id, None)

            if other_ctx is not None:
                await self.send_json(
                    other_ctx,
                    {
                        "type": "disconnect",
                        "device_id": ctx.device_id,
                        "reason": msg.reason,
                    },
                )
            if pc_id_to_update:
                await self.notify_paired_apks_of_pc(
                    pc_id_to_update, event_reason="session_ended"
                )
            return True

        # Otherwise close the device connection cleanly
        return False

    async def _on_revoke_device(self, ctx: ConnectionContext, data: dict[str, Any]) -> bool:
        try:
            msg = _validate_model(RevokeDeviceMessage, data)
        except ValidationError as exc:
            await self.send_json(
                ctx, {"type": "error", "code": "invalid_schema", "message": str(exc)}
            )
            return True

        if not ctx.device_id:
            return False

        target_id = msg.device_id
        # Authorization: a device may revoke itself, or a PC may revoke an APK paired with it.
        if target_id != ctx.device_id:
            if not (
                ctx.device_type == "pc"
                and await asyncio.to_thread(self.storage.is_paired, ctx.device_id, target_id)
            ):
                await self.send_json(
                    ctx,
                    {
                        "type": "error",
                        "code": "forbidden",
                        "message": "Not authorized to revoke this device.",
                    },
                )
                return True

        # Capture paired peers before deleting pairings during revocation
        paired_apks = (
            await asyncio.to_thread(self.storage.list_paired_apks_for_pc, target_id)
            if target_id == ctx.device_id and ctx.device_type == "pc"
            else []
        )

        await asyncio.to_thread(self.storage.revoke_device, target_id, int(self.now()))

        target_ctx: ConnectionContext | None = None
        async with self._lock:
            target_ctx = self.pcs.get(target_id) or self.apks.get(target_id)

        await self.send_json(
            ctx,
            {
                "type": "revoke_device",
                "status": "revoked",
                "device_id": target_id,
            },
        )

        for apk_rec in paired_apks:
            apk_ctx = self.apks.get(apk_rec.device_id)
            if apk_ctx is not None:
                await self.send_json(
                    apk_ctx,
                    {
                        "type": "revoke_device",
                        "status": "revoked",
                        "device_id": target_id,
                    },
                )
                await self.send_device_list_to_apk(apk_ctx)

        if target_ctx is not None:
            if target_ctx is not ctx:
                await self.send_json(
                    target_ctx,
                    {
                        "type": "revoke_device",
                        "status": "revoked",
                        "device_id": target_id,
                    },
                )
            await asyncio.sleep(0.05)
            try:
                await target_ctx.websocket.close(code=4003, reason="device_revoked")
            except Exception:
                pass
            await self.handle_disconnect(target_ctx, reason="device_revoked")

        if target_id == ctx.device_id:
            return False
        return True

    async def _on_unpair_device(self, ctx: ConnectionContext, data: dict[str, Any]) -> bool:
        try:
            msg = _validate_model(UnpairDeviceMessage, data)
        except ValidationError as exc:
            await self.send_json(
                ctx, {"type": "error", "code": "invalid_schema", "message": str(exc)}
            )
            return True

        if not ctx.device_id:
            return False

        if ctx.device_type == "apk":
            apk_id = ctx.device_id
            pc_id = msg.pc_id
        else:
            pc_id = ctx.device_id
            apk_id = msg.apk_id

        if not pc_id or not apk_id:
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": "invalid_schema",
                    "message": "Peer device ID is required to unpair.",
                },
            )
            return True

        removed = await asyncio.to_thread(self.storage.delete_pairing, pc_id, apk_id)
        if not removed:
            await self.send_json(
                ctx,
                {
                    "type": "error",
                    "code": "pairing_not_found",
                    "message": "No pairing exists between those devices.",
                },
            )
            return True

        async with self._lock:
            if self.active_sessions.get(pc_id) == apk_id:
                self.active_sessions.pop(pc_id, None)
            if self.pending_connects.get(pc_id) == apk_id:
                self.pending_connects.pop(pc_id, None)
            pc_ctx = self.pcs.get(pc_id)
            apk_ctx = self.apks.get(apk_id)

        unpair_event = {
            "type": "unpair_device",
            "status": "unpaired",
            "pc_id": pc_id,
            "apk_id": apk_id,
        }
        if pc_ctx is not None:
            await self.send_json(pc_ctx, unpair_event)
        if apk_ctx is not None:
            await self.send_json(apk_ctx, unpair_event)
            await self.send_device_list_to_apk(apk_ctx)

        await self.notify_paired_apks_of_pc(pc_id, event_reason="unpaired")
        return True


# ---------------------------------------------------------------------------
# FastAPI Application Factory
# ---------------------------------------------------------------------------


def create_app(config: RelayConfig | None = None) -> FastAPI:
    cfg = config or RelayConfig.from_env()
    cfg.validate_security()
    storage = SQLiteStorage(cfg.database_path)
    storage.init()
    manager = RelayManager(cfg, storage)

    app = FastAPI(
        title="NEXUS Relay Server",
        version="1.0.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @app.on_event("startup")
    async def _on_startup() -> None:
        cfg.validate_security()
        storage.init()
        await manager.start_watchdog()
        logger.info("NEXUS Relay started (env=%s)", cfg.render_env)

    @app.on_event("shutdown")
    async def _on_shutdown() -> None:
        await manager.stop_watchdog()
        storage.close()
        logger.info("NEXUS Relay stopped")
    app.state.config = cfg
    app.state.storage = storage
    app.state.manager = manager

    @app.get("/health")
    async def health() -> JSONResponse:
        return JSONResponse(
            status_code=200,
            content={
                "status": "ok",
                "service": "remote-296-relay",
                "env": cfg.render_env,
            },
        )

    @app.websocket("/ws")
    async def websocket_endpoint(websocket: WebSocket) -> None:
        accepted, reason, reject_code = await manager.can_accept_connection(websocket)
        if not accepted:
            logger.warning(
                "Rejected WebSocket handshake before accept: reason=%s code=%s",
                reason,
                reject_code,
            )
            try:
                await websocket.close(code=1008, reason=reason)
            except Exception:
                pass
            return
        ctx = await manager.handle_connect(websocket)
        disconnect_reason = "client_disconnected"
        try:
            while True:
                raw_text = await websocket.receive_text()
                keep_open = await manager.handle_raw_message(ctx, raw_text)
                if not keep_open:
                    disconnect_reason = "closed_by_server"
                    await asyncio.sleep(0.05)
                    try:
                        await websocket.close(code=1008, reason="policy_or_disconnect")
                    except Exception:
                        pass
                    break
        except WebSocketDisconnect:
            disconnect_reason = "websocket_disconnected"
        except Exception as exc:
            logger.exception("WebSocket error for device=%s: %s", ctx.device_id, exc)
            disconnect_reason = "internal_error"
        finally:
            await manager.handle_disconnect(ctx, reason=disconnect_reason)

    return app


app = create_app()

if __name__ == "__main__":
    import uvicorn

    cfg = RelayConfig.from_env()
    cfg.validate_security()
    uvicorn.run(
        "server:app",
        host=cfg.host,
        port=cfg.port,
        ws_max_size=cfg.max_message_bytes,
        ws_ping_interval=float(cfg.heartbeat_interval),
        ws_ping_timeout=float(max(cfg.heartbeat_timeout, 30)),
        log_level="info",
    )
