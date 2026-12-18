"""Layers 4, 5, and 8: Ephemeral X25519 Key Exchange, HKDF-SHA256, AES-256-GCM, and Optional Outer Envelope."""

from __future__ import annotations

import base64
import hashlib
import json
import struct
import threading
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class CryptoChannelError(PermissionError):
    """Raised when key exchange, decryption, AAD, sequence, or direction validation fails."""


BINARY_MAGIC = b"R296"
BINARY_VERSION = 0x02
MAX_BINARY_HEADER_BYTES = 16384
MAX_BINARY_PAYLOAD_BYTES = 2 * 1024 * 1024  # 2 MB


def _build_nonce(epoch: int, direction_byte: int, seq: int) -> bytes:
    """Construct a unique 96-bit (12-byte) nonce: 3-byte epoch + 1-byte dir + 8-byte seq."""
    return _pack_nonce_96(epoch, direction_byte, seq)


def _pack_nonce_96(epoch: int, direction_byte: int, seq: int) -> bytes:
    if epoch < 0 or epoch >= 2**24:
        raise CryptoChannelError("Epoch out of 24-bit range.")
    if seq < 0 or seq >= 2**64:
        raise CryptoChannelError("Sequence number out of 64-bit range.")
    epoch_bytes = epoch.to_bytes(3, "big")
    dir_byte = bytes([direction_byte & 0xFF])
    seq_bytes = seq.to_bytes(8, "big")
    return epoch_bytes + dir_byte + seq_bytes  # Exact 12 bytes (96 bits)


@dataclass
class DirectionalKeys:
    c2p_key: bytes
    p2c_key: bytes
    outer_c2p_key: bytes | None
    outer_p2c_key: bytes | None


class SessionCryptoChannel:
    """In-memory authenticated encryption channel for a single REMOTE296 session.

    Keys are never persisted to disk or SQLite and are destroyed on disconnect.
    """

    def __init__(
        self,
        session_id: str,
        pc_device_id: str,
        client_device_id: str,
        shared_secret: bytes,
        salt: bytes,
        transcript_hash: bytes,
        local_role: str = "pc",
        outer_enabled: bool = False,
        protocol_version: str = "2.0",
    ) -> None:
        if local_role not in ("pc", "client"):
            raise ValueError("local_role must be 'pc' or 'client'.")
        self.session_id = session_id
        self.pc_device_id = pc_device_id
        self.client_device_id = client_device_id
        self.local_role = local_role
        self.outer_enabled = outer_enabled
        self.protocol_version = protocol_version
        self._salt = salt
        self._transcript_hash = transcript_hash
        self._lock = threading.RLock()
        self._destroyed = False
        self._epoch = 1

        self._send_seq = 0
        self._recv_seq = 0
        self._outer_send_seq = 0
        self._outer_recv_seq = 0

        self._keys = self._derive_keys(shared_secret, self._epoch)

    def _derive_keys(self, ikm: bytes, epoch: int) -> DirectionalKeys:
        context_prefix = (
            f"REMOTE296|{self.protocol_version}|{self.session_id}|"
            f"{self.pc_device_id}|{self.client_device_id}|epoch={epoch}|"
        ).encode("utf-8") + self._transcript_hash

        c2p = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=self._salt,
            info=context_prefix + b"|c2p",
        ).derive(ikm)

        p2c = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=self._salt,
            info=context_prefix + b"|p2c",
        ).derive(ikm)

        outer_c2p: bytes | None = None
        outer_p2c: bytes | None = None
        if self.outer_enabled:
            outer_c2p = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=self._salt,
                info=b"OUTER-ENVELOPE|" + context_prefix + b"|outer_c2p",
            ).derive(ikm)
            outer_p2c = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=self._salt,
                info=b"OUTER-ENVELOPE|" + context_prefix + b"|outer_p2c",
            ).derive(ikm)

        return DirectionalKeys(c2p_key=c2p, p2c_key=p2c, outer_c2p_key=outer_c2p, outer_p2c_key=outer_p2c)

    @property
    def is_destroyed(self) -> bool:
        with self._lock:
            return self._destroyed

    def rekey(self, new_shared_secret: bytes) -> int:
        """Advance epoch, derive fresh directional keys, and reset per-key sequence counters."""
        with self._lock:
            if self._destroyed:
                raise CryptoChannelError("Cannot rekey a destroyed session channel.")
            self._epoch += 1
            self._send_seq = 0
            self._recv_seq = 0
            self._outer_send_seq = 0
            self._outer_recv_seq = 0
            self._keys = self._derive_keys(new_shared_secret, self._epoch)
            return self._epoch

    def destroy(self) -> None:
        """Destroy in-memory session keys immediately on disconnect or expiry."""
        with self._lock:
            self._destroyed = True
            self._keys = DirectionalKeys(b"", b"", None, None)
            self._salt = b""
            self._transcript_hash = b""

    def _expected_send_dir(self) -> str:
        return "p2c" if self.local_role == "pc" else "c2p"

    def _expected_recv_dir(self) -> str:
        return "c2p" if self.local_role == "pc" else "p2c"

    def encrypt_message(self, plaintext_obj: dict[str, Any]) -> dict[str, Any]:
        """Encrypt an application payload with AES-256-GCM (and optional outer envelope)."""
        with self._lock:
            if self._destroyed:
                raise CryptoChannelError("Session keys have been destroyed.")

            direction = self._expected_send_dir()
            dir_byte = 1 if direction == "c2p" else 2
            self._send_seq += 1
            seq = self._send_seq
            epoch = self._epoch

            key = self._keys.c2p_key if direction == "c2p" else self._keys.p2c_key
            nonce = _pack_nonce_96(epoch, dir_byte, seq)
            aad = f"REMOTE296|{self.protocol_version}|{self.session_id}|{direction}|{epoch}|{seq}".encode("utf-8")
            pt = json.dumps(plaintext_obj, separators=(",", ":")).encode("utf-8")
            ct = AESGCM(key).encrypt(nonce, pt, aad)

            inner_env = {
                "protocol": "REMOTE296",
                "version": self.protocol_version,
                "session_id": self.session_id,
                "direction": direction,
                "epoch": epoch,
                "seq": seq,
                "nonce_b64": base64.b64encode(nonce).decode("ascii"),
                "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
            }

            if not self.outer_enabled:
                return inner_env

            outer_key = self._keys.outer_c2p_key if direction == "c2p" else self._keys.outer_p2c_key
            assert outer_key is not None
            self._outer_send_seq += 1
            o_seq = self._outer_send_seq
            o_nonce = _pack_nonce_96(epoch, dir_byte | 0x80, o_seq)
            o_aad = f"REMOTE296-OUTER|{self.protocol_version}|{self.session_id}|{direction}|{epoch}|{o_seq}".encode(
                "utf-8"
            )
            o_pt = json.dumps(inner_env, separators=(",", ":")).encode("utf-8")
            o_ct = AESGCM(outer_key).encrypt(o_nonce, o_pt, o_aad)
            return {
                "protocol": "REMOTE296",
                "version": self.protocol_version,
                "outer": True,
                "session_id": self.session_id,
                "direction": direction,
                "epoch": epoch,
                "outer_seq": o_seq,
                "nonce_b64": base64.b64encode(o_nonce).decode("ascii"),
                "ciphertext_b64": base64.b64encode(o_ct).decode("ascii"),
            }

    def decrypt_message(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Authenticate and decrypt an incoming encrypted message (outer first if enabled)."""
        with self._lock:
            if self._destroyed:
                raise CryptoChannelError("Session keys have been destroyed.")
            if not isinstance(envelope, dict):
                raise CryptoChannelError("Encrypted envelope must be a JSON object.")

            inner = envelope
            if self.outer_enabled:
                if not envelope.get("outer"):
                    raise CryptoChannelError("Outer encryption is enabled; plaintext outer envelope rejected.")
                inner = self._decrypt_outer(envelope)
            elif envelope.get("outer"):
                raise CryptoChannelError("Unexpected outer envelope when outer encryption is disabled.")

            return self._decrypt_inner(inner)

    def _decrypt_outer(self, envelope: dict[str, Any]) -> dict[str, Any]:
        expected_dir = self._expected_recv_dir()
        if envelope.get("session_id") != self.session_id:
            raise CryptoChannelError("Outer envelope session_id mismatch.")
        if envelope.get("direction") != expected_dir:
            raise CryptoChannelError("Outer envelope direction mismatch.")
        epoch = envelope.get("epoch")
        o_seq = envelope.get("outer_seq")
        if epoch != self._epoch:
            raise CryptoChannelError("Outer envelope epoch mismatch.")
        if not isinstance(o_seq, int) or isinstance(o_seq, bool) or o_seq <= self._outer_recv_seq:
            raise CryptoChannelError("Duplicate, replayed, or out-of-order outer sequence number.")

        dir_byte = (1 if expected_dir == "c2p" else 2) | 0x80
        expected_nonce = _pack_nonce_96(epoch, dir_byte, o_seq)
        try:
            nonce = base64.b64decode(envelope["nonce_b64"])
            ct = base64.b64decode(envelope["ciphertext_b64"])
        except Exception as exc:
            raise CryptoChannelError("Malformed outer base64 fields.") from exc
        if nonce != expected_nonce:
            raise CryptoChannelError("Outer nonce mismatch.")

        outer_key = self._keys.outer_c2p_key if expected_dir == "c2p" else self._keys.outer_p2c_key
        assert outer_key is not None
        o_aad = f"REMOTE296-OUTER|{self.protocol_version}|{self.session_id}|{expected_dir}|{epoch}|{o_seq}".encode(
            "utf-8"
        )
        try:
            pt = AESGCM(outer_key).decrypt(nonce, ct, o_aad)
        except InvalidTag as exc:
            raise CryptoChannelError("Outer authentication tag verification failed.") from exc

        self._outer_recv_seq = o_seq
        return json.loads(pt.decode("utf-8"))

    def _decrypt_inner(self, envelope: dict[str, Any]) -> dict[str, Any]:
        expected_dir = self._expected_recv_dir()
        if envelope.get("protocol") != "REMOTE296" or envelope.get("version") != self.protocol_version:
            raise CryptoChannelError("Inner envelope protocol/version mismatch.")
        if envelope.get("session_id") != self.session_id:
            raise CryptoChannelError("Inner envelope session_id mismatch.")
        if envelope.get("direction") != expected_dir:
            raise CryptoChannelError("Inner envelope direction mismatch.")
        epoch = envelope.get("epoch")
        seq = envelope.get("seq")
        if epoch != self._epoch:
            raise CryptoChannelError("Inner envelope epoch mismatch.")
        if not isinstance(seq, int) or isinstance(seq, bool) or seq <= self._recv_seq:
            raise CryptoChannelError("Duplicate, replayed, or out-of-order sequence number.")

        dir_byte = 1 if expected_dir == "c2p" else 2
        expected_nonce = _pack_nonce_96(epoch, dir_byte, seq)
        try:
            nonce = base64.b64decode(envelope["nonce_b64"])
            ct = base64.b64decode(envelope["ciphertext_b64"])
        except Exception as exc:
            raise CryptoChannelError("Malformed inner base64 fields.") from exc
        if nonce != expected_nonce:
            raise CryptoChannelError("Inner nonce mismatch.")

        key = self._keys.c2p_key if expected_dir == "c2p" else self._keys.p2c_key
        aad = f"REMOTE296|{self.protocol_version}|{self.session_id}|{expected_dir}|{epoch}|{seq}".encode("utf-8")
        try:
            pt = AESGCM(key).decrypt(nonce, ct, aad)
        except InvalidTag as exc:
            raise CryptoChannelError("Application AES-GCM authentication tag verification failed.") from exc

        self._recv_seq = seq
        return json.loads(pt.decode("utf-8"))

    # ------------------------------------------------------------------
    # Encrypted Binary Framing (Phase 6)
    # ------------------------------------------------------------------
    def encrypt_binary_frame(
        self,
        frame_type: str,
        metadata: dict[str, Any],
        raw_bytes: bytes,
    ) -> bytes:
        """Encrypt a binary payload (screenshot or file chunk) with AES-256-GCM."""
        if not isinstance(raw_bytes, (bytes, bytearray)):
            raise CryptoChannelError("raw_bytes must be bytes.")
        if len(raw_bytes) > MAX_BINARY_PAYLOAD_BYTES:
            raise CryptoChannelError(f"Binary payload exceeds {MAX_BINARY_PAYLOAD_BYTES} bytes.")

        with self._lock:
            if self._destroyed:
                raise CryptoChannelError("Session keys have been destroyed.")

            direction = self._expected_send_dir()
            dir_byte = 1 if direction == "c2p" else 2
            self._send_seq += 1
            seq = self._send_seq
            epoch = self._epoch

            header_obj = {"frame_type": frame_type, "session_id": self.session_id, **metadata}
            header_bytes = json.dumps(header_obj, separators=(",", ":")).encode("utf-8")
            if len(header_bytes) > MAX_BINARY_HEADER_BYTES:
                raise CryptoChannelError("Binary frame header exceeds maximum size.")

            key = self._keys.c2p_key if direction == "c2p" else self._keys.p2c_key
            nonce = _pack_nonce_96(epoch, dir_byte, seq)
            aad = (
                f"REMOTE296-BIN|{self.protocol_version}|{self.session_id}|{direction}|{epoch}|{seq}|".encode("utf-8")
                + header_bytes
            )
            ct = AESGCM(key).encrypt(nonce, bytes(raw_bytes), aad)
            inner_frame = (
                BINARY_MAGIC
                + bytes([BINARY_VERSION, 0x01, dir_byte])
                + epoch.to_bytes(3, "big")
                + seq.to_bytes(8, "big")
                + len(header_bytes).to_bytes(4, "big")
                + header_bytes
                + ct
            )

            if not self.outer_enabled:
                return inner_frame

            outer_key = self._keys.outer_c2p_key if direction == "c2p" else self._keys.outer_p2c_key
            assert outer_key is not None
            self._outer_send_seq += 1
            o_seq = self._outer_send_seq
            o_dir = dir_byte | 0x80
            o_nonce = _pack_nonce_96(epoch, o_dir, o_seq)
            o_aad = (
                f"REMOTE296-BIN-OUTER|{self.protocol_version}|{self.session_id}|{direction}|{epoch}|{o_seq}".encode(
                    "utf-8"
                )
            )
            o_ct = AESGCM(outer_key).encrypt(o_nonce, inner_frame, o_aad)
            return (
                BINARY_MAGIC
                + bytes([BINARY_VERSION, 0x03, o_dir])
                + epoch.to_bytes(3, "big")
                + o_seq.to_bytes(8, "big")
                + (0).to_bytes(4, "big")
                + o_ct
            )

    def decrypt_binary_frame(self, frame_bytes: bytes) -> tuple[str, dict[str, Any], bytes]:
        """Authenticate and decrypt a binary frame, enforcing sequence, AAD, and direction."""
        if not isinstance(frame_bytes, (bytes, bytearray)):
            raise CryptoChannelError("Binary frame must be bytes.")
        if len(frame_bytes) < 22 or len(frame_bytes) > MAX_BINARY_PAYLOAD_BYTES + MAX_BINARY_HEADER_BYTES + 128:
            raise CryptoChannelError("Binary frame length out of bounds.")
        if frame_bytes[:4] != BINARY_MAGIC or frame_bytes[4] != BINARY_VERSION:
            raise CryptoChannelError("Invalid binary frame magic or version.")

        with self._lock:
            if self._destroyed:
                raise CryptoChannelError("Session keys have been destroyed.")

            flags = frame_bytes[5]
            inner_bytes = bytes(frame_bytes)
            expected_dir = self._expected_recv_dir()
            expected_dir_byte = 1 if expected_dir == "c2p" else 2

            if self.outer_enabled:
                if (flags & 0x02) == 0:
                    raise CryptoChannelError("Outer encryption enabled; un-wrapped binary frame rejected.")
                o_dir = frame_bytes[6]
                if o_dir != (expected_dir_byte | 0x80):
                    raise CryptoChannelError("Outer binary frame direction mismatch.")
                o_epoch = int.from_bytes(frame_bytes[7:10], "big")
                o_seq = int.from_bytes(frame_bytes[10:18], "big")
                if o_epoch != self._epoch:
                    raise CryptoChannelError("Outer binary frame epoch mismatch.")
                if o_seq <= self._outer_recv_seq:
                    raise CryptoChannelError("Duplicate or out-of-order outer binary sequence.")
                o_nonce = _pack_nonce_96(o_epoch, o_dir, o_seq)
                o_aad = (
                    f"REMOTE296-BIN-OUTER|{self.protocol_version}|{self.session_id}|{expected_dir}|{o_epoch}|{o_seq}".encode(
                        "utf-8"
                    )
                )
                outer_key = self._keys.outer_c2p_key if expected_dir == "c2p" else self._keys.outer_p2c_key
                assert outer_key is not None
                try:
                    inner_bytes = AESGCM(outer_key).decrypt(o_nonce, frame_bytes[22:], o_aad)
                except InvalidTag as exc:
                    raise CryptoChannelError("Outer binary frame authentication tag failed.") from exc
                self._outer_recv_seq = o_seq
            elif (flags & 0x02) != 0:
                raise CryptoChannelError("Unexpected outer binary frame when outer encryption is disabled.")

            if len(inner_bytes) < 22 or inner_bytes[:4] != BINARY_MAGIC or inner_bytes[4] != BINARY_VERSION:
                raise CryptoChannelError("Malformed inner binary frame.")
            dir_byte = inner_bytes[6]
            if dir_byte != expected_dir_byte:
                raise CryptoChannelError("Binary frame direction mismatch.")
            epoch = int.from_bytes(inner_bytes[7:10], "big")
            seq = int.from_bytes(inner_bytes[10:18], "big")
            hdr_len = int.from_bytes(inner_bytes[18:22], "big")
            if epoch != self._epoch:
                raise CryptoChannelError("Binary frame epoch mismatch.")
            if seq <= self._recv_seq:
                raise CryptoChannelError("Duplicate, replayed, or out-of-order binary sequence.")
            if hdr_len > MAX_BINARY_HEADER_BYTES or 22 + hdr_len >= len(inner_bytes):
                raise CryptoChannelError("Malformed binary frame header length.")

            header_bytes = inner_bytes[22 : 22 + hdr_len]
            ct = inner_bytes[22 + hdr_len :]
            try:
                header_obj = json.loads(header_bytes.decode("utf-8"))
            except Exception as exc:
                raise CryptoChannelError("Invalid binary frame JSON header.") from exc
            if header_obj.get("session_id") != self.session_id:
                raise CryptoChannelError("Binary frame session_id mismatch.")

            key = self._keys.c2p_key if expected_dir == "c2p" else self._keys.p2c_key
            nonce = _pack_nonce_96(epoch, dir_byte, seq)
            aad = (
                f"REMOTE296-BIN|{self.protocol_version}|{self.session_id}|{expected_dir}|{epoch}|{seq}|".encode(
                    "utf-8"
                )
                + header_bytes
            )
            try:
                raw_pt = AESGCM(key).decrypt(nonce, ct, aad)
            except InvalidTag as exc:
                raise CryptoChannelError("Binary frame AES-GCM authentication tag failed.") from exc

            self._recv_seq = seq
            frame_type = str(header_obj.pop("frame_type", "unknown"))
            return frame_type, header_obj, raw_pt


def generate_ephemeral_x25519() -> tuple[x25519.X25519PrivateKey, str]:
    """Generate an ephemeral X25519 private key and base64-encoded raw public key."""
    priv = x25519.X25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv, base64.b64encode(pub_bytes).decode("ascii")


def derive_x25519_shared_secret(
    priv_key: x25519.X25519PrivateKey,
    peer_pub_b64: str,
) -> bytes:
    """Compute X25519 shared secret from ephemeral private key and peer public key."""
    try:
        peer_bytes = base64.b64decode(peer_pub_b64)
        peer_pub = x25519.X25519PublicKey.from_public_bytes(peer_bytes)
        return priv_key.exchange(peer_pub)
    except Exception as exc:
        raise CryptoChannelError(f"Invalid peer X25519 public key: {exc}") from exc


def compute_handshake_transcript_hash(
    session_id: str,
    pc_device_id: str,
    client_device_id: str,
    pc_x25519_pub_b64: str,
    client_x25519_pub_b64: str,
    server_nonce: str,
    client_nonce: str,
    protocol_version: str = "2.0",
) -> bytes:
    """Compute SHA-256 transcript hash binding identities, nonces, ephemeral keys, and version."""
    transcript = "|".join(
        [
            "REMOTE296",
            protocol_version,
            session_id,
            pc_device_id,
            client_device_id,
            pc_x25519_pub_b64,
            client_x25519_pub_b64,
            server_nonce,
            client_nonce,
        ]
    ).encode("utf-8")
    return hashlib.sha256(transcript).digest()
