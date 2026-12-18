"""Layer 3: Configurable Rotating One-Time Credential System (Dynamic 3-Digit & Legacy Sequential).

Reads credentials from the configured ROTATING_PASSWORD_FILE (e.g. pass.txt),
hashes them in memory, and persists rotation state atomically in a DPAPI-protected,
HMAC-SHA256-integrity-checked state file (`storage/secrets/rotating_state.dpapi`).

Dynamic 3-Digit Rotation Policy (default):
- Reads 3-digit `ROTATION_PATTERN` from `.env` / environment (e.g. `123` or `169`, default `123`).
- Uses 1-based positions `1..N` across `N` valid entries in `pass.txt`.
- Initial position = `d1` (wrapped cleanly if N < d1).
- Subsequent relative jumps repeat in order: `+d2, +d3, +d1, ...`
- Advancement formula: `next_position = ((current_position - 1 + jump_offset) % N) + 1`.
- Only successful verification advances rotation; failed/cancelled/timeout attempts never advance.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
from pathlib import Path
from typing import Any

from core.audit import AuditLogger
from core.auth_cooldown import AuthCooldownError, PersistentAuthCooldown
from core.dpapi import dpapi_protect, dpapi_unprotect


DEFAULT_ROTATION_PATTERN = "123"
ROTATION_STATE_VERSION = 2


def parse_rotation_pattern(pattern: str | None = None) -> tuple[int, tuple[int, int, int]]:
    """Parse a 3-digit (1-9) rotation pattern into (initial_position_1based, (jump1, jump2, jump3))."""
    raw = (pattern if pattern is not None else os.environ.get("ROTATION_PATTERN", DEFAULT_ROTATION_PATTERN)).strip()
    digits = [int(ch) for ch in raw if ch.isdigit() and ch != "0"]
    if len(digits) != 3:
        digits = [int(ch) for ch in DEFAULT_ROTATION_PATTERN]
    d1, d2, d3 = digits[0], digits[1], digits[2]
    return d1, (d2, d3, d1)


INITIAL_POSITION_1BASED, JUMP_OFFSETS = parse_rotation_pattern(DEFAULT_ROTATION_PATTERN)


class RotatingCredentialError(PermissionError):
    """Raised when rotating credential file or state is missing, invalid, exhausted, or tampered."""


class RotatingCredentialManager:
    """Manages rotating credentials with DPAPI + HMAC atomic state persistence."""

    def __init__(
        self,
        credential_file: Path | None,
        state_dir: Path,
        audit: AuditLogger,
        mode: str = "enabled",
        policy: str = "dynamic_rotation",
        wrap_around: bool = False,
        cooldown: PersistentAuthCooldown | None = None,
        pattern: str | None = None,
    ) -> None:
        self._credential_file = Path(credential_file) if credential_file else None
        self._state_dir = Path(state_dir)
        self._state_dir.mkdir(parents=True, exist_ok=True)
        self._state_file = self._state_dir / "rotating_state.dpapi"
        self._integrity_key_file = self._state_dir / "rotating_hmac.dpapi"
        self._audit = audit
        self._mode = mode
        if policy not in ("dynamic_rotation", "dynamic_296", "sequential"):
            raise ValueError(f"Unsupported rotation policy: {policy!r}")
        self._policy = policy
        self._pattern = pattern
        self._wrap_around = bool(wrap_around)
        self._cooldown = cooldown
        self._lock = threading.RLock()
        self._integrity_key = self._load_or_create_integrity_key()

    @property
    def is_enabled(self) -> bool:
        return self._mode == "enabled"

    @property
    def policy(self) -> str:
        return self._policy

    @staticmethod
    def compute_initial_position(total_entries: int, pattern: str | None = None) -> int:
        if total_entries <= 0:
            raise RotatingCredentialError("Credential count must be positive.")
        init_pos, _ = parse_rotation_pattern(pattern)
        return ((init_pos - 1) % total_entries) + 1

    @staticmethod
    def compute_next_296_state(
        current_position: int,
        jump_index: int,
        total_entries: int,
        pattern: str | None = None,
    ) -> tuple[int, int]:
        """Compute (next_1based_position, next_jump_index) for repeating 3-digit pattern jumps."""
        if total_entries <= 0:
            raise RotatingCredentialError("Credential count must be positive.")
        _, offsets = parse_rotation_pattern(pattern)
        offset = offsets[jump_index % len(offsets)]
        next_pos = ((current_position - 1 + offset) % total_entries) + 1
        next_jump_idx = (jump_index + 1) % len(offsets)
        return next_pos, next_jump_idx

    def _load_or_create_integrity_key(self) -> bytes:
        if self._integrity_key_file.exists():
            raw = self._integrity_key_file.read_bytes()
            return dpapi_unprotect(raw)
        key = secrets.token_bytes(32)
        self._integrity_key_file.write_bytes(dpapi_protect(key))
        return key

    def _sign_state(self, state: dict[str, Any]) -> str:
        _, _ = parse_rotation_pattern(self._pattern)
        payload: dict[str, Any] = {
            "state_version": int(state.get("state_version", ROTATION_STATE_VERSION)),
            "policy": str(state.get("policy", self._policy)),
            "current_position": int(state.get("current_position", 1)),
            "jump_index": int(state.get("jump_index", 0)),
            "counter": int(state.get("counter", 0)),
            "round": int(state.get("round", 0)),
            "total_entries": int(state.get("total_entries", 0)),
            "file_sha256": str(state["file_sha256"]),
            "consumed_digests": list(state.get("consumed_digests", [])),
            "used_transcripts": list(state.get("used_transcripts", [])),
        }
        if "pattern" in state and state["pattern"] is not None:
            payload["pattern"] = str(state["pattern"])
        canonical = json.dumps(payload, sort_keys=True).encode("utf-8")
        return hmac.new(self._integrity_key, canonical, hashlib.sha256).hexdigest()

    def _active_pattern_str(self) -> str:
        init_d1, offsets = parse_rotation_pattern(self._pattern)
        return f"{init_d1}{offsets[0]}{offsets[1]}"

    def _initial_state(self, total_entries: int, file_sha256: str) -> dict[str, Any]:
        init_pos = (
            self.compute_initial_position(total_entries, pattern=self._pattern)
            if self._policy in ("dynamic_rotation", "dynamic_296")
            else 1
        )
        _, offsets = parse_rotation_pattern(self._pattern)
        return {
            "state_version": ROTATION_STATE_VERSION,
            "policy": self._policy,
            "pattern": self._active_pattern_str(),
            "current_position": init_pos,
            "jump_index": 0,
            "next_jump_offset": offsets[0],
            "counter": 0,
            "round": 0,
            "total_entries": total_entries,
            "file_sha256": file_sha256,
            "consumed_digests": [],
            "used_transcripts": [],
        }

    def _load_state(self, total_entries: int, expected_file_sha256: str) -> dict[str, Any]:
        if not self._state_file.exists():
            return self._initial_state(total_entries, expected_file_sha256)
        try:
            raw = dpapi_unprotect(self._state_file.read_bytes())
            data = json.loads(raw.decode("utf-8"))
            tag = data.get("hmac", "")
            expected_tag = self._sign_state(data)
            if not hmac.compare_digest(tag, expected_tag):
                raise RotatingCredentialError("Rotating credential state integrity check failed (possible tampering).")
            if int(data.get("state_version", 0)) != ROTATION_STATE_VERSION:
                raise RotatingCredentialError("Incompatible rotating state version; reinitialization required.")
            if str(data.get("policy", self._policy)) != self._policy:
                raise RotatingCredentialError(
                    "Rotation policy changed; explicit resynchronization required."
                )
            data.setdefault("round", 0)
            data.setdefault("consumed_digests", [])
            data.setdefault("used_transcripts", [])

            active_pattern = self._active_pattern_str()
            prev_pattern = data.get("pattern")
            if (
                self._policy in ("dynamic_rotation", "dynamic_296")
                and prev_pattern is not None
                and str(prev_pattern) != active_pattern
            ):
                _, offsets = parse_rotation_pattern(self._pattern)
                init_pos = self.compute_initial_position(total_entries, pattern=self._pattern)
                data["pattern"] = active_pattern
                data["current_position"] = init_pos
                data["jump_index"] = 0
                data["next_jump_offset"] = offsets[0]
                data["counter"] = 0
                data["round"] = 0
                data["total_entries"] = total_entries
                data["file_sha256"] = expected_file_sha256
                data["consumed_digests"] = []
                self._save_state(data)
                self._audit.record(
                    "auth.rotating.pattern_resynced",
                    "ok",
                    {"initial_position": init_pos, "total_entries": total_entries},
                )
                return data
            if prev_pattern is None:
                data["pattern"] = active_pattern

            prev_sha = str(data.get("file_sha256", ""))
            prev_total = int(data.get("total_entries", 0))
            if prev_sha != expected_file_sha256 or prev_total != total_entries:
                _, offsets = parse_rotation_pattern(self._pattern)
                prev_pos = int(data.get("current_position", 1))
                jump_idx = int(data.get("jump_index", 0)) % len(offsets)
                wrapped_pos = ((prev_pos - 1) % total_entries) + 1
                data["current_position"] = wrapped_pos
                data["jump_index"] = jump_idx
                data["next_jump_offset"] = offsets[jump_idx]
                data["total_entries"] = total_entries
                data["file_sha256"] = expected_file_sha256
                if int(data.get("counter", 0)) >= total_entries:
                    data["counter"] = int(data["counter"]) % total_entries
                data["consumed_digests"] = []
                self._save_state(data)
                self._audit.record(
                    "auth.rotating.file_resynced",
                    "ok",
                    {
                        "previous_position": prev_pos,
                        "wrapped_position": wrapped_pos,
                        "total_entries": total_entries,
                    },
                )
            return data
        except RotatingCredentialError:
            raise
        except Exception as exc:
            raise RotatingCredentialError(f"Corrupted rotating credential state: {exc}") from exc

    def _save_state(self, state: dict[str, Any]) -> None:
        _, offsets = parse_rotation_pattern(self._pattern)
        jump_idx = int(state.get("jump_index", 0)) % len(offsets)
        payload = {
            "state_version": int(state.get("state_version", ROTATION_STATE_VERSION)),
            "policy": str(state.get("policy", self._policy)),
            "pattern": str(state.get("pattern") or self._active_pattern_str()),
            "current_position": int(state.get("current_position", 1)),
            "jump_index": jump_idx,
            "next_jump_offset": offsets[jump_idx],
            "counter": int(state.get("counter", 0)),
            "round": int(state.get("round", 0)),
            "total_entries": int(state.get("total_entries", 0)),
            "file_sha256": str(state["file_sha256"]),
            "consumed_digests": list(state.get("consumed_digests", [])),
            "used_transcripts": list(state.get("used_transcripts", []))[-256:],
        }
        payload["hmac"] = self._sign_state(payload)
        protected = dpapi_protect(json.dumps(payload).encode("utf-8"))
        tmp = self._state_file.with_suffix(".tmp")
        tmp.write_bytes(protected)
        os.replace(tmp, self._state_file)

    def _load_credential_digests(self) -> tuple[list[str], str]:
        if self._credential_file is None or not str(self._credential_file).strip():
            raise RotatingCredentialError("ROTATING_PASSWORD_FILE is not configured.")
        if not self._credential_file.exists() or not self._credential_file.is_file():
            raise RotatingCredentialError("Configured ROTATING_PASSWORD_FILE does not exist.")

        raw_bytes = self._credential_file.read_bytes()
        file_sha = hashlib.sha256(raw_bytes).hexdigest()
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise RotatingCredentialError("ROTATING_PASSWORD_FILE is not valid UTF-8.") from exc

        digests: list[str] = []
        for idx, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if len(stripped) < 8:
                raise RotatingCredentialError(f"Malformed credential entry at line {idx} (minimum length 8).")
            digests.append(hashlib.sha256(stripped.encode("utf-8")).hexdigest())

        if not digests:
            raise RotatingCredentialError("ROTATING_PASSWORD_FILE contains no valid credentials.")
        return digests, file_sha

    def get_state_summary(self) -> dict[str, Any]:
        """Return non-secret rotation metadata (never exposes passwords or hashes)."""
        with self._lock:
            digests, file_sha = self._load_credential_digests()
            state = self._load_state(len(digests), file_sha)
            _, offsets = parse_rotation_pattern(self._pattern)
            jump_idx = int(state["jump_index"]) % len(offsets)
            return {
                "state_version": int(state["state_version"]),
                "policy": state["policy"],
                "current_position": int(state["current_position"]),
                "jump_index": jump_idx,
                "next_jump_offset": offsets[jump_idx],
                "total_entries": len(digests),
                "round": int(state["round"]),
                "file_sha256_prefix": file_sha[:12],
            }

    @staticmethod
    def compute_proof(
        credential: str,
        device_id: str,
        session_id: str,
        challenge_nonce: str,
        protocol_version: str = "2.0",
    ) -> str:
        """Compute transcript-bound HMAC-SHA256 proof from a one-time credential."""
        cred_key = hashlib.sha256(credential.strip().encode("utf-8")).hexdigest().encode("utf-8")
        transcript = f"REMOTE296-ROT|{protocol_version}|{device_id}|{session_id}|{challenge_nonce}".encode("utf-8")
        return hmac.new(cred_key, transcript, hashlib.sha256).hexdigest()

    def verify_and_consume(
        self,
        device_id: str,
        session_id: str,
        challenge_nonce: str,
        client_proof_hex: str,
        protocol_version: str = "2.0",
        reset_to_initial: bool = False,
    ) -> dict[str, Any]:
        """Atomically verify the current credential and advance rotation ONLY on success."""
        if not self.is_enabled:
            return {"skipped": True, "mode": self._mode}

        if self._cooldown is not None:
            try:
                self._cooldown.assert_allowed(device_id)
            except AuthCooldownError as exc:
                raise RotatingCredentialError(str(exc)) from exc

        if not isinstance(client_proof_hex, str) or not client_proof_hex.strip():
            raise RotatingCredentialError("Missing rotating credential proof.")

        with self._lock:
            if self._cooldown is not None:
                try:
                    self._cooldown.assert_allowed(device_id)
                except AuthCooldownError as exc:
                    raise RotatingCredentialError(str(exc)) from exc

            digests, file_sha = self._load_credential_digests()
            total = len(digests)
            state = self._load_state(total, file_sha)

            transcript = f"REMOTE296-ROT|{protocol_version}|{device_id}|{session_id}|{challenge_nonce}".encode("utf-8")
            transcript_digest = hashlib.sha256(transcript).hexdigest()
            if transcript_digest in state.get("used_transcripts", []):
                raise RotatingCredentialError("Replayed rotating credential challenge transcript.")

            if self._policy in ("dynamic_rotation", "dynamic_296"):
                _, offsets = parse_rotation_pattern(self._pattern)
                if reset_to_initial:
                    cur_pos = self.compute_initial_position(total, pattern=self._pattern)
                    jump_idx = 0
                else:
                    cur_pos = int(state["current_position"])
                    if not (1 <= cur_pos <= total):
                        raise RotatingCredentialError("Persisted position out of bounds for credential file.")
                    jump_idx = int(state["jump_index"]) % len(offsets)
                idx_0 = cur_pos - 1
                expected_digest = digests[idx_0]
            else:
                counter = 0 if reset_to_initial else int(state["counter"])
                if counter >= total:
                    if self._wrap_around and total > 0:
                        counter = 0
                        state["counter"] = 0
                        state["round"] = int(state.get("round", 0)) + 1
                        state["consumed_digests"] = []
                    else:
                        self._audit.record("auth.rotating.exhausted", "denied", {"device_id": device_id})
                        raise RotatingCredentialError("Rotating credentials exhausted; resynchronization required.")
                idx_0 = counter
                cur_pos = idx_0 + 1
                jump_idx = 0
                expected_digest = digests[idx_0]
                if not reset_to_initial and expected_digest in state["consumed_digests"]:
                    raise RotatingCredentialError("Credential already consumed.")

            expected = hmac.new(expected_digest.encode("utf-8"), transcript, hashlib.sha256).hexdigest()

            if not hmac.compare_digest(expected, client_proof_hex.strip().lower()):
                self._audit.record(
                    "auth.rotating.invalid",
                    "denied",
                    {"device_id": device_id, "expected_position": cur_pos},
                )
                if self._cooldown is not None:
                    cd = self._cooldown.record_failure(device_id, source="rotating_credential")
                    if cd.get("locked"):
                        raise RotatingCredentialError(
                            f"Invalid rotating credential; cooldown active for {cd.get('retry_after_sec', 300)}s."
                        )
                raise RotatingCredentialError("Invalid or replayed rotating credential.")

            # Advance rotation atomically ONLY after successful proof verification
            if self._cooldown is not None:
                self._cooldown.reset()
            used_transcripts = list(state.get("used_transcripts", []))
            used_transcripts.append(transcript_digest)
            state["used_transcripts"] = used_transcripts[-256:]
            state["total_entries"] = total

            if self._policy in ("dynamic_rotation", "dynamic_296"):
                _, offsets = parse_rotation_pattern(self._pattern)
                used_jump = offsets[jump_idx % len(offsets)]
                next_pos, next_jump_idx = self.compute_next_296_state(
                    cur_pos, jump_idx, total, pattern=self._pattern
                )
                wrapped = next_pos <= cur_pos
                state["current_position"] = next_pos
                state["jump_index"] = next_jump_idx
                state["next_jump_offset"] = offsets[next_jump_idx]
                if reset_to_initial:
                    state["counter"] = 1
                    state["round"] = 1 if wrapped else 0
                    state["consumed_digests"] = []
                else:
                    state["counter"] = int(state.get("counter", 0)) + 1
                    if wrapped:
                        state["round"] = int(state.get("round", 0)) + 1
                self._save_state(state)
                self._audit.record(
                    "auth.rotating.consumed",
                    "ok",
                    {
                        "device_id": device_id,
                        "policy": self._policy,
                        "consumed_position": cur_pos,
                        "jump_offset": used_jump,
                        "next_position": next_pos,
                        "next_jump_offset": offsets[next_jump_idx],
                        "wrapped": wrapped,
                        "round": state["round"],
                    },
                )
                return {
                    "policy": self._policy,
                    "consumed_position": cur_pos,
                    "consumed_index": idx_0,
                    "jump_offset": used_jump,
                    "next_position": next_pos,
                    "next_index": next_pos - 1,
                    "next_jump_offset": offsets[next_jump_idx],
                    "wrapped": wrapped,
                    "round": state["round"],
                }

            # Legacy sequential policy
            next_index = idx_0 + 1
            wrapped = False
            if next_index >= total and self._wrap_around:
                next_index = 0
                wrapped = True
                state["round"] = int(state.get("round", 0)) + 1
                state["consumed_digests"] = []
            else:
                state["consumed_digests"].append(expected_digest)
            state["counter"] = next_index
            state["current_position"] = min(next_index + 1, total)
            self._save_state(state)

            remaining = (total - next_index) if not wrapped else total
            self._audit.record(
                "auth.rotating.consumed",
                "ok",
                {
                    "device_id": device_id,
                    "policy": "sequential",
                    "consumed_index": idx_0,
                    "next_index": next_index,
                    "wrapped": wrapped,
                    "round": state.get("round", 0),
                    "remaining": remaining,
                },
            )
            return {
                "policy": "sequential",
                "consumed_position": cur_pos,
                "consumed_index": idx_0,
                "next_index": next_index,
                "wrapped": wrapped,
                "round": state.get("round", 0),
                "remaining": remaining,
            }

    def resynchronize(self) -> dict[str, Any]:
        """Explicit local-only reinitialization after updating ROTATING_PASSWORD_FILE."""
        with self._lock:
            digests, file_sha = self._load_credential_digests()
            state = self._initial_state(len(digests), file_sha)
            self._save_state(state)
            self._audit.record(
                "auth.rotating.resync",
                "ok",
                {
                    "policy": self._policy,
                    "initial_position": state["current_position"],
                    "total_credentials": len(digests),
                },
            )
            return {
                "resynchronized": True,
                "policy": self._policy,
                "initial_position": state["current_position"],
                "next_jump_offset": state["next_jump_offset"],
                "total_credentials": len(digests),
            }
