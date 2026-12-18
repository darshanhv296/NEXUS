from __future__ import annotations

import base64
import hashlib
import shutil
import threading
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from agent import Remote296Agent
from config import AgentConfig
from core.audit import AuditLogger
from core.auth_cooldown import PersistentAuthCooldown
from core.crypto_channel import (
    SessionCryptoChannel,
    compute_handshake_transcript_hash,
    derive_x25519_shared_secret,
    generate_ephemeral_x25519,
)
from core.manual_auth import ManualPasswordAuthenticator
from core.rotating_auth import (
    INITIAL_POSITION_1BASED,
    JUMP_OFFSETS,
    ROTATION_STATE_VERSION,
    RotatingCredentialError,
    RotatingCredentialManager,
)
from core.security import AuthenticationError
from storage.database import Database


def _write_numbered_pass_file(path: Path, count: int, prefix: str = "DYNPASS") -> list[str]:
    entries = [f"{prefix}-{i:04d}-XYZ" for i in range(1, count + 1)]
    path.write_text("\n".join(entries) + "\n", encoding="utf-8")
    return entries


def _make_manager(
    tmp_path: Path,
    count: int = 50,
    pass_file: Path | None = None,
    state_dir: Path | None = None,
) -> tuple[RotatingCredentialManager, list[str], Path, Path]:
    pfile = pass_file or (tmp_path / "pass.txt")
    entries = _write_numbered_pass_file(pfile, count) if pass_file is None else []
    sdir = state_dir or (tmp_path / "secrets")
    sdir.mkdir(parents=True, exist_ok=True)
    db = Database(tmp_path / f"audit_{time.time_ns()}.db")
    audit = AuditLogger(db)
    cooldown = PersistentAuthCooldown(sdir, audit=audit, max_failures=3, cooldown_sec=300)
    mgr = RotatingCredentialManager(
        credential_file=pfile,
        state_dir=sdir,
        audit=audit,
        mode="enabled",
        policy="dynamic_296",
        cooldown=cooldown,
        pattern="296",
    )
    return mgr, entries, pfile, sdir


def _make_agent(tmp_path: Path, pass_file: Path) -> Remote296Agent:
    storage_dir = tmp_path / "storage"
    cfg = AgentConfig(
        base_dir=tmp_path,
        storage_dir=storage_dir,
        logs_dir=storage_dir / "logs",
        task_logs_dir=storage_dir / "logs" / "tasks",
        database_dir=storage_dir / "database",
        database_path=storage_dir / "database" / "dyn296.db",
        captures_dir=storage_dir / "captures",
        pid_file=storage_dir / "agent.pid",
        stop_file=storage_dir / "agent.stop",
        heartbeat_file=storage_dir / "heartbeat.json",
        keystore_file=storage_dir / ".keystore",
        secrets_dir=storage_dir / "secrets",
        enable_network_servers=False,
        manual_password="CorrectHorseBattery99!",
        rotating_password_file=pass_file,
        rotating_credential_mode="enabled",
        rotating_policy="dynamic_296",
        rotation_pattern="296",
        outer_encryption_enabled=False,
    )
    return Remote296Agent(cfg)


def _pair_device(agent: Remote296Agent, device_id: str) -> ed25519.Ed25519PrivateKey:
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_b64 = base64.b64encode(
        priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode("ascii")
    code = agent.security.initiate_pairing()["pairing_code"]
    agent.security.complete_pairing(device_id, f"Device-{device_id}", code, ed25519_public_key_b64=pub_b64)
    return priv


def _authenticate(
    agent: Remote296Agent,
    device_id: str,
    priv: ed25519.Ed25519PrivateKey,
    manual_password: str,
    rotating_cred: str,
    *,
    drop_before_complete: bool = False,
    expire_before_complete: bool = False,
) -> dict:
    client_nonce = f"cnonce-{time.time_ns()}"
    init = agent.security.initiate_handshake(device_id, client_nonce)
    sid = init["session_id"]

    c_xpriv, c_xpub_b64 = generate_ephemeral_x25519()
    c_sign_msg = (
        f"REMOTE296|2.0|{sid}|{device_id}|{init['pc_device_id']}|"
        f"{c_xpub_b64}|{init['server_nonce']}|{client_nonce}"
    ).encode("utf-8")
    c_sig_b64 = base64.b64encode(priv.sign(c_sign_msg)).decode("ascii")

    shared = derive_x25519_shared_secret(c_xpriv, init["pc_x25519_pub_b64"])
    salt = hashlib.sha256((init["server_nonce"] + client_nonce).encode("utf-8")).digest()
    th = compute_handshake_transcript_hash(
        sid, init["pc_device_id"], device_id, init["pc_x25519_pub_b64"], c_xpub_b64, init["server_nonce"], client_nonce
    )
    client_channel = SessionCryptoChannel(
        session_id=sid,
        pc_device_id=init["pc_device_id"],
        client_device_id=device_id,
        shared_secret=shared,
        salt=salt,
        transcript_hash=th,
        local_role="client",
        outer_enabled=agent.config.outer_encryption_enabled,
    )

    if drop_before_complete:
        raise ConnectionResetError("Simulated relay disconnect before completion")

    if expire_before_complete:
        with agent.security._lock:
            agent.security._pending_handshakes[sid].expires_at = time.monotonic() - 5.0

    pw_proof = ManualPasswordAuthenticator.compute_client_proof(
        manual_password, device_id, sid, init["server_nonce"]
    )
    rot_proof = RotatingCredentialManager.compute_proof(
        rotating_cred, device_id, sid, init["server_nonce"]
    )
    enc_creds = client_channel.encrypt_message(
        {
            "manual_password_proof": pw_proof,
            "rotating_credential_proof": rot_proof,
        }
    )
    return agent.security.complete_handshake(
        session_id=sid,
        device_id=device_id,
        client_x25519_pub_b64=c_xpub_b64,
        client_signature_b64=c_sig_b64,
        encrypted_credentials=enc_creds,
    )


def test_01_initial_position_starts_at_2(tmp_path: Path):
    mgr, entries, _, _ = _make_manager(tmp_path, count=50)
    summary = mgr.get_state_summary()
    assert INITIAL_POSITION_1BASED == 1
    assert summary["policy"] == "dynamic_296"
    assert summary["state_version"] == ROTATION_STATE_VERSION
    assert summary["current_position"] == 2
    assert summary["jump_index"] == 0
    assert summary["next_jump_offset"] == 9
    assert entries[1] == "DYNPASS-0002-XYZ"


def test_02_first_jump_adds_plus_9(tmp_path: Path):
    mgr, entries, _, _ = _make_manager(tmp_path, count=50)
    proof = mgr.compute_proof(entries[1], "dev1", "s1", "n1")
    res = mgr.verify_and_consume("dev1", "s1", "n1", proof)
    assert res["consumed_position"] == 2
    assert res["jump_offset"] == 9
    assert res["next_position"] == 11
    assert res["next_jump_offset"] == 6


def test_03_second_jump_adds_plus_6(tmp_path: Path):
    mgr, entries, _, _ = _make_manager(tmp_path, count=50)
    mgr.verify_and_consume("dev1", "s1", "n1", mgr.compute_proof(entries[1], "dev1", "s1", "n1"))
    res2 = mgr.verify_and_consume("dev1", "s2", "n2", mgr.compute_proof(entries[10], "dev1", "s2", "n2"))
    assert res2["consumed_position"] == 11
    assert res2["jump_offset"] == 6
    assert res2["next_position"] == 17
    assert res2["next_jump_offset"] == 2


def test_04_third_jump_adds_plus_2(tmp_path: Path):
    mgr, entries, _, _ = _make_manager(tmp_path, count=50)
    for idx, pos in enumerate((2, 11)):
        mgr.verify_and_consume("dev1", f"s{idx}", f"n{idx}", mgr.compute_proof(entries[pos - 1], "dev1", f"s{idx}", f"n{idx}"))
    res3 = mgr.verify_and_consume("dev1", "s2", "n2", mgr.compute_proof(entries[16], "dev1", "s2", "n2"))
    assert res3["consumed_position"] == 17
    assert res3["jump_offset"] == 2
    assert res3["next_position"] == 19
    assert res3["next_jump_offset"] == 9


def test_05_repeating_pattern_matches_50_entry_specification(tmp_path: Path):
    mgr, entries, _, _ = _make_manager(tmp_path, count=50)
    expected_steps = [
        (2, 9, 11),
        (11, 6, 17),
        (17, 2, 19),
        (19, 9, 28),
        (28, 6, 34),
        (34, 2, 36),
        (36, 9, 45),
        (45, 6, 1),
        (1, 2, 3),
        (3, 9, 12),
    ]
    assert JUMP_OFFSETS == (2, 3, 1)
    for step_idx, (curr, jump, nxt) in enumerate(expected_steps):
        summary = mgr.get_state_summary()
        assert summary["current_position"] == curr
        assert summary["next_jump_offset"] == jump
        proof = mgr.compute_proof(entries[curr - 1], "dev1", f"s{step_idx}", f"n{step_idx}")
        res = mgr.verify_and_consume("dev1", f"s{step_idx}", f"n{step_idx}", proof)
        assert (res["consumed_position"], res["jump_offset"], res["next_position"]) == (curr, jump, nxt)


def test_06_wrap_around_past_final_entry():
    next_pos, next_j = RotatingCredentialManager.compute_next_296_state(50, 0, 50, pattern="296")
    assert next_pos == 9
    assert next_j == 1
    next_pos2, next_j2 = RotatingCredentialManager.compute_next_296_state(45, 1, 50, pattern="296")
    assert next_pos2 == 1
    assert next_j2 == 2


def test_07_exact_wrap_49_plus_9_equals_8_for_50_entries():
    next_pos, next_j = RotatingCredentialManager.compute_next_296_state(49, 0, 50, pattern="296")
    assert next_pos == 8
    assert next_j == 1


def test_08_different_list_lengths_including_real_pass_count(tmp_path: Path):
    # N = 1 wraps cleanly onto 1
    assert RotatingCredentialManager.compute_initial_position(1) == 1
    assert RotatingCredentialManager.compute_next_296_state(1, 0, 1) == (1, 1)

    # N = 7: 2 (+9)-> 4 (+6)-> 3 (+2)-> 5 (+9)-> 7 (+6)-> 6 (+2)-> 1
    pos, j_idx = RotatingCredentialManager.compute_initial_position(7, pattern="296"), 0
    visited = [pos]
    for _ in range(6):
        pos, j_idx = RotatingCredentialManager.compute_next_296_state(pos, j_idx, 7, pattern="296")
        visited.append(pos)
    assert visited == [2, 4, 3, 5, 7, 6, 1]

    # N = 54 (actual pass.txt copy into temp path; never inspect/print secret text)
    real_pass = Path(__file__).resolve().parent.parent / "pass.txt"
    if real_pass.exists():
        copy_pass = tmp_path / "pass_copy.txt"
        shutil.copyfile(real_pass, copy_pass)
        mgr54, _, _, _ = _make_manager(tmp_path / "n54", pass_file=copy_pass, state_dir=tmp_path / "n54_sec")
        s54 = mgr54.get_state_summary()
        assert s54["total_entries"] >= 50
        assert s54["current_position"] == 2
        nxt, _ = RotatingCredentialManager.compute_next_296_state(54, 0, s54["total_entries"], pattern="296")
        assert nxt == ((54 - 1 + 9) % s54["total_entries"]) + 1


def test_09_incorrect_password_does_not_advance(tmp_path: Path):
    mgr, entries, _, _ = _make_manager(tmp_path, count=50)
    with pytest.raises(RotatingCredentialError):
        mgr.verify_and_consume("dev1", "s1", "n1", mgr.compute_proof(entries[0], "dev1", "s1", "n1"))
    with pytest.raises(RotatingCredentialError):
        mgr.verify_and_consume("dev1", "s2", "n2", mgr.compute_proof("WRONG-CREDENTIAL", "dev1", "s2", "n2"))
    summary = mgr.get_state_summary()
    assert summary["current_position"] == 2
    assert summary["jump_index"] == 0


def test_10_successful_auth_advances_once_in_security_layer(tmp_path: Path):
    pfile = tmp_path / "pass.txt"
    entries = _write_numbered_pass_file(pfile, 50)
    agent = _make_agent(tmp_path, pfile)
    priv = _pair_device(agent, "android-1")

    res = _authenticate(agent, "android-1", priv, "CorrectHorseBattery99!", entries[1])
    assert res["session_token"]
    summary = agent.security._rotating_auth.get_state_summary()
    assert summary["current_position"] == 11
    assert summary["jump_index"] == 1
    assert summary["next_jump_offset"] == 6


def test_11_network_failure_before_completion_does_not_advance(tmp_path: Path):
    pfile = tmp_path / "pass.txt"
    entries = _write_numbered_pass_file(pfile, 50)
    agent = _make_agent(tmp_path, pfile)
    priv = _pair_device(agent, "android-drop")

    with pytest.raises(ConnectionResetError):
        _authenticate(agent, "android-drop", priv, "CorrectHorseBattery99!", entries[1], drop_before_complete=True)

    summary = agent.security._rotating_auth.get_state_summary()
    assert summary["current_position"] == 2
    assert summary["jump_index"] == 0

    # Retrying with position 2 after reconnect succeeds cleanly
    res = _authenticate(agent, "android-drop", priv, "CorrectHorseBattery99!", entries[1])
    assert res["session_token"]
    summary2 = agent.security._rotating_auth.get_state_summary()
    assert summary2["current_position"] == 11
    assert summary2["jump_index"] == 1


def test_12_timeout_or_expired_handshake_does_not_advance(tmp_path: Path):
    pfile = tmp_path / "pass.txt"
    entries = _write_numbered_pass_file(pfile, 50)
    agent = _make_agent(tmp_path, pfile)
    priv = _pair_device(agent, "android-timeout")

    with pytest.raises(AuthenticationError):
        _authenticate(agent, "android-timeout", priv, "CorrectHorseBattery99!", entries[1], expire_before_complete=True)

    summary = agent.security._rotating_auth.get_state_summary()
    assert summary["current_position"] == 2
    assert summary["jump_index"] == 0


def test_13_restart_preserves_position_and_jump_index(tmp_path: Path):
    pfile = tmp_path / "pass.txt"
    entries = _write_numbered_pass_file(pfile, 50)
    sdir = tmp_path / "secrets"
    mgr1, _, _, _ = _make_manager(tmp_path, pass_file=pfile, state_dir=sdir)
    # 2 -> (+9) 11 -> (+6) 17
    mgr1.verify_and_consume("dev1", "s1", "n1", mgr1.compute_proof(entries[1], "dev1", "s1", "n1"))
    mgr1.verify_and_consume("dev1", "s2", "n2", mgr1.compute_proof(entries[10], "dev1", "s2", "n2"))
    assert mgr1.get_state_summary()["current_position"] == 17
    assert mgr1.get_state_summary()["jump_index"] == 2

    # Simulated restart with new manager instance pointing at same pass.txt & secrets dir
    mgr2, _, _, _ = _make_manager(tmp_path, pass_file=pfile, state_dir=sdir)
    summary2 = mgr2.get_state_summary()
    assert summary2["current_position"] == 17
    assert summary2["jump_index"] == 2
    assert summary2["next_jump_offset"] == 2

    # Must NOT fall back to position 2
    with pytest.raises(RotatingCredentialError):
        mgr2.verify_and_consume("dev1", "s3", "n3", mgr2.compute_proof(entries[1], "dev1", "s3", "n3"))
    res = mgr2.verify_and_consume("dev1", "s4", "n4", mgr2.compute_proof(entries[16], "dev1", "s4", "n4"))
    assert res["next_position"] == 19


def test_14_pass_file_modification_preserves_and_wraps_position(tmp_path: Path):
    mgr, entries, pfile, sdir = _make_manager(tmp_path, count=50)
    mgr.verify_and_consume("dev1", "s1", "n1", mgr.compute_proof(entries[1], "dev1", "s1", "n1"))
    mgr.verify_and_consume("dev1", "s2", "n2", mgr.compute_proof(entries[10], "dev1", "s2", "n2"))
    assert mgr.get_state_summary()["current_position"] == 17

    # Shrink pass.txt from 50 rows to 15 rows: position 17 wraps cleanly to ((17 - 1) % 15) + 1 = 2
    new_entries = _write_numbered_pass_file(pfile, 15, prefix="NEWPASS")
    assert mgr.get_state_summary()["current_position"] == 2
    res = mgr.verify_and_consume("dev1", "s3", "n3", mgr.compute_proof(new_entries[1], "dev1", "s3", "n3"))
    assert res["consumed_position"] == 2
    assert res["next_position"] == 4  # ((2 - 1 + 2) % 15) + 1 = 4

    # Explicit resynchronize() still resets back to initial position
    mgr_restarted, _, _, _ = _make_manager(tmp_path, pass_file=pfile, state_dir=sdir)
    sync_info = mgr_restarted.resynchronize()
    assert sync_info["resynchronized"] is True
    assert sync_info["initial_position"] == 2
    assert sync_info["next_jump_offset"] == 9
    assert mgr_restarted.get_state_summary()["current_position"] == 2
    assert mgr_restarted.get_state_summary()["jump_index"] == 0
    res2 = mgr_restarted.verify_and_consume("dev1", "s4", "n4", mgr_restarted.compute_proof(new_entries[1], "dev1", "s4", "n4"))
    assert res2["consumed_position"] == 2
    assert res2["next_position"] == 11


def test_15_concurrent_auth_attempts_only_one_succeeds_and_advances_once(tmp_path: Path):
    mgr, entries, _, _ = _make_manager(tmp_path, count=50)
    barrier = threading.Barrier(6)
    successes: list[dict] = []
    failures: list[str] = []
    lock = threading.Lock()

    def _worker(idx: int) -> None:
        proof = mgr.compute_proof(entries[1], f"dev-{idx}", f"sess-{idx}", f"nonce-{idx}")
        barrier.wait(timeout=5.0)
        try:
            res = mgr.verify_and_consume(f"dev-{idx}", f"sess-{idx}", f"nonce-{idx}", proof)
            with lock:
                successes.append(res)
        except RotatingCredentialError as exc:
            with lock:
                failures.append(str(exc))

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10.0)

    assert len(successes) == 1
    assert len(failures) == 5
    assert successes[0]["consumed_position"] == 2
    assert successes[0]["next_position"] == 11
    assert mgr.get_state_summary()["current_position"] == 11
    assert mgr.get_state_summary()["jump_index"] == 1


def test_16_replayed_or_duplicate_request_rejected_without_double_advance(tmp_path: Path):
    mgr, entries, _, _ = _make_manager(tmp_path, count=50)
    proof_pos2 = mgr.compute_proof(entries[1], "dev1", "sess-replay", "nonce-replay")
    first = mgr.verify_and_consume("dev1", "sess-replay", "nonce-replay", proof_pos2)
    assert first["next_position"] == 11

    # Replaying the exact transcript fails
    with pytest.raises(RotatingCredentialError, match="[Rr]eplayed"):
        mgr.verify_and_consume("dev1", "sess-replay", "nonce-replay", proof_pos2)

    # Advance once at 11 -> 17
    proof_pos11 = mgr.compute_proof(entries[10], "dev1", "sess-2", "nonce-2")
    second = mgr.verify_and_consume("dev1", "sess-2", "nonce-2", proof_pos11)
    assert second["next_position"] == 17

    # Replaying position 2 proof even with a new session/nonce fails and leaves position at 17
    new_proof_old_pos2 = mgr.compute_proof(entries[1], "dev1", "sess-3", "nonce-3")
    with pytest.raises(RotatingCredentialError):
        mgr.verify_and_consume("dev1", "sess-3", "nonce-3", new_proof_old_pos2)

    summary = mgr.get_state_summary()
    assert summary["current_position"] == 17
    assert summary["jump_index"] == 2


def test_17_new_device_pairing_reset_to_initial(tmp_path: Path):
    mgr, entries, _, _ = _make_manager(tmp_path, count=50)
    # Advance existing state: 2 -> 11 -> 17
    p2 = mgr.compute_proof(entries[1], "dev-old", "s1", "n1")
    mgr.verify_and_consume("dev-old", "s1", "n1", p2)
    p11 = mgr.compute_proof(entries[10], "dev-old", "s2", "n2")
    mgr.verify_and_consume("dev-old", "s2", "n2", p11)
    assert mgr.get_state_summary()["current_position"] == 17

    # Failed new-device pairing must NOT reset persisted state
    bad_proof = mgr.compute_proof("wrong-pass-entry", "dev-new", "req-bad", "nbad")
    with pytest.raises(RotatingCredentialError):
        mgr.verify_and_consume("dev-new", "req-bad", "nbad", bad_proof, reset_to_initial=True)
    assert mgr.get_state_summary()["current_position"] == 17

    # Valid new-device pairing at initial position (2 for default "296") resets & advances 2 -> 11
    good_proof = mgr.compute_proof(entries[1], "dev-new", "req-good", "ngood")
    res = mgr.verify_and_consume("dev-new", "req-good", "ngood", good_proof, reset_to_initial=True)
    assert res["consumed_position"] == 2
    assert res["next_position"] == 11
    assert mgr.get_state_summary()["current_position"] == 11
    assert mgr.get_state_summary()["jump_index"] == 1


def test_18_rotation_pattern_change_resets_to_new_initial(tmp_path: Path):
    mgr_296, entries, pfile, sdir = _make_manager(tmp_path, count=50)
    # Default _make_manager uses "296" -> advance 2 -> 11
    mgr_296.verify_and_consume("dev1", "s1", "n1", mgr_296.compute_proof(entries[1], "dev1", "s1", "n1"))
    assert mgr_296.get_state_summary()["current_position"] == 11

    # Switch ROTATION_PATTERN to "123": must auto-reset to d1=1 (jump_index=0)
    mgr_new = RotatingCredentialManager(
        credential_file=pfile,
        state_dir=sdir,
        audit=mgr_296._audit,
        mode="enabled",
        policy=mgr_296.policy,
        pattern="123",
    )
    assert mgr_new.get_state_summary()["current_position"] == 1
    assert mgr_new.get_state_summary()["jump_index"] == 0
    res = mgr_new.verify_and_consume("dev1", "s2", "n2", mgr_new.compute_proof(entries[0], "dev1", "s2", "n2"))
    assert res["consumed_position"] == 1
    assert res["next_position"] == 3

