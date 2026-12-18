"""Tests for Phase 6 configuration loading and rotating password selection/tamper/fail-closed behavior."""

from __future__ import annotations

from pathlib import Path

import pytest

from config import AgentConfig
from core.audit import AuditLogger
from core.rotating_auth import RotatingCredentialError, RotatingCredentialManager
from storage.database import Database


def test_render_env_configuration_loading(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    keys = (
        "REMOTE296_ENV",
        "CONNECTION_MODE",
        "RENDER_ENABLED",
        "RENDER_SERVER_URL",
        "RENDER_DEVICE_ID",
        "ROTATING_PASSWORD_FILE",
        "ROTATING_CREDENTIAL_MODE",
        "APP_ENCRYPTION_ENABLED",
        "MANUAL_PASSWORD",
    )
    for k in keys:
        monkeypatch.delenv(k, raising=False)

    pass_file = tmp_path / "pass.txt"
    pass_file.write_text("TestRotCred_0001\nTestRotCred_0002\n", encoding="utf-8")
    (tmp_path / ".env").write_text(
        "REMOTE296_ENV=production\n"
        "CONNECTION_MODE=render\n"
        "RENDER_ENABLED=true\n"
        "RENDER_SERVER_URL=wss://arc-link-kwkq.onrender.com/ws\n"
        "RENDER_DEVICE_ID=pc_296_env_test\n"
        f"ROTATING_PASSWORD_FILE={pass_file}\n"
        "ROTATING_CREDENTIAL_MODE=enabled\n"
        "APP_ENCRYPTION_ENABLED=true\n",
        encoding="utf-8",
    )

    cfg = AgentConfig.from_env(tmp_path)
    try:
        cfg.validate_security_config()
        assert cfg.env == "production"
        assert cfg.connection_mode == "render"
        assert cfg.render_enabled is True
        assert cfg.render_server_url == "wss://arc-link-kwkq.onrender.com/ws"
        assert cfg.render_device_id == "pc_296_env_test"
        assert cfg.rotating_password_file == pass_file.resolve()
    finally:
        import os

        for k in keys:
            os.environ.pop(k, None)


def test_rotating_next_password_failed_attempt_and_file_change_rejection(tmp_path: Path) -> None:
    pass_file = tmp_path / "pass.txt"
    pass_file.write_text("CredAlpha_111111\nCredBravo_222222\n", encoding="utf-8")
    sec_dir = tmp_path / "secrets"
    db = Database(tmp_path / "rot.db")
    try:
        audit = AuditLogger(db)
        rot = RotatingCredentialManager(pass_file, sec_dir, audit, mode="enabled", pattern="296")

        # Dynamic 2-9-6 starts at position 2 (index 1: CredBravo_222222); position 1 fails without advancing
        wrong_proof = RotatingCredentialManager.compute_proof("CredAlpha_111111", "apk1", "s1", "n1")
        with pytest.raises(RotatingCredentialError, match="Invalid or replayed"):
            rot.verify_and_consume("apk1", "s1", "n1", wrong_proof)

        # Position 2 (CredBravo_222222) succeeds and jumps +9 -> ((2 - 1 + 9) % 2) + 1 = position 1
        p0 = RotatingCredentialManager.compute_proof("CredBravo_222222", "apk1", "s1", "n1")
        res0 = rot.verify_and_consume("apk1", "s1", "n1", p0)
        assert res0["consumed_position"] == 2 and res0["next_position"] == 1

        # Updating pass.txt preserves position (wrapped into new row count) and accepts the new row 1
        pass_file.write_text("UpdatedCred_999\nCredBravo_222222\n", encoding="utf-8")
        p1 = RotatingCredentialManager.compute_proof("UpdatedCred_999", "apk1", "s2", "n2")
        res1 = rot.verify_and_consume("apk1", "s2", "n2", p1)
        assert res1["consumed_position"] == 1

        # Empty file fails closed
        empty_file = tmp_path / "empty.txt"
        empty_file.write_text("# comment only\n\n", encoding="utf-8")
        rot_empty = RotatingCredentialManager(empty_file, tmp_path / "sec_empty", audit, mode="enabled")
        with pytest.raises(RotatingCredentialError, match="no valid credentials"):
            rot_empty.verify_and_consume("apk1", "s3", "n3", p1)
    finally:
        db.close()
