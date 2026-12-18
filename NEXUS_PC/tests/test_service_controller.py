"""Tests for arc-link-296 Service Controller CLI, multi-transport modes, and PATH availability."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

import cli
from config import AgentConfig, BASE_DIR, ConfigurationError


def _write_test_env(proj: Path, extra: str = "") -> None:
    (proj / ".env").write_text(
        "REMOTE296_ENV=development\n"
        "CONNECTION_MODE=api\n"
        "REMOTE296_BIND_ADDRESS=127.0.0.1\n"
        "REMOTE296_HTTP_PORT=29680\n"
        "REMOTE296_WS_PORT=29681\n"
        "APP_ENCRYPTION_ENABLED=true\n"
        "ROTATING_CREDENTIAL_MODE=disabled\n"
        f"{extra}",
        encoding="utf-8",
    )


def test_connection_mode_validation_and_lan_tls_enforcement(tmp_path: Path) -> None:
    # Invalid CONNECTION_MODE rejected
    bad_mode = AgentConfig(base_dir=tmp_path, connection_mode="invalid_mode")
    with pytest.raises(ConfigurationError, match="CONNECTION_MODE"):
        bad_mode.validate_security_config()

    # Render mode without URL rejected
    render_no_url = AgentConfig(base_dir=tmp_path, connection_mode="render", render_server_url="")
    with pytest.raises(ConfigurationError, match="RENDER_SERVER_URL"):
        render_no_url.validate_security_config()

    # Production render mode requires wss://
    render_ws_prod = AgentConfig(
        base_dir=tmp_path,
        env="production",
        connection_mode="render",
        render_server_url="ws://example.com/ws",
    )
    with pytest.raises(ConfigurationError, match="wss://"):
        render_ws_prod.validate_security_config()

    # LAN mode with non-localhost bind requires TLS 1.3
    lan_no_tls = AgentConfig(
        base_dir=tmp_path,
        connection_mode="lan",
        bind_address="192.168.1.50",
        tls_enabled=False,
    )
    with pytest.raises(ConfigurationError, match="TLS_ENABLED=true"):
        lan_no_tls.validate_security_config()


def test_cli_start_duplicate_status_logs_restart_stop_and_stale_pid(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "REMOTE296_ENV",
        "CONNECTION_MODE",
        "RENDER_ENABLED",
        "RENDER_SERVER_URL",
        "RENDER_DEVICE_ID",
        "REMOTE296_BIND_ADDRESS",
        "REMOTE296_HTTP_PORT",
        "REMOTE296_WS_PORT",
        "APP_ENCRYPTION_ENABLED",
        "ROTATING_CREDENTIAL_MODE",
        "ROTATING_PASSWORD_FILE",
    ):
        monkeypatch.delenv(key, raising=False)
    proj = tmp_path / "pc_srv"
    proj.mkdir()
    _write_test_env(proj)

    # Stale PID file pointing to a non-existent PID must be recovered safely
    storage = proj / "storage"
    storage.mkdir()
    (storage / "agent.pid").write_text("999999", encoding="utf-8")

    assert cli.cmd_status(project_dir=proj) == 0
    snap_before = cli.get_status_snapshot(project_dir=proj)
    assert snap_before["status"] == "stopped"

    # Start detached background process (using python.exe for deterministic test, or pythonw.exe)
    assert cli.cmd_start(project_dir=proj, timeout=15.0, windowed=True) == 0
    try:
        snap = cli.get_status_snapshot(project_dir=proj)
        assert snap["status"] == "running"
        assert isinstance(snap["pid"], int)
        assert snap["connection_mode"] == "api"
        assert snap["render"]["connected"] is False

        # Duplicate start prevented
        assert cli.cmd_start(project_dir=proj, timeout=5.0) == 1

        # Logs readable
        assert cli.cmd_logs(project_dir=proj, follow=False, lines=20) == 0

        # Restart succeeds with new or clean lifecycle
        assert cli.cmd_restart(project_dir=proj, timeout=15.0) == 0
        snap2 = cli.get_status_snapshot(project_dir=proj)
        assert snap2["status"] == "running"
    finally:
        assert cli.cmd_stop(project_dir=proj, timeout=12.0, force=True) == 0

    snap_after = cli.get_status_snapshot(project_dir=proj)
    assert snap_after["status"] == "stopped"


def test_cli_invalid_config_rejected_and_path_command_available(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "CONNECTION_MODE",
        "REMOTE296_BIND_ADDRESS",
        "REMOTE296_HTTP_PORT",
        "REMOTE296_WS_PORT",
        "TLS_ENABLED",
        "REMOTE296_ENV",
        "APP_ENCRYPTION_ENABLED",
        "ROTATING_CREDENTIAL_MODE",
    ):
        monkeypatch.delenv(key, raising=False)
    bad_proj = tmp_path / "bad_pc"
    bad_proj.mkdir()
    _write_test_env(bad_proj, extra="CONNECTION_MODE=lan\nREMOTE296_BIND_ADDRESS=0.0.0.0\nTLS_ENABLED=false\n")
    assert cli.cmd_start(project_dir=bad_proj, timeout=5.0) == 1

    # Verify arc-link-296.cmd is installed in %LOCALAPPDATA%\Programs\REMOTE296\bin or on PATH
    bin_cmd = Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "REMOTE296" / "bin" / "arc-link-296.cmd"
    assert bin_cmd.exists() or shutil.which("arc-link-296") is not None


def test_remote296_home_resolves_runtime_paths_independent_of_cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    proj = tmp_path / "proj_home"
    proj.mkdir()
    other_cwd = tmp_path / "random_cwd"
    other_cwd.mkdir()
    (proj / ".env").write_text(
        "CONNECTION_MODE=api\n"
        "ROTATING_PASSWORD_FILE=pass.txt\n"
        "REMOTE296_STORAGE_DIR=my_storage\n",
        encoding="utf-8",
    )
    for key in (
        "REMOTE296_BASE_DIR",
        "REMOTE296_HOME",
        "CONNECTION_MODE",
        "ROTATING_PASSWORD_FILE",
        "REMOTE296_STORAGE_DIR",
        "REMOTE296_DB_PATH",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("REMOTE296_HOME", str(proj))
    monkeypatch.chdir(other_cwd)

    cfg = AgentConfig.from_env()
    assert cfg.base_dir == proj.resolve()
    assert cfg.storage_dir == (proj / "my_storage").resolve()
    assert cfg.rotating_password_file == (proj / "pass.txt").resolve()
    assert cfg.database_path == (proj / "my_storage" / "database" / "remote296.db").resolve()
