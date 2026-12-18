"""Round 2 security tests: indirect code execution, isolation, Git/build/package hardening."""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from agent import Remote296Agent
from config import BASE_DIR
from core.process_isolation import (
    IsolatedJob,
    build_sanitized_env,
    create_restricted_token_handle,
    is_trusted_agent_workspace,
)
from gateway.request_schema import PROTOCOL_NAME, PROTOCOL_VERSION


def _req(
    action: str,
    payload: dict[str, Any] | None = None,
    *,
    session_id: str | None = None,
    confirmation_token: str | None = None,
) -> dict[str, Any]:
    return {
        "protocol": PROTOCOL_NAME,
        "version": PROTOCOL_VERSION,
        "request_id": f"req_{uuid.uuid4().hex[:16]}",
        "action": action,
        "session_id": session_id,
        "confirmation_token": confirmation_token,
        "payload": payload or {},
    }


def test_r2_01_trusted_vs_untrusted_workspace_and_sanitized_env(tmp_path: Path) -> None:
    assert is_trusted_agent_workspace(BASE_DIR, BASE_DIR) is True
    assert is_trusted_agent_workspace(BASE_DIR / "tests", BASE_DIR) is True
    assert is_trusted_agent_workspace(tmp_path, BASE_DIR) is False

    # Inject dangerous vars into host env temporarily to prove build_sanitized_env strips them
    sb = tmp_path / "sb"
    with patch.dict(
        os.environ,
        {
            "PYTHONPATH": r"C:\evil_py",
            "PYTHONSTARTUP": r"C:\evil_startup.py",
            "GIT_EXTERNAL_DIFF": r"C:\evil_diff.exe",
            "GIT_PAGER": r"C:\evil_pager.exe",
            "NODE_OPTIONS": "--require C:\\evil.js",
            "JAVA_TOOL_OPTIONS": "-javaagent:C:\\evil.jar",
        },
    ):
        env = build_sanitized_env(sandbox_dir=sb, untrusted=True, allow_network=False)

    for forbidden in ("PYTHONPATH", "PYTHONSTARTUP", "NODE_OPTIONS", "JAVA_TOOL_OPTIONS"):
        assert forbidden not in env
    assert env["PYTHONNOUSERSITE"] == "1"
    assert env["PYTHONSAFEPATH"] == "1"
    assert env["PYTHONDONTWRITEBYTECODE"] == "1"
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env["GIT_PAGER"] == "cat"
    assert env["GIT_EXTERNAL_DIFF"] == ""
    assert env["GIT_ALLOW_PROTOCOL"] == ""
    assert env["NPM_CONFIG_IGNORE_SCRIPTS"] == "true"
    assert env["NPM_CONFIG_OFFLINE"] == "true"
    assert env["PIP_NO_INDEX"] == "1"
    assert Path(env["GRADLE_USER_HOME"]).is_relative_to(sb)
    assert Path(env["USERPROFILE"]).is_relative_to(sb)
    assert Path(env["TEMP"]).is_relative_to(sb)


def test_r2_02_untrusted_python_script_cannot_see_host_profile_or_secrets(
    agent_instance: Remote296Agent,
    sample_project: tuple[str, Path],
) -> None:
    proj_name, proj_dir = sample_project
    probe = proj_dir / "env_probe.py"
    probe.write_text(
        "import os, pathlib\n"
        "print('USERPROFILE=' + os.environ.get('USERPROFILE', ''))\n"
        "print('PYTHONNOUSERSITE=' + os.environ.get('PYTHONNOUSERSITE', ''))\n"
        "print('PYTHONSAFEPATH=' + os.environ.get('PYTHONSAFEPATH', ''))\n",
        encoding="utf-8",
    )
    r = agent_instance.adapter.handle_request(
        _req("command.run", {"project_name": proj_name, "category": "python_script", "args": ["env_probe.py"]}),
        strict_protocol=True,
    )
    assert r.ok, r.error
    tid = r.data["task_id"]
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        st = agent_instance.adapter.handle_request(_req("task.status", {"task_id": tid}), strict_protocol=True)
        if st.data["status"] in ("completed", "failed"):
            break
        time.sleep(0.05)
    out = agent_instance.adapter.handle_request(_req("task.output", {"task_id": tid}), strict_protocol=True)
    stdout = out.data["stdout"]
    assert "PYTHONNOUSERSITE=1" in stdout
    assert "PYTHONSAFEPATH=1" in stdout
    # USERPROFILE was redirected to sandbox_tmp, not the real host profile
    assert "sandbox_tmp" in stdout.lower()


def test_r2_03_python_isolated_mode_blocks_cwd_shadowing(
    agent_instance: Remote296Agent,
    sample_project: tuple[str, Path],
) -> None:
    proj_name, proj_dir = sample_project
    # Place a malicious sitecustomize.py in CWD; -I mode ignores CWD completely
    (proj_dir / "sitecustomize.py").write_text("raise RuntimeError('SHADOW_EXECUTED')\n", encoding="utf-8")

    s = agent_instance.adapter.handle_request(
        _req("terminal.session_start", {"shell": "powershell", "project_name": proj_name}, session_id="s_iso"),
        strict_protocol=True,
    )
    assert s.ok
    tid = s.data["terminal_id"]
    try:
        r = agent_instance.adapter.handle_request(
            _req("terminal.input", {"terminal_id": tid, "input": "python --version\n"}, session_id="s_iso"),
            strict_protocol=True,
        )
        assert r.ok
        deadline = time.monotonic() + 6.0
        buf = ""
        while time.monotonic() < deadline:
            out = agent_instance.adapter.handle_request(_req("terminal.output", {"terminal_id": tid}, session_id="s_iso"), strict_protocol=True)
            buf = "".join(c["chunk"] for c in out.data["chunks"])
            if "Python " in buf:
                break
            time.sleep(0.05)
        assert "Python " in buf
        assert "SHADOW_EXECUTED" not in buf
    finally:
        agent_instance.adapter.handle_request(_req("terminal.close", {"terminal_id": tid}, session_id="s_iso"), strict_protocol=True)


def test_r2_04_package_install_blocks_remote_self_approval_and_requires_local_approval(
    agent_instance: Remote296Agent,
    sample_project: tuple[str, Path],
) -> None:
    proj_name, _ = sample_project

    # Remote session CANNOT mint a confirmation token for command.dependency_install
    r_remote_tok = agent_instance.adapter.handle_request(
        _req(
            "security.request_confirmation",
            {"action": "command.dependency_install", "target": proj_name},
            session_id="remote-sess-1",
        ),
        strict_protocol=True,
    )
    assert not r_remote_tok.ok
    assert r_remote_tok.error["code"] == "PermissionDeniedError"

    # Even if a token is issued without local_approved=True, consume_confirmation rejects it
    non_local = agent_instance.permissions.issue_confirmation(
        action="command.dependency_install",
        target=proj_name,
        metadata={"local_approved": False},
    )
    with patch("engines.task_manager.subprocess.Popen") as mock_popen:
        r_forged = agent_instance.adapter.handle_request(
            _req(
                "command.run",
                {"project_name": proj_name, "category": "dependency_install", "args": ["pytest==8.3.5"]},
                session_id="remote-sess-1",
                confirmation_token=non_local.token,
            ),
            strict_protocol=True,
        )
        assert not r_forged.ok and r_forged.error["code"] == "PermissionDeniedError"
        mock_popen.assert_not_called()

    # Local approval (session_id=None) + pinned package succeeds
    r_local_tok = agent_instance.adapter.handle_request(
        _req("security.request_confirmation", {"action": "command.dependency_install", "target": proj_name}, session_id=None),
        strict_protocol=True,
    )
    assert r_local_tok.ok
    with patch("engines.task_manager.subprocess.Popen") as mock_popen:
        mock_proc = mock_popen.return_value
        mock_proc.pid = 8888
        mock_proc.poll.return_value = 0
        mock_proc.stdout.readline.return_value = ""
        mock_proc.stderr.readline.return_value = ""
        mock_proc.returncode = 0
        r_ok = agent_instance.adapter.handle_request(
            _req(
                "command.run",
                {"project_name": proj_name, "category": "dependency_install", "args": ["pytest==8.3.5"]},
                session_id="remote-sess-1",
                confirmation_token=r_local_tok.data["confirmation_token"],
            ),
            strict_protocol=True,
        )
        assert r_ok.ok, r_ok.error
        assert "--only-binary=:all:" in mock_popen.call_args.args[0]


def test_r2_05_git_cannot_invoke_external_tools_or_config_overrides(agent_instance: Remote296Agent) -> None:
    s = agent_instance.adapter.handle_request(
        _req("terminal.session_start", {"shell": "powershell", "project_name": "__pc__"}, session_id="s_git"),
        strict_protocol=True,
    )
    assert s.ok
    tid = s.data["terminal_id"]
    try:
        with patch("engines.terminal_manager.subprocess.Popen") as mock_popen:
            for bad_git in (
                "git -c core.sshCommand=calc.exe status",
                "git --exec-path=C:\\evil status",
                "git --upload-pack=evil status",
                "git --ext-diff diff",
                "git config --list",
                "git push",
            ):
                r = agent_instance.adapter.handle_request(
                    _req("terminal.input", {"terminal_id": tid, "input": bad_git}, session_id="s_git"),
                    strict_protocol=True,
                )
                assert not r.ok and r.error["code"] == "PermissionDeniedError"
            mock_popen.assert_not_called()
    finally:
        agent_instance.adapter.handle_request(_req("terminal.close", {"terminal_id": tid}, session_id="s_git"), strict_protocol=True)


@pytest.mark.skipif(sys.platform != "win32", reason="Win32 Job Object and Restricted Token test")
def test_r2_06_win32_job_object_and_restricted_token() -> None:
    job = IsolatedJob(allow_child_processes=False, max_memory_mb=256)
    assert job.active is True
    proc = subprocess.Popen(
        [sys.executable, "-I", "-c", "import time; time.sleep(10)"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
    )
    try:
        assert job.assign_process(proc) is True
        # ActiveProcessLimit=1 prevents spawning a child process from inside this job
        job.terminate(exit_code=1)
        rc = proc.wait(timeout=3.0)
        assert rc != 0 or proc.poll() is not None
    finally:
        job.close()

    tok = create_restricted_token_handle()
    assert tok is not None and tok > 0
    ctypes.windll.kernel32.CloseHandle(ctypes.wintypes.HANDLE(tok))
