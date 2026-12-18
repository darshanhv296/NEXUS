"""NEXUS Windows Service Controller CLI."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import psutil

from agent import Remote296Agent
from config import AgentConfig, BASE_DIR, ConfigurationError


def _resolve_project_dir(project_dir: Path | None = None) -> Path:
    raw = (
        os.environ.get("NEXUS_BASE_DIR")
        or os.environ.get("NEXUS_HOME")
        or os.environ.get("REMOTE296_BASE_DIR")
        or os.environ.get("REMOTE296_HOME")
        or str(BASE_DIR)
    )
    return (project_dir or Path(raw)).resolve()


def _resolve_python_executable(project_dir: Path, windowed: bool = True) -> Path:
    scripts = project_dir / ".venv" / "Scripts"
    if windowed:
        pyw = scripts / "pythonw.exe"
        if pyw.exists():
            return pyw
    py = scripts / "python.exe"
    if py.exists():
        return py
    return Path(sys.executable).resolve()


def is_verified_agent_process(pid: int, project_dir: Path) -> bool:
    """Verify PID belongs to this NEXUS project's Python interpreter running agent.py."""
    try:
        proc = psutil.Process(pid)
        if not proc.is_running() or proc.status() == psutil.STATUS_ZOMBIE:
            return False
        exe = Path(proc.exe()).resolve()
        if exe.name.lower() not in ("python.exe", "pythonw.exe"):
            return False
        raw_cmdline = proc.cmdline()
        cmdline = " ".join(raw_cmdline).lower()
        if "agent.py" not in cmdline:
            return False
        try:
            cwd_resolved = Path(proc.cwd()).resolve()
            if cwd_resolved != project_dir.resolve():
                return False
        except (psutil.AccessDenied, OSError):
            cwd_resolved = project_dir.resolve()
        allowed_roots = [
            (project_dir / ".venv").resolve(),
            (BASE_DIR / ".venv").resolve(),
            Path(sys.base_prefix).resolve(),
            Path(sys.executable).resolve().parent,
        ]
        if any(str(exe).lower().startswith(str(root).lower()) for root in allowed_roots):
            return True
        # Also allow project agent.py launched directly by another local Python interpreter in the same workspace
        proj_agent = (project_dir / "agent.py").resolve()
        base_agent = (BASE_DIR / "agent.py").resolve()
        for arg in raw_cmdline[1:]:
            try:
                arg_path = Path(arg)
                arg_resolved = arg_path.resolve() if arg_path.is_absolute() else (cwd_resolved / arg_path).resolve()
                if arg_resolved in (proj_agent, base_agent):
                    return True
            except (OSError, ValueError):
                continue
        return False
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
        return False


def _read_pid_file(config: AgentConfig) -> int | None:
    if not config.pid_file.exists():
        return None
    try:
        return int(config.pid_file.read_text(encoding="utf-8").strip())
    except Exception:
        return None


def _get_running_pid(config: AgentConfig, project_dir: Path) -> int | None:
    pid = _read_pid_file(config)
    if pid is not None:
        if is_verified_agent_process(pid, project_dir):
            return pid
        # Stale or foreign PID file: clean up safely
        config.pid_file.unlink(missing_ok=True)
    hb_pid = _read_heartbeat(config).get("pid")
    if isinstance(hb_pid, int) and is_verified_agent_process(hb_pid, project_dir):
        return hb_pid
    return None


def _read_heartbeat(config: AgentConfig) -> dict[str, Any]:
    if not config.heartbeat_file.exists():
        return {}
    try:
        data = json.loads(config.heartbeat_file.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def cmd_start(
    project_dir: Path | None = None,
    timeout: float = 12.0,
    windowed: bool = True,
) -> int:
    proj = _resolve_project_dir(project_dir)
    config = AgentConfig.from_env(proj)
    config.ensure_directories()

    try:
        config.validate_security_config()
    except ConfigurationError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 1

    existing_pid = _get_running_pid(config, proj)
    if existing_pid is not None:
        print(f"NEXUS agent is already running (pid={existing_pid}).", file=sys.stderr)
        return 1

    python_exe = _resolve_python_executable(proj, windowed=windowed)
    agent_py = proj / "agent.py"
    stdout_log = config.logs_dir / "service_stdout.log"
    stderr_log = config.logs_dir / "service_stderr.log"

    creationflags = 0
    if sys.platform == "win32":
        creationflags = (
            getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        )

    env = os.environ.copy()
    env["REMOTE296_BASE_DIR"] = str(proj)
    env["REMOTE296_HOME"] = str(proj)
    if proj != BASE_DIR:
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{BASE_DIR}{os.pathsep}{existing_pp}" if existing_pp else str(BASE_DIR)

    if not agent_py.exists():
        agent_py = BASE_DIR / "agent.py"

    with stdout_log.open("a", encoding="utf-8") as out_f, stderr_log.open("a", encoding="utf-8") as err_f:
        proc = subprocess.Popen(
            [str(python_exe), str(agent_py)],
            cwd=str(proj),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=out_f,
            stderr=err_f,
            creationflags=creationflags,
            close_fds=True,
        )

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rc = proc.poll()
        if rc is not None and rc != 0:
            print(f"Agent exited prematurely (exit_code={rc}). Check {stderr_log}.", file=sys.stderr)
            return 1
        pid = _read_pid_file(config)
        hb = _read_heartbeat(config)
        if pid is not None and is_verified_agent_process(pid, proj) and hb.get("pid") == pid and hb.get("status") == "running":
            print(
                f"NEXUS agent started (pid={pid}, mode={config.connection_mode}, "
                f"bind={config.bind_address}:{config.http_port}/{config.ws_port})."
            )
            return 0
        time.sleep(0.2)

    print(f"Timed out waiting for agent startup confirmation (launcher pid={proc.pid}).", file=sys.stderr)
    return 1


def cmd_stop(
    project_dir: Path | None = None,
    timeout: float = 10.0,
    force: bool = False,
) -> int:
    proj = _resolve_project_dir(project_dir)
    config = AgentConfig.from_env(proj)
    config.ensure_directories()

    pid = _get_running_pid(config, proj)
    if pid is None:
        print("NEXUS agent is not running.")
        return 0

    config.stop_file.write_text("stop", encoding="utf-8")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not is_verified_agent_process(pid, proj) and not config.pid_file.exists():
            print(f"NEXUS agent stopped gracefully (pid={pid}).")
            return 0
        time.sleep(0.2)

    if force and is_verified_agent_process(pid, proj):
        try:
            proc = psutil.Process(pid)
            proc.terminate()
            proc.wait(timeout=5.0)
        except psutil.TimeoutExpired:
            proc.kill()
        except psutil.NoSuchProcess:
            pass
        config.pid_file.unlink(missing_ok=True)
        config.stop_file.unlink(missing_ok=True)
        print(f"NEXUS agent forcefully terminated (pid={pid}).")
        return 0

    print(f"Timed out waiting for graceful shutdown of NEXUS agent (pid={pid}).", file=sys.stderr)
    return 1


def get_status_snapshot(project_dir: Path | None = None) -> dict[str, Any]:
    proj = _resolve_project_dir(project_dir)
    config = AgentConfig.from_env(proj)
    pid = _get_running_pid(config, proj)
    hb = _read_heartbeat(config)
    running = pid is not None

    if not running:
        return {
            "status": "stopped",
            "pid": None,
            "started_at": None,
            "user": getpass.getuser(),
            "desktop_available": None,
            "connection_mode": config.connection_mode,
            "http_api": {
                "enabled": config.enable_network_servers,
                "host": config.bind_address,
                "port": config.http_port,
                "tls_enabled": config.tls_enabled,
                "status": "stopped",
            },
            "ws_api": {
                "enabled": config.enable_network_servers,
                "host": config.bind_address,
                "port": config.ws_port,
                "tls_enabled": config.tls_enabled,
                "status": "stopped",
            },
            "render": {
                "configured": bool((config.render_enabled or config.connection_mode == "render") and config.render_server_url.strip()),
                "server_url": config.render_server_url or None,
                "connected": False,
                "authenticated": False,
                "discoverable": False,
            },
            "pc_device_id": config.render_device_id or "remote296-pc-local",
            "paired_devices": [],
            "active_controller_session_id": None,
            "active_tasks": 0,
            "emergency_stop": None,
        }

    snap = dict(hb)
    snap["status"] = "running"
    snap["pid"] = pid
    return snap


def cmd_status(project_dir: Path | None = None, as_json: bool = False) -> int:
    snap = get_status_snapshot(project_dir)
    if as_json:
        print(json.dumps(snap, indent=2))
        return 0

    render = snap.get("render") or {}
    http_api = snap.get("http_api") or {}
    ws_api = snap.get("ws_api") or {}
    print(f"Agent Status       : {snap.get('status')}")
    print(f"PID                : {snap.get('pid')}")
    print(f"Started At         : {snap.get('started_at')}")
    print(f"Windows User       : {snap.get('user')}")
    print(f"Desktop Available  : {snap.get('desktop_available')}")
    print(f"Connection Mode    : {snap.get('connection_mode')}")
    print(f"PC Identity        : {snap.get('pc_device_id')}")
    print(f"HTTP API           : {http_api.get('host')}:{http_api.get('port')} (enabled={http_api.get('enabled')}, tls={http_api.get('tls_enabled')})")
    print(f"WebSocket API      : {ws_api.get('host')}:{ws_api.get('port')} (enabled={ws_api.get('enabled')}, tls={ws_api.get('tls_enabled')})")
    print(
        f"Render Relay       : state={render.get('state')}, configured={render.get('configured')}, "
        f"connected={render.get('connected')}, authenticated={render.get('authenticated')}, "
        f"discoverable={render.get('discoverable')}, url={render.get('server_url')}"
    )
    print(f"Paired Devices     : {len(snap.get('paired_devices') or [])}")
    print(f"Active Controller  : {snap.get('active_controller_session_id')}")
    print(f"Active Tasks       : {snap.get('active_tasks')}")
    print(f"Emergency Stop     : {snap.get('emergency_stop')}")
    return 0


def cmd_debug(project_dir: Path | None = None) -> int:
    proj = _resolve_project_dir(project_dir)
    config = AgentConfig.from_env(proj)
    try:
        config.validate_security_config()
    except ConfigurationError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 1
    agent = Remote296Agent(config=config, debug=True)
    agent.run_forever()
    return 0


def cmd_logs(project_dir: Path | None = None, follow: bool = False, lines: int = 50) -> int:
    proj = _resolve_project_dir(project_dir)
    config = AgentConfig.from_env(proj)
    log_file = config.logs_dir / "agent.log"
    if not log_file.exists():
        print(f"No log file found at {log_file}.")
        return 0

    content = log_file.read_text(encoding="utf-8", errors="replace").splitlines()
    for line in content[-max(1, lines) :]:
        print(line)

    if not follow:
        return 0

    try:
        with log_file.open("r", encoding="utf-8", errors="replace") as fh:
            fh.seek(0, os.SEEK_END)
            while True:
                line = fh.readline()
                if line:
                    print(line, end="")
                else:
                    time.sleep(0.25)
    except KeyboardInterrupt:
        return 0


def cmd_restart(project_dir: Path | None = None, timeout: float = 12.0) -> int:
    rc_stop = cmd_stop(project_dir=project_dir, timeout=timeout)
    if rc_stop != 0:
        return rc_stop
    return cmd_start(project_dir=project_dir, timeout=timeout)


def _localhost_api_request(
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
    project_dir: Path | None = None,
    timeout: float = 5.0,
) -> tuple[int, dict[str, Any]]:
    proj = _resolve_project_dir(project_dir)
    config = AgentConfig.from_env(proj)
    if not config.enable_network_servers:
        raise RuntimeError("Localhost HTTP API is disabled in configuration.")
    host = "::1" if config.bind_address == "::1" else "127.0.0.1"
    scheme = "https" if config.tls_enabled else "http"
    url = f"{scheme}://{host}:{config.http_port}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
    ctx = ssl._create_unverified_context() if config.tls_enabled else None
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return int(resp.status), json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw) if raw else {}
        except Exception:
            body = {"detail": {"message": raw or exc.reason}}
        return int(exc.code), body


def _extract_api_error(body: dict[str, Any], fallback: str) -> str:
    detail = body.get("detail")
    if isinstance(detail, dict):
        return str(detail.get("message") or fallback)
    if isinstance(detail, str) and detail.strip():
        return detail.strip()
    return str(body.get("message") or fallback)


def cmd_connect_pending(project_dir: Path | None = None, as_json: bool = False) -> int:
    try:
        status_code, body = _localhost_api_request("GET", "/api/v1/relay/connect/pending", project_dir=project_dir)
    except (TimeoutError, socket.timeout):
        print("Localhost API request timed out.", file=sys.stderr)
        return 1
    except urllib.error.URLError:
        print("NEXUS PC agent is offline or unreachable on localhost.", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Unable to query pending connections: {exc}", file=sys.stderr)
        return 1

    if status_code >= 400:
        print(f"Error ({status_code}): {_extract_api_error(body, 'Failed to list pending connections.')}", file=sys.stderr)
        return 1

    if as_json:
        print(json.dumps(body, indent=2))
        return 0

    items = body.get("pending") or []
    if not items:
        print(f"No pending connection requests for PC {body.get('pc_device_id') or '-'}.")
        return 0

    print(f"Pending connection requests ({len(items)}):")
    for item in items:
        print(
            f"- APK Name: {item.get('apk_name') or '-'} | "
            f"APK ID: {item.get('apk_id') or '-'} | "
            f"PC ID: {item.get('pc_id') or '-'} | "
            f"Request ID: {item.get('request_id') or '-'} | "
            f"Remaining: {item.get('expires_in_sec', 0)}s"
        )
    return 0


def cmd_connect_approve(
    apk_id: str,
    pc_id: str | None = None,
    request_id: str | None = None,
    project_dir: Path | None = None,
) -> int:
    payload: dict[str, Any] = {"apk_id": apk_id}
    if pc_id:
        payload["pc_id"] = pc_id
    if request_id:
        payload["request_id"] = request_id
    try:
        status_code, body = _localhost_api_request(
            "POST",
            "/api/v1/relay/connect/approve",
            payload=payload,
            project_dir=project_dir,
        )
    except (TimeoutError, socket.timeout):
        print("Localhost API request timed out.", file=sys.stderr)
        return 1
    except urllib.error.URLError:
        print("NEXUS PC agent is offline or unreachable on localhost.", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Unable to approve connection: {exc}", file=sys.stderr)
        return 1

    if status_code == 410:
        print(f"Expired: {_extract_api_error(body, 'Pending connection request has expired.')}", file=sys.stderr)
        return 1
    if status_code == 404:
        print(f"Not found: {_extract_api_error(body, f'No pending connection request for {apk_id}.')}", file=sys.stderr)
        return 1
    if status_code >= 400:
        print(f"Approval failed ({status_code}): {_extract_api_error(body, 'Request rejected.')}", file=sys.stderr)
        return 1

    if body.get("accepted"):
        print(f"Approved connection request for APK '{apk_id}' (handshake authentication still required).")
        return 0
    print(f"Connection request for APK '{apk_id}' was not accepted (reason={body.get('reason')}).", file=sys.stderr)
    return 1


def cmd_connect_reject(
    apk_id: str,
    reason: str = "user_declined",
    pc_id: str | None = None,
    request_id: str | None = None,
    project_dir: Path | None = None,
) -> int:
    payload: dict[str, Any] = {"apk_id": apk_id, "reason": reason}
    if pc_id:
        payload["pc_id"] = pc_id
    if request_id:
        payload["request_id"] = request_id
    try:
        status_code, body = _localhost_api_request(
            "POST",
            "/api/v1/relay/connect/reject",
            payload=payload,
            project_dir=project_dir,
        )
    except (TimeoutError, socket.timeout):
        print("Localhost API request timed out.", file=sys.stderr)
        return 1
    except urllib.error.URLError:
        print("NEXUS PC agent is offline or unreachable on localhost.", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Unable to reject connection: {exc}", file=sys.stderr)
        return 1

    if status_code == 410:
        print(f"Expired: {_extract_api_error(body, 'Pending connection request has expired.')}", file=sys.stderr)
        return 1
    if status_code == 404:
        print(f"Not found: {_extract_api_error(body, f'No pending connection request for {apk_id}.')}", file=sys.stderr)
        return 1
    if status_code >= 400:
        print(f"Rejection failed ({status_code}): {_extract_api_error(body, 'Request failed.')}", file=sys.stderr)
        return 1

    print(f"Rejected connection request for APK '{apk_id}' (reason={body.get('reason')}).")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="nexus", description="NEXUS PC Service Controller")
    sub = parser.add_subparsers(dest="scope", required=True)
    pc_parser = sub.add_parser("pc", help="Control the NEXUS 296 PC agent")
    pc_sub = pc_parser.add_subparsers(dest="command", required=True)

    p_start = pc_sub.add_parser("start", help="Start the background PC agent")
    p_start.add_argument("--timeout", type=float, default=12.0)

    p_stop = pc_sub.add_parser("stop", help="Gracefully stop the PC agent")
    p_stop.add_argument("--timeout", type=float, default=10.0)
    p_stop.add_argument("--force", action="store_true", help="Force terminate verified agent PID if graceful stop times out")

    p_status = pc_sub.add_parser("status", help="Show live PC agent status")
    p_status.add_argument("--json", action="store_true", dest="as_json")

    pc_sub.add_parser("debug", help="Run the PC agent in foreground with console logs")

    p_logs = pc_sub.add_parser("logs", help="View or follow PC agent logs")
    p_logs.add_argument("--follow", "-f", action="store_true")
    p_logs.add_argument("--lines", "-n", type=int, default=50)

    p_restart = pc_sub.add_parser("restart", help="Restart the background PC agent")
    p_restart.add_argument("--timeout", type=float, default=12.0)

    p_connect = pc_sub.add_parser("connect", help="Manage pending relay connection requests")
    connect_sub = p_connect.add_subparsers(dest="connect_command", required=True)

    p_conn_pending = connect_sub.add_parser("pending", help="List pending relay connection requests")
    p_conn_pending.add_argument("--json", action="store_true", dest="as_json")

    p_conn_approve = connect_sub.add_parser("approve", help="Approve a pending relay connection request")
    p_conn_approve.add_argument("apk_id", help="APK device ID to approve")
    p_conn_approve.add_argument("--pc-id", dest="pc_id", default=None, help="Expected PC device ID")
    p_conn_approve.add_argument("--request-id", dest="request_id", default=None, help="Expected request ID")

    p_conn_reject = connect_sub.add_parser("reject", help="Reject a pending relay connection request")
    p_conn_reject.add_argument("apk_id", help="APK device ID to reject")
    p_conn_reject.add_argument("--reason", default="user_declined", help="Rejection reason")
    p_conn_reject.add_argument("--pc-id", dest="pc_id", default=None, help="Expected PC device ID")
    p_conn_reject.add_argument("--request-id", dest="request_id", default=None, help="Expected request ID")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.scope == "pc":
        if args.command == "start":
            return cmd_start(timeout=args.timeout)
        if args.command == "stop":
            return cmd_stop(timeout=args.timeout, force=args.force)
        if args.command == "status":
            return cmd_status(as_json=args.as_json)
        if args.command == "debug":
            return cmd_debug()
        if args.command == "logs":
            return cmd_logs(follow=args.follow, lines=args.lines)
        if args.command == "restart":
            return cmd_restart(timeout=args.timeout)
        if args.command == "connect":
            if args.connect_command == "pending":
                return cmd_connect_pending(as_json=args.as_json)
            if args.connect_command == "approve":
                return cmd_connect_approve(apk_id=args.apk_id, pc_id=args.pc_id, request_id=args.request_id)
            if args.connect_command == "reject":
                return cmd_connect_reject(
                    apk_id=args.apk_id,
                    reason=args.reason,
                    pc_id=args.pc_id,
                    request_id=args.request_id,
                )
    return 1


if __name__ == "__main__":
    sys.exit(main())
