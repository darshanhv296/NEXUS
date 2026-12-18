"""NEXUS PC Agent unified 1-click bootstrap and CLI entrypoint."""

from __future__ import annotations

import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
REQUIREMENTS_FILE = ROOT_DIR / "requirements.txt"
INSTALL_SCRIPT = ROOT_DIR / "install_global.ps1"
VENV_PYTHON = ROOT_DIR / ".venv" / "Scripts" / "python.exe"

_DIST_TO_IMPORT: dict[str, str] = {
    "pillow": "PIL",
    "pywin32": "win32api",
    "python-dotenv": "dotenv",
}

_PC_DIRECT_COMMANDS = frozenset(
    {"start", "stop", "restart", "status", "debug", "logs", "connect"}
)


def _read_cli_command_name() -> str:
    for fname in (".env", ".env.example"):
        env_path = ROOT_DIR / fname
        if not env_path.exists():
            continue
        for raw_line in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            if key.strip() == "CLI_COMMAND_NAME":
                cleaned = val.split("#", 1)[0].strip().strip('"').strip("'")
                if re.fullmatch(r"[A-Za-z0-9_-]{2,40}", cleaned):
                    return cleaned
    return "nexus"


def _parse_requirement_imports(req_path: Path) -> list[tuple[str, str]]:
    """Return list of (raw_requirement, top_level_import_name) from requirements.txt."""
    if not req_path.exists():
        return []
    entries: list[tuple[str, str]] = []
    for raw_line in req_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        pkg_part = re.split(r"[<>=!~;\s\[]", line, maxsplit=1)[0].strip()
        if not pkg_part:
            continue
        import_name = _DIST_TO_IMPORT.get(pkg_part.lower(), pkg_part.replace("-", "_"))
        entries.append((line, import_name))
    return entries


def find_missing_requirements(req_path: Path = REQUIREMENTS_FILE) -> list[str]:
    """Scan installed modules for every package listed in requirements.txt."""
    missing: list[str] = []
    for raw_req, import_name in _parse_requirement_imports(req_path):
        if importlib.util.find_spec(import_name) is None:
            missing.append(raw_req)
    return missing


def ensure_dependencies(req_path: Path = REQUIREMENTS_FILE) -> bool:
    """Install requirements.txt automatically if any required package is missing."""
    missing = find_missing_requirements(req_path)
    if not missing:
        return False
    print(f"[NEXUS] Missing dependencies detected: {', '.join(missing)}")
    print(f"[NEXUS] Installing from {req_path}...")
    result = subprocess.run(
        [sys.executable, "-m", "pip", "install", "-r", str(req_path)],
        cwd=str(ROOT_DIR),
    )
    if result.returncode != 0:
        raise SystemExit(result.returncode)
    import importlib
    import site

    importlib.invalidate_caches()
    for sp in site.getsitepackages():
        if Path(sp).is_dir():
            site.addsitedir(sp)
    return True


def _is_global_launcher_ready(cmd_name: str) -> bool:
    local_app = os.environ.get("LOCALAPPDATA", "")
    if not local_app:
        return False
    shim = Path(local_app) / "Programs" / "REMOTE296" / "bin" / f"{cmd_name}.cmd"
    if not shim.exists():
        return False
    text = shim.read_text(encoding="utf-8", errors="ignore")
    return str(ROOT_DIR).lower() in text.lower()


def _ensure_venv_and_global_cli(force_setup: bool = False) -> None:
    """Ensure .venv exists, dependencies are installed, and global CLI shim is registered."""
    cmd_name = _read_cli_command_name()
    if not VENV_PYTHON.exists():
        print(f"[NEXUS] Creating virtual environment at '{ROOT_DIR / '.venv'}'...")
        res = subprocess.run([sys.executable, "-m", "venv", str(ROOT_DIR / ".venv")], cwd=str(ROOT_DIR))
        if res.returncode != 0:
            raise SystemExit(res.returncode)

    if Path(sys.executable).resolve() != VENV_PYTHON.resolve():
        # Re-exec inside project .venv so all imports/installs use .venv
        child = subprocess.run([str(VENV_PYTHON), str(Path(__file__).resolve()), *sys.argv[1:]], cwd=str(ROOT_DIR))
        raise SystemExit(child.returncode)

    ensure_dependencies()

    if (force_setup or not _is_global_launcher_ready(cmd_name)) and INSTALL_SCRIPT.exists():
        print(f"[NEXUS] Registering global command '{cmd_name}'...")
        res = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(INSTALL_SCRIPT),
                "-ProjectDir",
                str(ROOT_DIR),
                "-CommandName",
                cmd_name,
            ],
            cwd=str(ROOT_DIR),
        )
        if res.returncode != 0:
            raise SystemExit(res.returncode)


def _normalize_argv(argv: list[str]) -> list[str]:
    """Allow both `nexus start` and `nexus pc start`."""
    if not argv:
        return ["pc", "status"]
    if argv[0].lower() in _PC_DIRECT_COMMANDS:
        return ["pc", *argv]
    return argv


def main(argv: list[str] | None = None) -> int:
    os.environ.setdefault("NEXUS_HOME", str(ROOT_DIR))
    os.environ.setdefault("NEXUS_BASE_DIR", str(ROOT_DIR))
    os.environ.setdefault("REMOTE296_HOME", str(ROOT_DIR))
    os.environ.setdefault("REMOTE296_BASE_DIR", str(ROOT_DIR))
    if str(ROOT_DIR) not in sys.path:
        sys.path.insert(0, str(ROOT_DIR))

    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["--check-deps"]:
        ensure_dependencies()
        print("[NEXUS] All required packages are installed.")
        return 0

    if args == ["--setup"] or not args:
        _ensure_venv_and_global_cli(force_setup=(args == ["--setup"]))
        cmd_name = _read_cli_command_name()
        from cli import main as cli_main

        rc = cli_main(["pc", "status"])
        print(f"\n[NEXUS] Setup ready. Open a new terminal and run: {cmd_name} start | {cmd_name} status | {cmd_name} stop")
        return rc

    _ensure_venv_and_global_cli(force_setup=False)
    from cli import main as cli_main

    return cli_main(_normalize_argv(args))


if __name__ == "__main__":
    raise SystemExit(main())
