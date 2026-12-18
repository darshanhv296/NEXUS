"""Centralized default-deny command security gate for NEXUS 296 PC Agent."""

from __future__ import annotations

import ctypes
import json
import os
import re
import shlex
import shutil
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.audit import AuditLogger
from core.permissions import PermissionDeniedError
from core.process_isolation import is_trusted_agent_workspace
from engines.project_manager import ProjectManager


class CommandBlockedError(PermissionDeniedError):
    """Raised when a command is rejected by the central default-deny security gate."""


class PolicyConfigurationError(RuntimeError):
    """Raised when command_allowlist.json is missing, malformed, or invalid."""


SHELL_META_RE = re.compile(r"[;&|`$><\r\n^]")
ENV_VAR_RE = re.compile(r"%[^%\s]+%|\$\{[^}]+\}|\$\([^)]*\)|\$env:", re.IGNORECASE)
MODULE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")
PINNED_PKG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]*==[A-Za-z0-9._\-+]+$")
SAFE_NAME_ARG_RE = re.compile(r"^[A-Za-z0-9_.*\-]+$")

ALLOWED_PYTHON_MODULES = frozenset({"pytest", "unittest", "compileall"})
ALLOWED_GIT_SUBCOMMANDS = frozenset({"--version", "status", "log", "diff", "branch", "rev-parse", "show"})
BLOCKED_GIT_FLAGS = frozenset(
    {
        "-c",
        "-C",
        "--exec",
        "--exec-path",
        "--upload-pack",
        "--receive-pack",
        "--ext-diff",
        "--textconv",
        "--paginate",
        "--git-dir",
        "--work-tree",
        "--config-env",
    }
)
BLOCKED_GIT_BRANCH_FLAGS = frozenset(
    {"-d", "-D", "-m", "-M", "-c", "-C", "--delete", "--move", "--copy", "--set-upstream-to", "--unset-upstream", "-u"}
)
BLOCKED_PYTEST_FLAGS = frozenset(
    {"-o", "--override-ini", "-c", "--rootdir", "--confcutdir", "--pyargs", "--import-mode", "--basetemp"}
)
ALLOWED_UNITTEST_FLAGS = frozenset(
    {"discover", "-v", "--verbose", "-q", "--quiet", "-f", "--failfast", "-s", "-p", "-t", "-k"}
)
ALLOWED_COMPILEALL_FLAGS = frozenset({"-q", "-f", "-j", "-x"})
ALLOWED_GRADLE_TASKS = frozenset(
    {"test", "testDebugUnitTest", "compileDebugKotlin", "compileDebugUnitTestKotlin", "assembleDebug", "check", "tasks"}
)
ALLOWED_GRADLE_FLAGS = frozenset({"--console=plain", "--no-daemon", "--info", "--stacktrace"})
ALLOWED_DIR_FLAGS = frozenset({"-a", "-l", "-la", "-al", "/b", "/w", "/a"})

PROTECTED_PATH_PARTS = (
    "\\windows\\system32",
    "\\windows\\syswow64",
    "\\windows\\systemapps",
    "\\windows\\security",
    "storage\\.keystore",
    "storage\\agent.db",
    "storage\\remote296.db",
    "storage\\secrets",
    "storage\\pass.txt",
    "storage\\manual_password.json",
    "config\\command_allowlist.json",
)

DISALLOWED_SCRIPT_DIR_PARTS = (
    "\\appdata\\local\\temp",
    "\\windows\\temp",
    "\\start menu\\programs\\startup",
)


@dataclass(frozen=True)
class AllowlistRule:
    rule_id: str
    names: tuple[str, ...]
    handler: str  # "internal" | "executable"
    executable: str | None
    permission: str
    timeout_sec: int
    max_output_bytes: int
    allow_child_processes: bool
    requires_confirmation: bool
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class AuthorizedExecution:
    rule_id: str
    handler: str  # "internal" | "executable"
    internal_op: str | None = None
    argv: list[str] = field(default_factory=list)
    cwd: Path | None = None
    args: list[str] = field(default_factory=list)
    timeout_sec: int = 60
    max_output_bytes: int = 262144
    allow_child_processes: bool = False
    requires_confirmation: bool = False
    confirmation_action: str = "command.run"
    is_untrusted: bool = True
    allow_network: bool = False


_KNOWN_FOLDER_GUIDS: dict[str, str] = {
    "desktop": "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}",
    "documents": "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}",
    "downloads": "{374DE290-123F-4565-9164-39C4925E467B}",
    "pictures": "{33E28130-4E1E-4676-835A-98395C3BC3BB}",
}


def resolve_windows_known_folder(folder_key: str) -> Path | None:
    """Resolve Windows Known Folder (handles OneDrive-redirected Desktop/Documents/Pictures/Downloads)."""
    key = folder_key.strip().lower()
    if key not in _KNOWN_FOLDER_GUIDS:
        return None
    if sys.platform == "win32":
        try:
            guid_bytes = uuid.UUID(_KNOWN_FOLDER_GUIDS[key]).bytes_le
            guid_buf = ctypes.create_string_buffer(guid_bytes)
            p_path = ctypes.c_wchar_p()
            hr = ctypes.windll.shell32.SHGetKnownFolderPath(guid_buf, 0, None, ctypes.byref(p_path))
            if hr == 0 and p_path.value:
                cand = Path(p_path.value)
                ctypes.windll.ole32.CoTaskMemFree(p_path)
                if cand.exists() and cand.is_dir():
                    return cand.resolve()
        except Exception:
            pass
    onedrive_cand = Path.home() / "OneDrive" / key.capitalize()
    if onedrive_cand.exists() and onedrive_cand.is_dir():
        return onedrive_cand.resolve()
    return None


def _normalize_path_str(p: Path) -> str:
    return str(p.resolve()).replace("/", "\\").lower()


def is_protected_path(path: Path, storage_dir: Path | None = None, base_dir: Path | None = None) -> bool:
    norm = _normalize_path_str(path)
    for marker in PROTECTED_PATH_PARTS:
        if marker in norm:
            return True
    if storage_dir is not None:
        st_norm = _normalize_path_str(storage_dir)
        if norm == st_norm or norm.startswith(st_norm + "\\"):
            return True
    if base_dir is not None:
        policy_norm = _normalize_path_str(base_dir / "config" / "command_allowlist.json")
        if norm == policy_norm:
            return True
    return False


def is_disallowed_script_location(path: Path, approved_project_roots: list[Path] | None = None) -> bool:
    norm = _normalize_path_str(path)
    if approved_project_roots:
        for proj_root in approved_project_roots:
            p_norm = _normalize_path_str(proj_root)
            if norm == p_norm or norm.startswith(p_norm + "\\"):
                return False
    for marker in DISALLOWED_SCRIPT_DIR_PARTS:
        if marker in norm:
            return True
    if "\\downloads\\" in norm or norm.endswith("\\downloads"):
        return True
    return False


def _strip_outer_quotes(token: str) -> str:
    if len(token) >= 2 and ((token[0] == '"' and token[-1] == '"') or (token[0] == "'" and token[-1] == "'")):
        return token[1:-1]
    return token


def parse_single_command_line(raw_input: str) -> list[str]:
    """Parse a single command line strictly, rejecting chaining, metacharacters, and unmatched quotes."""
    if not isinstance(raw_input, str):
        raise CommandBlockedError("Command input must be a string.")
    if "\x00" in raw_input:
        raise CommandBlockedError("Command input must not contain NUL bytes.")
    stripped = raw_input.rstrip("\r\n")
    if not stripped.strip():
        raise CommandBlockedError("Empty command.")
    if "\n" in stripped or "\r" in stripped:
        raise CommandBlockedError("Multi-line command chaining is not permitted.")
    if SHELL_META_RE.search(stripped):
        raise CommandBlockedError("Shell metacharacters, chaining, pipelines, and redirection are not permitted.")
    if ENV_VAR_RE.search(stripped):
        raise CommandBlockedError("Environment variable expansion and subexpressions are not permitted.")
    try:
        raw_tokens = shlex.split(stripped, posix=False)
    except ValueError as exc:
        raise CommandBlockedError(f"Malformed command quoting: {exc}") from exc
    if not raw_tokens:
        raise CommandBlockedError("Empty command.")
    return [_strip_outer_quotes(t) for t in raw_tokens]


class CommandSecurityGate:
    """Central default-deny security gate for all remote command and terminal execution."""

    REQUIRED_FIELDS = {
        "id",
        "names",
        "handler",
        "executable",
        "permission",
        "timeout_sec",
        "max_output_bytes",
        "allow_child_processes",
        "requires_confirmation",
    }

    def __init__(
        self,
        *,
        policy_path: Path,
        projects: ProjectManager,
        audit: AuditLogger,
        storage_dir: Path | None = None,
        base_dir: Path | None = None,
        remote_execution_enabled: bool = True,
    ) -> None:
        self._policy_path = policy_path
        self._projects = projects
        self._audit = audit
        self._storage_dir = storage_dir
        self._base_dir = base_dir
        self._remote_execution_enabled = bool(remote_execution_enabled)
        self._policy_valid = False
        self._rules_by_id: dict[str, AllowlistRule] = {}
        self._rules_by_name: dict[str, AllowlistRule] = {}
        self.reload_policy()

    @property
    def policy_loaded(self) -> bool:
        return self._policy_valid

    @property
    def remote_execution_enabled(self) -> bool:
        return self._remote_execution_enabled and self._policy_valid

    def set_remote_execution_enabled(self, enabled: bool) -> None:
        self._remote_execution_enabled = bool(enabled)

    def reload_policy(self) -> None:
        self._policy_valid = False
        self._rules_by_id = {}
        self._rules_by_name = {}
        if not self._policy_path.is_file():
            raise PolicyConfigurationError(f"Command allowlist policy not found: {self._policy_path}")
        try:
            data = json.loads(self._policy_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise PolicyConfigurationError(f"Malformed command allowlist JSON: {exc}") from exc

        if not isinstance(data, dict) or data.get("policy_version") != 1 or data.get("default_action") != "deny":
            raise PolicyConfigurationError("Invalid command allowlist header (requires policy_version=1, default_action='deny').")
        commands = data.get("commands")
        if not isinstance(commands, list) or not commands:
            raise PolicyConfigurationError("Command allowlist 'commands' must be a non-empty list.")

        rules_by_id: dict[str, AllowlistRule] = {}
        rules_by_name: dict[str, AllowlistRule] = {}
        for entry in commands:
            if not isinstance(entry, dict) or not self.REQUIRED_FIELDS.issubset(entry.keys()):
                raise PolicyConfigurationError(f"Invalid command rule entry: {entry!r}")
            rid = str(entry["id"])
            if rid in rules_by_id:
                raise PolicyConfigurationError(f"Duplicate rule id in allowlist: {rid!r}")
            handler = str(entry["handler"])
            if handler not in ("internal", "executable"):
                raise PolicyConfigurationError(f"Invalid handler {handler!r} for rule {rid!r}")
            names_raw = entry["names"]
            if not isinstance(names_raw, list) or not names_raw or not all(isinstance(n, str) and n.strip() for n in names_raw):
                raise PolicyConfigurationError(f"Invalid names for rule {rid!r}")
            names = tuple(n.strip().lower() for n in names_raw)
            rule = AllowlistRule(
                rule_id=rid,
                names=names,
                handler=handler,
                executable=str(entry["executable"]) if entry["executable"] is not None else None,
                permission=str(entry["permission"]),
                timeout_sec=int(entry["timeout_sec"]),
                max_output_bytes=int(entry["max_output_bytes"]),
                allow_child_processes=bool(entry["allow_child_processes"]),
                requires_confirmation=bool(entry["requires_confirmation"]),
                raw=dict(entry),
            )
            if rule.timeout_sec <= 0 or rule.max_output_bytes <= 0:
                raise PolicyConfigurationError(f"Invalid limits for rule {rid!r}")
            rules_by_id[rid] = rule
            for nm in names:
                if nm in rules_by_name:
                    raise PolicyConfigurationError(f"Conflicting command name {nm!r} in allowlist.")
                rules_by_name[nm] = rule

        if "nav.cls" not in rules_by_id:
            cls_rule = AllowlistRule(
                rule_id="nav.cls",
                names=("cls", "clear"),
                handler="internal",
                executable=None,
                permission="read",
                timeout_sec=5,
                max_output_bytes=4096,
                allow_child_processes=False,
                requires_confirmation=False,
                raw={"id": "nav.cls", "names": ["cls", "clear"], "handler": "internal"},
            )
            rules_by_id["nav.cls"] = cls_rule
            for nm in cls_rule.names:
                rules_by_name.setdefault(nm, cls_rule)

        self._rules_by_id = rules_by_id
        self._rules_by_name = rules_by_name
        self._policy_valid = True

    def _deny(self, reason: str, *, route: str, raw_command: str = "", session_id: str | None = None) -> None:
        self._audit.record(
            "security.command_blocked",
            "denied",
            {
                "route": route,
                "reason": reason,
                "command_preview": raw_command[:120],
                "session_id": session_id,
            },
        )
        raise CommandBlockedError(reason)

    def _ensure_enabled(self, route: str, raw_command: str, session_id: str | None) -> None:
        if not self._policy_valid:
            self._deny("Command security policy is not loaded/valid.", route=route, raw_command=raw_command, session_id=session_id)
        if not self._remote_execution_enabled:
            self._deny("Remote terminal/command execution is disabled by security policy.", route=route, raw_command=raw_command, session_id=session_id)

    def _validate_cwd(self, cwd: Path, *, route: str, raw_command: str, session_id: str | None) -> Path:
        resolved = cwd.resolve()
        if not resolved.exists() or not resolved.is_dir():
            self._deny(f"Working directory does not exist: {resolved}", route=route, raw_command=raw_command, session_id=session_id)
        if is_protected_path(resolved, storage_dir=self._storage_dir, base_dir=self._base_dir):
            self._deny("Access to protected system or NEXUS internal directory is denied.", route=route, raw_command=raw_command, session_id=session_id)
        if not self._projects.is_path_within_approved_roots(resolved):
            self._deny(f"Working directory is outside approved workspace roots: {resolved}", route=route, raw_command=raw_command, session_id=session_id)
        return resolved

    def _resolve_safe_browse_target(self, base_cwd: Path, raw_target: str, *, route: str, raw_command: str, session_id: str | None) -> Path:
        if "\x00" in raw_target or SHELL_META_RE.search(raw_target):
            self._deny("Target path contains disallowed characters.", route=route, raw_command=raw_command, session_id=session_id)
        candidate = Path(raw_target)
        resolved = candidate.resolve() if candidate.is_absolute() else (base_cwd / candidate).resolve()
        if is_protected_path(resolved, storage_dir=self._storage_dir, base_dir=self._base_dir):
            self._deny("Access to protected system or NEXUS internal path is denied.", route=route, raw_command=raw_command, session_id=session_id)
        if not self._projects.is_path_within_approved_roots(resolved):
            self._deny(f"Target path is outside approved roots: {resolved}", route=route, raw_command=raw_command, session_id=session_id)
        return resolved

    def _validate_git_args(self, args: list[str], *, route: str, raw_command: str, session_id: str | None) -> list[str]:
        if not args:
            self._deny("git requires an allowlisted subcommand (status, log, diff, branch, rev-parse, show, --version).", route=route, raw_command=raw_command, session_id=session_id)
        sub = args[0]
        if sub not in ALLOWED_GIT_SUBCOMMANDS:
            self._deny(f"Git subcommand '{sub}' is not in the allowlist.", route=route, raw_command=raw_command, session_id=session_id)
        rest = args[1:]
        for a in rest:
            head = a.split("=", 1)[0]
            if head in BLOCKED_GIT_FLAGS:
                self._deny(f"Disallowed git flag: {a!r}", route=route, raw_command=raw_command, session_id=session_id)
            if sub == "branch" and head in BLOCKED_GIT_BRANCH_FLAGS:
                self._deny(f"Mutating git branch flag is not permitted: {a!r}", route=route, raw_command=raw_command, session_id=session_id)
        if sub == "log" and not any(a.startswith("-n") or a.startswith("--max-count") for a in rest):
            rest = [*rest, "-n", "20"]
        git_exe = shutil.which("git")
        if not git_exe:
            raise RuntimeError("git executable not found on PATH.")
        return [str(Path(git_exe).resolve()), sub, *rest]

    def _validate_pytest_args(self, args: list[str], cwd: Path, *, route: str, raw_command: str, session_id: str | None) -> list[str]:
        for a in args:
            head = a.split("=", 1)[0]
            if head in BLOCKED_PYTEST_FLAGS:
                self._deny(f"Disallowed pytest flag: {a!r}", route=route, raw_command=raw_command, session_id=session_id)
            if not a.startswith("-"):
                target = a.split("::", 1)[0]
                if target:
                    self._resolve_safe_browse_target(cwd, target, route=route, raw_command=raw_command, session_id=session_id)
        return [str(Path(sys.executable).resolve()), "-m", "pytest", *args]

    def _validate_python_args(self, args: list[str], cwd: Path, *, route: str, raw_command: str, session_id: str | None) -> list[str]:
        if not args:
            self._deny("Interactive python without arguments is not permitted. Use 'python --version', 'python -m pytest', or an approved script.", route=route, raw_command=raw_command, session_id=session_id)
        first = args[0]
        py_exe = str(Path(sys.executable).resolve())
        if first in ("--version", "-V") and len(args) == 1:
            return [py_exe, "-I", first]
        if first == "-c" or first == "-i" or first == "-":
            self._deny("Arbitrary inline Python execution ('python -c' / '-i' / stdin) is blocked.", route=route, raw_command=raw_command, session_id=session_id)
        if first == "-m":
            if len(args) < 2:
                self._deny("python -m requires an allowlisted module name.", route=route, raw_command=raw_command, session_id=session_id)
            mod = args[1]
            if not MODULE_NAME_RE.match(mod) or mod not in ALLOWED_PYTHON_MODULES:
                self._deny(f"Python module '{mod}' is not in the allowlist ({sorted(ALLOWED_PYTHON_MODULES)}).", route=route, raw_command=raw_command, session_id=session_id)
            if mod == "pytest":
                return self._validate_pytest_args(args[2:], cwd, route=route, raw_command=raw_command, session_id=session_id)
            if mod == "compileall":
                return [py_exe, "-I", "-m", mod, *args[2:]]
            return [py_exe, "-m", mod, *args[2:]]
        if first.startswith("-"):
            self._deny(f"Unsupported python flag: {first!r}", route=route, raw_command=raw_command, session_id=session_id)
        # Script execution: must be an existing .py file inside approved roots, not in Temp/Downloads/Startup/protected
        script_path = self._resolve_safe_browse_target(cwd, first, route=route, raw_command=raw_command, session_id=session_id)
        reg_roots = [Path(p["path"]).resolve() for p in self._projects.list_projects()]
        if is_disallowed_script_location(script_path, reg_roots):
            self._deny("Python script execution from Temp, Downloads, or Startup directories is blocked.", route=route, raw_command=raw_command, session_id=session_id)
        if script_path.suffix.lower() != ".py" or not script_path.is_file():
            self._deny("Python target must be an existing .py file inside an approved directory.", route=route, raw_command=raw_command, session_id=session_id)
        return [py_exe, str(script_path), *args[1:]]

    def _validate_gradle_args(self, cmd_head: str, args: list[str], cwd: Path, *, route: str, raw_command: str, session_id: str | None) -> list[str]:
        if not args:
            self._deny("Gradle requires at least one allowlisted task.", route=route, raw_command=raw_command, session_id=session_id)
        for a in args:
            if a in ALLOWED_GRADLE_FLAGS or a in ALLOWED_GRADLE_TASKS:
                continue
            self._deny(f"Disallowed Gradle task or argument: {a!r}", route=route, raw_command=raw_command, session_id=session_id)
        if "gradlew" in cmd_head.lower():
            wrapper = (cwd / ("gradlew.bat" if sys.platform == "win32" else "gradlew")).resolve()
            if not wrapper.is_file():
                self._deny(f"Gradle wrapper not found in current directory: {wrapper}", route=route, raw_command=raw_command, session_id=session_id)
            exe_path = str(wrapper)
        else:
            found = shutil.which("gradle")
            if not found:
                raise RuntimeError("gradle executable not found on PATH.")
            exe_path = str(Path(found).resolve())
        return [exe_path, *args]

    def authorize_terminal_input(self, raw_input: str, current_cwd: Path, *, session_id: str | None = None) -> AuthorizedExecution:
        """Validate and authorize a single interactive terminal command before any execution."""
        self._ensure_enabled("terminal.input", raw_input, session_id)
        cwd = self._validate_cwd(current_cwd, route="terminal.input", raw_command=raw_input, session_id=session_id)
        try:
            tokens = parse_single_command_line(raw_input)
        except CommandBlockedError as exc:
            self._deny(str(exc), route="terminal.input", raw_command=raw_input, session_id=session_id)

        raw_head = tokens[0].lower()
        base_head = os.path.basename(raw_head)
        rule = self._rules_by_name.get(raw_head) or self._rules_by_name.get(base_head)
        if rule is None:
            self._deny(f"Command '{tokens[0]}' is not in the PC Agent allowlist (default-deny).", route="terminal.input", raw_command=raw_input, session_id=session_id)

        args = tokens[1:]
        if rule.rule_id == "nav.cd":
            target_raw = args[0] if args else str(self._projects.default_browse_dir())
            if len(args) > 1:
                self._deny("cd accepts at most one directory argument.", route="terminal.input", raw_command=raw_input, session_id=session_id)
            if target_raw == "~":
                target_raw = str(self._projects.default_browse_dir())
            elif target_raw.startswith("~/") or target_raw.startswith("~\\"):
                target_raw = str((self._projects.default_browse_dir() / target_raw[2:]).resolve())
            target_dir = self._resolve_safe_browse_target(cwd, target_raw, route="terminal.input", raw_command=raw_input, session_id=session_id)
            if not target_dir.exists() or not target_dir.is_dir():
                # Fallback for Windows Known Folders (e.g., OneDrive-redirected Desktop/Documents/Downloads/Pictures)
                raw_path_obj = Path(target_raw)
                if not raw_path_obj.is_absolute() and raw_path_obj.parts:
                    first_part = raw_path_obj.parts[0].lower()
                    kf_root = resolve_windows_known_folder(first_part)
                    if kf_root is not None:
                        sub = Path(*raw_path_obj.parts[1:]) if len(raw_path_obj.parts) > 1 else Path(".")
                        kf_candidate = (kf_root / sub).resolve()
                        target_dir = self._resolve_safe_browse_target(
                            cwd,
                            str(kf_candidate),
                            route="terminal.input",
                            raw_command=raw_input,
                            session_id=session_id,
                        )
            if not target_dir.exists() or not target_dir.is_dir():
                self._deny(f"Directory does not exist: {target_dir}", route="terminal.input", raw_command=raw_input, session_id=session_id)
            return AuthorizedExecution(rule_id=rule.rule_id, handler="internal", internal_op="cd", cwd=target_dir, timeout_sec=rule.timeout_sec, max_output_bytes=rule.max_output_bytes)

        if rule.rule_id == "nav.pwd":
            if args:
                self._deny("pwd does not accept arguments.", route="terminal.input", raw_command=raw_input, session_id=session_id)
            return AuthorizedExecution(rule_id=rule.rule_id, handler="internal", internal_op="pwd", cwd=cwd, timeout_sec=rule.timeout_sec, max_output_bytes=rule.max_output_bytes)

        if rule.rule_id == "nav.cls":
            if args:
                self._deny(f"{tokens[0]} does not accept arguments.", route="terminal.input", raw_command=raw_input, session_id=session_id)
            return AuthorizedExecution(rule_id=rule.rule_id, handler="internal", internal_op="cls", cwd=cwd, timeout_sec=rule.timeout_sec, max_output_bytes=rule.max_output_bytes)

        if rule.rule_id in ("nav.dir", "nav.tree"):
            path_arg: str | None = None
            for a in args:
                if a.lower() in ALLOWED_DIR_FLAGS:
                    continue
                if a.startswith("-") or a.startswith("/"):
                    self._deny(f"Unsupported flag for {tokens[0]}: {a!r}", route="terminal.input", raw_command=raw_input, session_id=session_id)
                if path_arg is not None:
                    self._deny(f"{tokens[0]} accepts at most one path argument.", route="terminal.input", raw_command=raw_input, session_id=session_id)
                path_arg = a
            target = cwd if path_arg is None else self._resolve_safe_browse_target(cwd, path_arg, route="terminal.input", raw_command=raw_input, session_id=session_id)
            op = "dir" if rule.rule_id == "nav.dir" else "tree"
            return AuthorizedExecution(rule_id=rule.rule_id, handler="internal", internal_op=op, cwd=cwd, args=[str(target)], timeout_sec=rule.timeout_sec, max_output_bytes=rule.max_output_bytes)

        if rule.rule_id in ("sys.get_process", "sys.get_service"):
            filter_name: list[str] = []
            if args:
                if len(args) == 2 and args[0].lower() == "-name" and SAFE_NAME_ARG_RE.match(args[1]):
                    filter_name = [args[1]]
                elif len(args) == 1 and SAFE_NAME_ARG_RE.match(args[0]) and not args[0].startswith("-"):
                    filter_name = [args[0]]
                else:
                    self._deny(f"Arbitrary PowerShell parameters are not allowed for {tokens[0]}.", route="terminal.input", raw_command=raw_input, session_id=session_id)
            op = "get_process" if rule.rule_id == "sys.get_process" else "get_service"
            return AuthorizedExecution(rule_id=rule.rule_id, handler="internal", internal_op=op, cwd=cwd, args=filter_name, timeout_sec=rule.timeout_sec, max_output_bytes=rule.max_output_bytes)

        if rule.rule_id in ("sys.whoami", "sys.hostname"):
            if args:
                self._deny(f"{tokens[0]} does not accept arguments.", route="terminal.input", raw_command=raw_input, session_id=session_id)
            exe = shutil.which(rule.executable or base_head)
            if not exe:
                raise RuntimeError(f"Executable for {tokens[0]} not found on PATH.")
            return AuthorizedExecution(rule_id=rule.rule_id, handler="executable", argv=[str(Path(exe).resolve())], cwd=cwd, timeout_sec=rule.timeout_sec, max_output_bytes=rule.max_output_bytes, allow_child_processes=False)

        if rule.rule_id == "sys.where_python":
            if len(args) != 1 or args[0].lower() not in ("python", "python.exe"):
                self._deny("Only 'where.exe python' is allowlisted.", route="terminal.input", raw_command=raw_input, session_id=session_id)
            exe = shutil.which("where.exe") or shutil.which("where")
            if not exe:
                raise RuntimeError("where.exe not found on PATH.")
            return AuthorizedExecution(rule_id=rule.rule_id, handler="executable", argv=[str(Path(exe).resolve()), "python"], cwd=cwd, timeout_sec=rule.timeout_sec, max_output_bytes=rule.max_output_bytes, allow_child_processes=False)

        if rule.rule_id == "git.readonly":
            argv = self._validate_git_args(args, route="terminal.input", raw_command=raw_input, session_id=session_id)
            return AuthorizedExecution(rule_id=rule.rule_id, handler="executable", argv=argv, cwd=cwd, timeout_sec=rule.timeout_sec, max_output_bytes=rule.max_output_bytes, allow_child_processes=False)

        if rule.rule_id == "python.restricted":
            argv = self._validate_python_args(args, cwd, route="terminal.input", raw_command=raw_input, session_id=session_id)
            return AuthorizedExecution(
                rule_id=rule.rule_id,
                handler="executable",
                argv=argv,
                cwd=cwd,
                timeout_sec=rule.timeout_sec,
                max_output_bytes=rule.max_output_bytes,
                allow_child_processes=True,
                is_untrusted=not is_trusted_agent_workspace(cwd, self._base_dir),
            )

        if rule.rule_id == "test.pytest":
            argv = self._validate_pytest_args(args, cwd, route="terminal.input", raw_command=raw_input, session_id=session_id)
            return AuthorizedExecution(
                rule_id=rule.rule_id,
                handler="executable",
                argv=argv,
                cwd=cwd,
                timeout_sec=rule.timeout_sec,
                max_output_bytes=rule.max_output_bytes,
                allow_child_processes=True,
                is_untrusted=not is_trusted_agent_workspace(cwd, self._base_dir),
            )

        if rule.rule_id == "build.gradle":
            argv = self._validate_gradle_args(raw_head, args, cwd, route="terminal.input", raw_command=raw_input, session_id=session_id)
            return AuthorizedExecution(
                rule_id=rule.rule_id,
                handler="executable",
                argv=argv,
                cwd=cwd,
                timeout_sec=rule.timeout_sec,
                max_output_bytes=rule.max_output_bytes,
                allow_child_processes=True,
                is_untrusted=not is_trusted_agent_workspace(cwd, self._base_dir),
            )

        self._deny(f"Command rule '{rule.rule_id}' is not enabled for interactive terminal.", route="terminal.input", raw_command=raw_input, session_id=session_id)
        raise AssertionError("unreachable")

    def authorize_command_run(
        self,
        *,
        category: str,
        args: list[str],
        cwd: Path,
        project_name: str | None = None,
        session_id: str | None = None,
    ) -> AuthorizedExecution:
        """Validate and authorize a structured command.run request through the central gate."""
        raw_preview = f"{category} {' '.join(args)}".strip()
        self._ensure_enabled("command.run", raw_preview, session_id)
        valid_cwd = self._validate_cwd(cwd, route="command.run", raw_command=raw_preview, session_id=session_id)

        for a in args:
            if "\x00" in a or SHELL_META_RE.search(a) or ENV_VAR_RE.search(a):
                self._deny(f"Argument contains disallowed characters: {a!r}", route="command.run", raw_command=raw_preview, session_id=session_id)

        if category in ("dir", "ls"):
            target_raw = args[0] if args else "."
            if len(args) > 1:
                self._deny(f"{category} accepts at most 1 path argument.", route="command.run", raw_command=raw_preview, session_id=session_id)
            if project_name and project_name not in ("__pc__", "pc_root"):
                target = self._projects.resolve_project_path(project_name, target_raw, must_exist=True)
            else:
                target = self._resolve_safe_browse_target(valid_cwd, target_raw, route="command.run", raw_command=raw_preview, session_id=session_id)
            return AuthorizedExecution(rule_id="nav.dir", handler="internal", internal_op="dir", cwd=valid_cwd, args=[str(target)], timeout_sec=15, max_output_bytes=262144)

        if category == "type":
            if len(args) != 1:
                self._deny("type requires exactly 1 relative file path.", route="command.run", raw_command=raw_preview, session_id=session_id)
            if project_name and project_name not in ("__pc__", "pc_root"):
                target = self._projects.resolve_project_path(project_name, args[0], must_exist=True)
            else:
                target = self._resolve_safe_browse_target(valid_cwd, args[0], route="command.run", raw_command=raw_preview, session_id=session_id)
            if not target.is_file():
                self._deny("Target must be an existing file.", route="command.run", raw_command=raw_preview, session_id=session_id)
            return AuthorizedExecution(rule_id="nav.type", handler="internal", internal_op="type", cwd=valid_cwd, args=[str(target)], timeout_sec=15, max_output_bytes=262144)

        if category in ("git_status", "git_diff", "git_log"):
            sub = category.split("_", 1)[1]
            argv = self._validate_git_args([sub, *args], route="command.run", raw_command=raw_preview, session_id=session_id)
            return AuthorizedExecution(rule_id="git.readonly", handler="executable", argv=argv, cwd=valid_cwd, timeout_sec=60, max_output_bytes=524288)

        if category == "pytest":
            argv = self._validate_pytest_args(args, valid_cwd, route="command.run", raw_command=raw_preview, session_id=session_id)
            return AuthorizedExecution(rule_id="test.pytest", handler="executable", argv=argv, cwd=valid_cwd, timeout_sec=300, max_output_bytes=1048576, allow_child_processes=True)

        if category == "python_module":
            if not args:
                self._deny("python_module requires an allowlisted module name.", route="command.run", raw_command=raw_preview, session_id=session_id)
            argv = self._validate_python_args(["-m", *args], valid_cwd, route="command.run", raw_command=raw_preview, session_id=session_id)
            return AuthorizedExecution(rule_id="python.restricted", handler="executable", argv=argv, cwd=valid_cwd, timeout_sec=300, max_output_bytes=1048576, allow_child_processes=True)

        if category == "python_script":
            if not args:
                self._deny("python_script requires a .py script path.", route="command.run", raw_command=raw_preview, session_id=session_id)
            if project_name and project_name not in ("__pc__", "pc_root"):
                self._projects.resolve_project_path(project_name, args[0], must_exist=True)
            argv = self._validate_python_args(args, valid_cwd, route="command.run", raw_command=raw_preview, session_id=session_id)
            return AuthorizedExecution(rule_id="python.restricted", handler="executable", argv=argv, cwd=valid_cwd, timeout_sec=300, max_output_bytes=1048576, allow_child_processes=True)

        if category == "approved_build_test":
            if not args:
                self._deny("approved_build_test requires an allowlisted tool name.", route="command.run", raw_command=raw_preview, session_id=session_id)
            tool = args[0]
            rest = args[1:]
            py_exe = str(Path(sys.executable).resolve())
            if tool == "pytest":
                argv = self._validate_pytest_args(rest, valid_cwd, route="command.run", raw_command=raw_preview, session_id=session_id)
            elif tool == "unittest":
                i = 0
                while i < len(rest):
                    a = rest[i]
                    if a in ALLOWED_UNITTEST_FLAGS:
                        if a in ("-s", "-p", "-t", "-k") and i + 1 < len(rest):
                            nxt = rest[i + 1]
                            if a in ("-s", "-t"):
                                self._resolve_safe_browse_target(valid_cwd, nxt, route="command.run", raw_command=raw_preview, session_id=session_id)
                            i += 2
                            continue
                        i += 1
                        continue
                    if a.startswith("-"):
                        self._deny(f"Disallowed unittest flag: {a!r}", route="command.run", raw_command=raw_preview, session_id=session_id)
                    self._resolve_safe_browse_target(valid_cwd, a, route="command.run", raw_command=raw_preview, session_id=session_id)
                    i += 1
                argv = [py_exe, "-I", "-m", "unittest", *rest]
            elif tool == "compileall":
                for a in rest:
                    if a.startswith("-"):
                        if a not in ALLOWED_COMPILEALL_FLAGS:
                            self._deny(f"Disallowed compileall flag: {a!r}", route="command.run", raw_command=raw_preview, session_id=session_id)
                    else:
                        self._resolve_safe_browse_target(valid_cwd, a, route="command.run", raw_command=raw_preview, session_id=session_id)
                argv = [py_exe, "-I", "-m", "compileall", *rest]
            elif tool in ("npm_test", "npm_build", "npm_lint"):
                if rest:
                    self._deny(f"{tool} does not accept extra arbitrary arguments.", route="command.run", raw_command=raw_preview, session_id=session_id)
                npm_exe = shutil.which("npm")
                if not npm_exe:
                    raise RuntimeError("npm executable not found on PATH.")
                sub_map = {"npm_test": ["test"], "npm_build": ["run", "build"], "npm_lint": ["run", "lint"]}
                argv = [str(Path(npm_exe).resolve()), *sub_map[tool]]
            elif tool == "gradle":
                argv = self._validate_gradle_args("gradlew", rest, valid_cwd, route="command.run", raw_command=raw_preview, session_id=session_id)
            else:
                self._deny(f"Build/test tool '{tool}' is not in the allowlist.", route="command.run", raw_command=raw_preview, session_id=session_id)
            return AuthorizedExecution(rule_id="build.approved", handler="executable", argv=argv, cwd=valid_cwd, timeout_sec=300, max_output_bytes=1048576, allow_child_processes=True)

        if category == "dependency_install":
            if len(args) != 1:
                self._deny("dependency_install requires exactly one pinned package specification (e.g. 'requests==2.32.3').", route="command.run", raw_command=raw_preview, session_id=session_id)
            pkg = args[0]
            if "://" in pkg or pkg.startswith("-") or "/" in pkg or "\\" in pkg or not PINNED_PKG_RE.match(pkg):
                self._deny(f"Package specification must be an exact pinned name==version without URLs or paths: {pkg!r}", route="command.run", raw_command=raw_preview, session_id=session_id)
            return AuthorizedExecution(
                rule_id="pkg.pip_install",
                handler="executable",
                argv=[str(Path(sys.executable).resolve()), "-m", "pip", "install", "--only-binary=:all:", pkg],
                cwd=valid_cwd,
                timeout_sec=300,
                max_output_bytes=524288,
                allow_child_processes=True,
                requires_confirmation=True,
                confirmation_action="command.dependency_install",
                is_untrusted=True,
                allow_network=True,
            )

        self._deny(f"Unsupported command category '{category}'.", route="command.run", raw_command=raw_preview, session_id=session_id)
        raise AssertionError("unreachable")
