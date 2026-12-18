"""Win32 Job Object isolation, restricted tokens, and environment sanitization for NEXUS 296."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any


JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x00000400
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000

JOB_OBJECT_UILIMIT_HANDLES = 0x00000001
JOB_OBJECT_UILIMIT_READCLIPBOARD = 0x00000002
JOB_OBJECT_UILIMIT_WRITECLIPBOARD = 0x00000004
JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS = 0x00000008
JOB_OBJECT_UILIMIT_DISPLAYSETTINGS = 0x00000010
JOB_OBJECT_UILIMIT_GLOBALATOMS = 0x00000020
JOB_OBJECT_UILIMIT_DESKTOP = 0x00000040
JOB_OBJECT_UILIMIT_EXITWINDOWS = 0x00000080

ALL_UI_RESTRICTIONS = (
    JOB_OBJECT_UILIMIT_HANDLES
    | JOB_OBJECT_UILIMIT_READCLIPBOARD
    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
    | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
    | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
    | JOB_OBJECT_UILIMIT_GLOBALATOMS
    | JOB_OBJECT_UILIMIT_DESKTOP
    | JOB_OBJECT_UILIMIT_EXITWINDOWS
)

JobObjectBasicUIRestrictions = 4
JobObjectExtendedLimitInformation = 9


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wt.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wt.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wt.DWORD),
        ("SchedulingClass", wt.DWORD),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class _JOBOBJECT_BASIC_UI_RESTRICTIONS(ctypes.Structure):
    _fields_ = [("UIRestrictionsClass", wt.DWORD)]


class IsolatedJob:
    """Windows Job Object wrapper enforcing child-process, memory, and UI isolation."""

    def __init__(self, *, allow_child_processes: bool, max_memory_mb: int = 1024) -> None:
        self._handle: int | None = None
        self.allow_child_processes = allow_child_processes
        self.max_processes = 16 if allow_child_processes else 1
        self.max_memory_bytes = max(64, int(max_memory_mb)) * 1024 * 1024

        if sys.platform != "win32":
            return

        k32 = ctypes.windll.kernel32
        k32.CreateJobObjectW.restype = wt.HANDLE
        k32.SetInformationJobObject.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD]
        k32.AssignProcessToJobObject.argtypes = [wt.HANDLE, wt.HANDLE]
        k32.TerminateJobObject.argtypes = [wt.HANDLE, wt.UINT]
        k32.CloseHandle.argtypes = [wt.HANDLE]

        h_job = k32.CreateJobObjectW(None, None)
        if not h_job:
            return

        ext = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        ext.BasicLimitInformation.LimitFlags = (
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_JOB_MEMORY
        )
        ext.BasicLimitInformation.ActiveProcessLimit = self.max_processes
        ext.JobMemoryLimit = self.max_memory_bytes
        k32.SetInformationJobObject(
            h_job,
            JobObjectExtendedLimitInformation,
            ctypes.byref(ext),
            ctypes.sizeof(ext),
        )

        ui = _JOBOBJECT_BASIC_UI_RESTRICTIONS(UIRestrictionsClass=ALL_UI_RESTRICTIONS)
        k32.SetInformationJobObject(
            h_job,
            JobObjectBasicUIRestrictions,
            ctypes.byref(ui),
            ctypes.sizeof(ui),
        )
        self._handle = int(h_job)

    @property
    def active(self) -> bool:
        return self._handle is not None

    def assign_process(self, proc: subprocess.Popen[Any]) -> bool:
        if sys.platform != "win32" or not self._handle:
            return False
        raw_handle = getattr(proc, "_handle", None)
        if not raw_handle:
            return False
        try:
            k32 = ctypes.windll.kernel32
            return bool(k32.AssignProcessToJobObject(wt.HANDLE(self._handle), wt.HANDLE(int(raw_handle))))
        except Exception:
            return False

    def terminate(self, exit_code: int = 1) -> None:
        if sys.platform == "win32" and self._handle:
            try:
                ctypes.windll.kernel32.TerminateJobObject(wt.HANDLE(self._handle), wt.UINT(exit_code))
            except Exception:
                pass

    def close(self) -> None:
        if sys.platform == "win32" and self._handle:
            try:
                ctypes.windll.kernel32.CloseHandle(wt.HANDLE(self._handle))
            except Exception:
                pass
            self._handle = None


def create_restricted_token_handle() -> int | None:
    """Create a DISABLE_MAX_PRIVILEGE restricted token derived from the current standard user token."""
    if sys.platform != "win32":
        return None
    adv = ctypes.windll.advapi32
    k32 = ctypes.windll.kernel32
    k32.GetCurrentProcess.restype = wt.HANDLE
    adv.OpenProcessToken.argtypes = [wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE)]
    adv.CreateRestrictedToken.argtypes = [
        wt.HANDLE,
        wt.DWORD,
        wt.DWORD,
        ctypes.c_void_p,
        wt.DWORD,
        ctypes.c_void_p,
        wt.DWORD,
        ctypes.c_void_p,
        ctypes.POINTER(wt.HANDLE),
    ]
    k32.CloseHandle.argtypes = [wt.HANDLE]

    h_tok = wt.HANDLE()
    if not adv.OpenProcessToken(k32.GetCurrentProcess(), 0x0002 | 0x0008 | 0x0001 | 0x0004, ctypes.byref(h_tok)):
        return None
    h_res = wt.HANDLE()
    try:
        # DISABLE_MAX_PRIVILEGE = 0x1
        if not adv.CreateRestrictedToken(h_tok, 1, 0, None, 0, None, 0, None, ctypes.byref(h_res)):
            return None
        return int(h_res.value)
    finally:
        k32.CloseHandle(h_tok)


def is_trusted_agent_workspace(cwd: Path, base_dir: Path | None) -> bool:
    """Return True only when cwd is strictly inside the trusted PC Agent repository."""
    if base_dir is None:
        return False
    try:
        real_cwd = Path(os.path.realpath(str(cwd)))
        real_base = Path(os.path.realpath(str(base_dir)))
        return real_cwd == real_base or real_cwd.is_relative_to(real_base)
    except Exception:
        return False


def create_sandbox_dir(storage_dir: Path | None, label: str) -> Path:
    root = (storage_dir / "sandbox_tmp") if storage_dir is not None else (Path(tempfile.gettempdir()) / "nexus_sandbox")
    root.mkdir(parents=True, exist_ok=True)
    sb = root / label
    sb.mkdir(parents=True, exist_ok=True)
    return sb


def cleanup_sandbox_dir(sb: Path | None) -> None:
    if sb is not None and sb.exists():
        shutil.rmtree(sb, ignore_errors=True)


def build_sanitized_env(
    *,
    sandbox_dir: Path,
    untrusted: bool = True,
    allow_network: bool = False,
) -> dict[str, str]:
    """Build a minimal allowlisted environment stripping credential, hook, and preload vars."""
    env: dict[str, str] = {}
    for key in (
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "OS",
        "NUMBER_OF_PROCESSORS",
        "PROCESSOR_ARCHITECTURE",
        "PATH",
    ):
        val = os.environ.get(key)
        if val is not None:
            env[key] = val

    tmp_dir = sandbox_dir / "tmp"
    home_dir = sandbox_dir / "home"
    gradle_dir = sandbox_dir / "gradle"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    home_dir.mkdir(parents=True, exist_ok=True)
    gradle_dir.mkdir(parents=True, exist_ok=True)

    # Isolate temp and user profile directories for untrusted runs
    env["TEMP"] = str(tmp_dir)
    env["TMP"] = str(tmp_dir)
    if untrusted:
        env["HOME"] = str(home_dir)
        env["USERPROFILE"] = str(home_dir)
        env["APPDATA"] = str(home_dir / "AppData" / "Roaming")
        env["LOCALAPPDATA"] = str(home_dir / "AppData" / "Local")
        Path(env["APPDATA"]).mkdir(parents=True, exist_ok=True)
        Path(env["LOCALAPPDATA"]).mkdir(parents=True, exist_ok=True)

    # Python hardening (blocks user site-packages, CWD shadowing, startup hooks)
    env["PYTHONNOUSERSITE"] = "1"
    env["PYTHONSAFEPATH"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"

    # Git hardening (blocks global/system config, external diff, pagers, prompts, ext protocols)
    null_dev = "NUL" if sys.platform == "win32" else "/dev/null"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = null_dev
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_PAGER"] = "cat"
    env["GIT_EXTERNAL_DIFF"] = ""
    env["GIT_ALLOW_PROTOCOL"] = ""
    env["GIT_CONFIG_PARAMETERS"] = "'core.fsmonitor=false' 'core.hooksPath=NUL' 'core.pager=cat' 'diff.external='"

    # Gradle / npm hardening (blocks user init scripts, npm lifecycle scripts, offline by default)
    env["GRADLE_USER_HOME"] = str(gradle_dir)
    env["NPM_CONFIG_IGNORE_SCRIPTS"] = "true"
    if not allow_network:
        env["NPM_CONFIG_OFFLINE"] = "true"
        env["PIP_NO_INDEX"] = "1"
    env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    env["NO_COLOR"] = "1"
    return env
