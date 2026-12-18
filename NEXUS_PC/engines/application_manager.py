"""Controlled desktop application detection and interaction for NEXUS."""

from __future__ import annotations

import ctypes
import logging
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import psutil

from core.event_bus import EventBus
from core.lifecycle import ensure_thread_input_desktop, is_interactive_desktop_available
from core.permissions import PermissionManager
from engines.app_discovery import (
    BUILTIN_APP_SPECS,
    DiscoveredApp,
    WindowsAppDiscoverer,
    _SHARED_HOST_EXES,
    _is_installer_or_untrusted_exe,
)
from engines.keyboard_engine import KeyboardEngine
from engines.project_manager import ProjectManager

if sys.platform == "win32":
    import win32con
    import win32gui
    import win32process


VSCODE_PROCESS_NAMES = {"code.exe", "code - insiders.exe"}
BROWSER_PROCESS_NAMES = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe"}
_REAL_POPEN = subprocess.Popen
if sys.platform == "win32":
    try:
        _INITIAL_THREAD_DESKTOP: int | None = int(
            ctypes.windll.user32.GetThreadDesktop(ctypes.windll.kernel32.GetCurrentThreadId())
        ) or None
    except Exception:
        _INITIAL_THREAD_DESKTOP = None
else:
    _INITIAL_THREAD_DESKTOP = None

REGISTERED_APPS: dict[str, dict[str, Any]] = BUILTIN_APP_SPECS


class ApplicationNotFoundError(LookupError):
    """Raised when a requested application is not registered or its executable is missing."""


class ApplicationManager:
    """Detects, discovers, launches, switches to, and manages Windows applications."""

    def __init__(
        self,
        project_manager: ProjectManager,
        keyboard: KeyboardEngine,
        permissions: PermissionManager | None = None,
        discoverer: WindowsAppDiscoverer | None = None,
        event_bus: EventBus | None = None,
        cache_ttl_sec: float = 60.0,
    ) -> None:
        self._projects = project_manager
        self._keyboard = keyboard
        self._permissions = permissions
        self._discoverer = discoverer or WindowsAppDiscoverer(cache_ttl_sec=cache_ttl_sec)
        self._event_bus = event_bus
        self._logger = logging.getLogger("remote296.app_manager")

    def list_windows(self, filter_process: str | None = None) -> list[dict[str, Any]]:
        """Enumerate visible top-level windows with process metadata."""
        if sys.platform != "win32":
            return []

        pid_to_name: dict[int, str] = {}
        for proc in psutil.process_iter(["pid", "name"]):
            try:
                pid_to_name[proc.info["pid"]] = proc.info["name"] or ""
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        windows: list[dict[str, Any]] = []
        seen_hwnds: set[int] = set()

        _IGNORED_WINDOW_TITLES = {
            "default ime",
            "msctfime ui",
            "program manager",
            "windows input experience",
            "text input application",
        }
        GWL_EXSTYLE = -20
        WS_EX_TOOLWINDOW = 0x00000080
        GW_OWNER = 4
        DWMWA_CLOAKED = 14

        def _is_cloaked(hwnd: int) -> bool:
            try:
                cloaked = ctypes.c_int(0)
                hr = ctypes.windll.dwmapi.DwmGetWindowAttribute(
                    hwnd,
                    DWMWA_CLOAKED,
                    ctypes.byref(cloaked),
                    ctypes.sizeof(cloaked),
                )
                return hr == 0 and cloaked.value != 0
            except Exception:
                return False

        def _enum_cb(hwnd: int, _extra: Any) -> bool:
            try:
                if hwnd in seen_hwnds:
                    return True
                if not win32gui.IsWindowVisible(hwnd):
                    return True
                title = win32gui.GetWindowText(hwnd)
                if not title or not title.strip():
                    return True
                if title.strip().lower() in _IGNORED_WINDOW_TITLES:
                    return True
                if win32gui.GetWindow(hwnd, GW_OWNER):
                    return True
                ex_style = int(win32gui.GetWindowLong(hwnd, GWL_EXSTYLE))
                if ex_style & WS_EX_TOOLWINDOW:
                    return True
                if _is_cloaked(hwnd):
                    return True
                minimized = bool(win32gui.IsIconic(hwnd))
                if not minimized:
                    left, top, right, bottom = win32gui.GetWindowRect(hwnd)
                    if (right - left) <= 1 or (bottom - top) <= 1:
                        return True
                _, pid = win32process.GetWindowThreadProcessId(hwnd)
                proc_name = pid_to_name.get(pid, "unknown")
                if filter_process and filter_process.lower() not in proc_name.lower():
                    return True
                seen_hwnds.add(hwnd)
                windows.append(
                    {
                        "hwnd": hwnd,
                        "pid": pid,
                        "process_name": proc_name,
                        "title": title,
                        "minimized": minimized,
                    }
                )
            except Exception:
                pass
            return True

        enumerated_desktops = False
        user32 = ctypes.windll.user32
        h_inp = 0
        try:
            # Enumerate active input desktop (WinSta0\Default) plus initial thread desktop without altering thread desktop
            h_inp = int(user32.OpenInputDesktop(0, False, 0x0001 | 0x0040))
            if h_inp:
                win32gui.EnumDesktopWindows(h_inp, _enum_cb, None)
                enumerated_desktops = True
            if _INITIAL_THREAD_DESKTOP:
                win32gui.EnumDesktopWindows(_INITIAL_THREAD_DESKTOP, _enum_cb, None)
                enumerated_desktops = True
        except Exception as exc:
            self._logger.debug("EnumDesktopWindows unavailable, falling back to EnumWindows: %s", exc)
        finally:
            if h_inp:
                try:
                    user32.CloseDesktop(h_inp)
                except Exception:
                    pass

        if not enumerated_desktops:
            try:
                win32gui.EnumWindows(_enum_cb, None)
            except Exception as exc:
                self._logger.debug("EnumWindows unavailable or interrupted: %s", exc)
        return windows

    def focus_window(
        self,
        hwnd: int | None = None,
        title_contains: str | None = None,
        process_name: str | None = None,
    ) -> dict[str, Any]:
        """Bring a matching visible window to the foreground."""
        ok, reason = is_interactive_desktop_available()
        if not ok:
            raise RuntimeError(f"Interactive desktop unavailable: {reason}")
        if sys.platform != "win32":
            raise RuntimeError("Window focusing is only supported on Windows.")

        target: dict[str, Any] | None = None
        windows = self.list_windows()
        if hwnd is not None:
            for win in windows:
                if win["hwnd"] == hwnd:
                    target = win
                    break
        else:
            for win in windows:
                if process_name and process_name.lower() not in win["process_name"].lower():
                    continue
                if title_contains and title_contains.lower() not in win["title"].lower():
                    continue
                target = win
                break

        if target is None:
            raise LookupError("No matching visible window found.")

        ensure_thread_input_desktop()
        target_hwnd = target["hwnd"]
        if win32gui.IsIconic(target_hwnd):
            win32gui.ShowWindow(target_hwnd, win32con.SW_RESTORE)
        else:
            win32gui.ShowWindow(target_hwnd, win32con.SW_SHOW)

        focused = False
        try:
            win32gui.SetForegroundWindow(target_hwnd)
            focused = True
        except Exception as exc:
            self._logger.debug("SetForegroundWindow fallback for hwnd=%s: %s", target_hwnd, exc)
            try:
                fg_hwnd = win32gui.GetForegroundWindow()
                fg_tid = win32process.GetWindowThreadProcessId(fg_hwnd)[0] if fg_hwnd else 0
                cur_tid = ctypes.windll.kernel32.GetCurrentThreadId()
                attached = False
                if fg_tid and fg_tid != cur_tid:
                    attached = bool(ctypes.windll.user32.AttachThreadInput(cur_tid, fg_tid, True))
                try:
                    win32gui.BringWindowToTop(target_hwnd)
                    win32gui.SetForegroundWindow(target_hwnd)
                    focused = True
                finally:
                    if attached:
                        ctypes.windll.user32.AttachThreadInput(cur_tid, fg_tid, False)
            except Exception as exc2:
                self._logger.debug("AttachThreadInput SetForegroundWindow fallback skipped for hwnd=%s: %s", target_hwnd, exc2)
                try:
                    win32gui.BringWindowToTop(target_hwnd)
                except Exception:
                    pass
        foreground_verified = int(win32gui.GetForegroundWindow() or 0) == int(target_hwnd)

        app_id = self._lookup_app_id_for_process(target.get("process_name"))
        self._emit_app_state(
            {
                "action": "focused",
                "app_id": app_id,
                "hwnd": target_hwnd,
                "pid": target.get("pid"),
                "process_name": target.get("process_name"),
                "window_title": target.get("title"),
                "running": True,
                "focused": focused,
            }
        )
        return {"focused": focused, "foreground_verified": foreground_verified, "window": target}

    # ------------------------------------------------------------------
    # VS Code
    # ------------------------------------------------------------------
    def vscode_status(self) -> dict[str, Any]:
        """Detect running VS Code processes and visible windows."""
        windows = [w for w in self.list_windows() if w["process_name"].lower() in VSCODE_PROCESS_NAMES]
        pids = sorted({w["pid"] for w in windows})
        if not pids:
            for proc in psutil.process_iter(["pid", "name"]):
                try:
                    if (proc.info["name"] or "").lower() in VSCODE_PROCESS_NAMES:
                        pids.append(proc.info["pid"])
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        return {
            "running": bool(pids or windows),
            "pids": sorted(set(pids)),
            "windows": windows,
        }

    def vscode_open(self, project_name: str, relative_path: str | None = None) -> dict[str, Any]:
        """Open an approved project folder or file inside VS Code."""
        project = self._projects.get_project(project_name)
        target_path = (
            self._projects.resolve_project_path(project_name, relative_path)
            if relative_path
            else self._projects.resolve_project_path(project_name, ".")
        )
        code_exe = shutil.which("code") or shutil.which("code.cmd")
        if not code_exe:
            raise FileNotFoundError("VS Code CLI ('code') was not found on PATH.")

        cmd = [code_exe, str(target_path)]
        proc = subprocess.Popen(
            cmd,
            cwd=project["path"],
            shell=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return {
            "opened": True,
            "project": project_name,
            "target_path": str(target_path),
            "launcher_pid": proc.pid,
        }

    # ------------------------------------------------------------------
    # Browsers
    # ------------------------------------------------------------------
    def browser_status(self) -> dict[str, Any]:
        """Detect running browser processes and visible browser windows."""
        windows = [w for w in self.list_windows() if w["process_name"].lower() in BROWSER_PROCESS_NAMES]
        procs: list[dict[str, Any]] = []
        seen_pids: set[int] = set()
        for proc in psutil.process_iter(["pid", "name"]):
            try:
                pname = (proc.info["name"] or "").lower()
                if pname in BROWSER_PROCESS_NAMES and proc.info["pid"] not in seen_pids:
                    seen_pids.add(proc.info["pid"])
                    procs.append({"pid": proc.info["pid"], "name": proc.info["name"]})
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return {
            "running": bool(procs or windows),
            "process_count": len(procs),
            "windows": windows,
        }

    def browser_navigate(self, url: str, hwnd: int | None = None, process_name: str | None = None) -> dict[str, Any]:
        """Focus a browser window and navigate to an explicit user-provided http(s) URL via UI."""
        if not isinstance(url, str) or not (url.startswith("http://") or url.startswith("https://")):
            raise ValueError("URL must start with http:// or https://")
        if any(ch in url for ch in ("\n", "\r", "\t")):
            raise ValueError("URL must not contain control characters.")

        browser_windows = [w for w in self.list_windows() if w["process_name"].lower() in BROWSER_PROCESS_NAMES]
        if not browser_windows:
            raise LookupError("No visible browser window found.")

        if hwnd is not None:
            self.focus_window(hwnd=hwnd)
        elif process_name:
            self.focus_window(process_name=process_name)
        else:
            self.focus_window(hwnd=browser_windows[0]["hwnd"])

        time.sleep(0.1)
        self._keyboard.shortcut(["ctrl", "l"])
        time.sleep(0.05)
        self._keyboard.type_text(url)
        self._keyboard.press_key("enter")
        return {"navigated": True, "url": url}

    # ------------------------------------------------------------------
    # App Discovery Catalog, Icons, Launch & Window State (NEXUS)
    # ------------------------------------------------------------------
    @staticmethod
    def _resolve_app_executable(app_id: str) -> str | None:
        spec = REGISTERED_APPS.get(app_id)
        if not spec:
            return None
        for cmd in spec["which_candidates"]:
            found = shutil.which(cmd)
            if found:
                return found
        for raw_path in spec["path_candidates"]:
            expanded = Path(os.path.expandvars(raw_path))
            if expanded.exists() and expanded.is_file():
                return str(expanded)
        return None

    def _snapshot_runtime(self) -> tuple[list[dict[str, Any]], dict[str, list[int]]]:
        windows = self.list_windows()
        proc_pids: dict[str, list[int]] = {}
        for proc in psutil.process_iter(["pid", "name"]):
            try:
                pname = (proc.info["name"] or "").lower()
                if pname:
                    proc_pids.setdefault(pname, []).append(int(proc.info["pid"]))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return windows, proc_pids

    def _resolve_entry(self, app_identifier: str, refresh: bool = False) -> DiscoveredApp | None:
        key = (app_identifier or "").strip().lower()
        if not key:
            return None
        catalog = self._discoverer.get_catalog(refresh=refresh)
        if key in catalog:
            return catalog[key]
        # Exact case-insensitive display_name match if unique
        matches = [entry for entry in catalog.values() if entry.display_name.strip().lower() == key]
        if len(matches) == 1:
            return matches[0]
        return None

    def _build_app_status(
        self,
        entry: DiscoveredApp,
        windows: list[dict[str, Any]],
        proc_pids: dict[str, list[int]],
    ) -> dict[str, Any]:
        proc_names_lower = {p.lower() for p in entry.process_names if p.lower() not in _SHARED_HOST_EXES}
        if entry.executable:
            exe_pname = Path(entry.executable).name.lower()
            if exe_pname not in _SHARED_HOST_EXES:
                proc_names_lower.add(exe_pname)

        exe_path = entry.executable
        available = entry.available
        installed = entry.installed
        if entry.app_id in REGISTERED_APPS:
            exe_path = self._resolve_app_executable(entry.app_id)
            available = exe_path is not None
            installed = exe_path is not None

        if entry.aumid and not proc_names_lower:
            disp_low = entry.display_name.strip().lower()
            matched_windows = [
                w
                for w in windows
                if (w.get("process_name") or "").lower() == "applicationframehost.exe"
                and disp_low
                and (
                    disp_low in (w.get("title") or "").strip().lower()
                    or (w.get("title") or "").strip().lower() in disp_low
                )
            ]
            sorted_pids = sorted({int(w["pid"]) for w in matched_windows if w.get("pid")})
        else:
            matched_windows = [w for w in windows if (w.get("process_name") or "").lower() in proc_names_lower]
            pids: list[int] = []
            for pname in proc_names_lower:
                pids.extend(proc_pids.get(pname, ()))
            sorted_pids = sorted(set(pids))
        primary_win = matched_windows[0] if matched_windows else None

        is_running = bool(matched_windows)
        has_icon = bool(available and (entry.icon_path or exe_path))
        return {
            "app_id": entry.app_id,
            "name": entry.display_name,
            "display_name": entry.display_name,
            "available": available,
            "installed": installed,
            "source": entry.source,
            "executable": exe_path,
            "aumid": entry.aumid,
            "icon_ref": f"app_icon:{entry.app_id}",
            "has_icon": has_icon,
            "icon_available": has_icon,
            "running": is_running,
            "output_type": "screenshot",
            "pids": sorted_pids,
            "pid": sorted_pids[0] if sorted_pids else None,
            "hwnd": primary_win["hwnd"] if primary_win else None,
            "primary_pid": sorted_pids[0] if sorted_pids else None,
            "primary_hwnd": primary_win["hwnd"] if primary_win else None,
            "window_title": primary_win["title"] if primary_win else None,
            "windows": matched_windows,
        }

    def get_app_status(self, app_id: str) -> dict[str, Any]:
        entry = self._resolve_entry(app_id)
        if entry is None:
            raise LookupError(f"Unregistered or unknown application '{app_id}'.")
        windows, proc_pids = self._snapshot_runtime()
        return self._build_app_status(entry, windows, proc_pids)

    def _lookup_app_id_for_process(self, process_name: str | None) -> str | None:
        pname = (process_name or "").strip().lower()
        if not pname or pname in _SHARED_HOST_EXES:
            return None
        catalog = self._discoverer.get_catalog(refresh=False)
        for entry in catalog.values():
            proc_names = {p.lower() for p in entry.process_names if p.lower() not in _SHARED_HOST_EXES}
            if entry.executable:
                ep = Path(entry.executable).name.lower()
                if ep not in _SHARED_HOST_EXES:
                    proc_names.add(ep)
            if pname in proc_names:
                return entry.app_id
        return None

    def _lookup_app_id_for_pid(self, pid: int | None) -> str | None:
        if not pid or pid <= 0:
            return None
        try:
            pname = psutil.Process(pid).name()
            return self._lookup_app_id_for_process(pname)
        except Exception:
            return None

    def refresh_apps(self) -> dict[str, Any]:
        meta = self._discoverer.refresh()
        page = self.list_apps_page(refresh=False, limit=None, offset=0)
        return {
            **meta,
            "apps": page["apps"],
            "total": page["total"],
        }

    def get_app_icon(self, app_id: str, size: int = 48) -> dict[str, Any]:
        entry = self._resolve_entry(app_id)
        if entry is None:
            raise ApplicationNotFoundError(f"Application '{app_id}' was not found.")
        return self._discoverer.get_icon_png_b64(entry.app_id, size=size)

    def list_apps(
        self,
        refresh: bool = False,
        include_unavailable: bool = True,
        running_only: bool = False,
        limit: int | None = 60,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        catalog = self._discoverer.get_catalog(refresh=refresh)
        windows, proc_pids = self._snapshot_runtime()
        seen_ids: set[str] = set()
        items: list[dict[str, Any]] = []
        for entry in catalog.values():
            if entry.app_id in seen_ids:
                continue
            seen_ids.add(entry.app_id)
            items.append(self._build_app_status(entry, windows, proc_pids))
        if not include_unavailable:
            items = [a for a in items if a["available"]]
        if running_only:
            items = [a for a in items if a["running"]]
        # Always sort running applications first, then builtins, availability, and name
        items.sort(
            key=lambda a: (
                not a["running"],
                0 if a["app_id"] in REGISTERED_APPS else 1,
                not a["available"],
                a["display_name"].lower(),
                a["app_id"],
            )
        )
        start = max(0, int(offset))
        if limit is not None:
            bounded = max(1, min(200, int(limit)))
            return items[start : start + bounded]
        return items[start:]

    def list_apps_page(
        self,
        refresh: bool = False,
        include_unavailable: bool = True,
        running_only: bool = False,
        limit: int | None = None,
        offset: int = 0,
    ) -> dict[str, Any]:
        import json

        all_items = self.list_apps(
            refresh=refresh,
            include_unavailable=include_unavailable,
            running_only=running_only,
            limit=None,
            offset=0,
        )
        start = max(0, int(offset))
        if limit is None:
            bounded = max(1, len(all_items))
            page = all_items[start:]
        else:
            bounded = max(1, min(500, int(limit)))
            page = all_items[start : start + bounded]

        # Ensure full A-Z catalog fits within Render's 65,536-byte encrypted envelope (~44 KB plaintext ceiling)
        if len(page) > 60:
            raw_len = len(json.dumps({"apps": page, "total": len(all_items)}, separators=(",", ":")))
            if raw_len > 42000:
                compact_page: list[dict[str, Any]] = []
                for a in page:
                    item: dict[str, Any] = {
                        "app_id": a["app_id"],
                        "name": a["name"],
                        "available": a["available"],
                        "installed": a.get("installed", a["available"]),
                        "running": a["running"],
                        "output_type": a.get("output_type", "screenshot"),
                        "has_icon": a.get("has_icon", False),
                    }
                    if a["running"]:
                        if a.get("hwnd") is not None:
                            item["hwnd"] = a["hwnd"]
                        if a.get("pid") is not None:
                            item["pid"] = a["pid"]
                        if a.get("windows"):
                            item["windows"] = a["windows"]
                        if a.get("executable"):
                            item["executable"] = a["executable"]
                    compact_page.append(item)
                page = compact_page

        return {
            "apps": page,
            "total": len(all_items),
            "limit": bounded,
            "offset": start,
            "has_more": (start + len(page)) < len(all_items),
            "refreshed_at": self._discoverer.refreshed_at,
        }

    def search_apps(self, query: str, limit: int = 60) -> list[dict[str, Any]]:
        q = (query or "").strip().lower()
        all_apps = self.list_apps(limit=None)
        if not q:
            return all_apps[: max(1, min(200, int(limit)))]
        matched = [
            a
            for a in all_apps
            if q in a["app_id"] or q in a["display_name"].lower() or q in str(a.get("executable") or "").lower()
        ]
        return matched[: max(1, min(200, int(limit)))]

    def _emit_app_state(self, event_payload: dict[str, Any]) -> None:
        if self._event_bus is not None:
            try:
                self._event_bus.publish("app.state_changed", event_payload)
            except Exception:
                pass

    def _find_launched_windows(
        self,
        pid: int,
        proc_names_lower: set[str],
        wait_sec: float,
        real_process: bool = True,
    ) -> list[dict[str, Any]]:
        timeout = max(0.0, min(5.0, float(wait_sec))) if real_process else 0.0
        deadline = time.monotonic() + timeout
        matched: list[dict[str, Any]] = []
        while True:
            wins = self.list_windows()
            matched = [
                w
                for w in wins
                if w.get("pid") == pid or (w.get("process_name") or "").lower() in proc_names_lower
            ]
            # Prefer exact PID matches first
            pid_first = [w for w in matched if w.get("pid") == pid]
            if pid_first:
                other = [w for w in matched if w.get("pid") != pid]
                return [*pid_first, *other]
            if matched or timeout <= 0.0 or time.monotonic() >= deadline:
                break
            time.sleep(0.1)
        return matched

    def launch_app(
        self,
        app_id: str,
        args: list[str] | None = None,
        cwd: str | None = None,
        wait_for_window_sec: float = 1.0,
    ) -> dict[str, Any]:
        entry = self._resolve_entry(app_id)
        if entry is None:
            raise ApplicationNotFoundError(f"Unregistered or unknown application '{app_id}'.")

        if args is not None:
            if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
                raise ValueError("args must be a list of strings.")
        clean_args = list(args or [])

        work_dir: str | None = None
        if cwd is not None:
            p = Path(cwd)
            if not p.exists() or not p.is_dir():
                raise ValueError(f"Working directory does not exist: {cwd}")
            work_dir = str(p.resolve())
        elif getattr(entry, "working_dir", None):
            wp = Path(str(entry.working_dir))
            if wp.exists() and wp.is_dir():
                work_dir = str(wp.resolve())

        exe_path = self._resolve_app_executable(entry.app_id) if entry.app_id in REGISTERED_APPS else entry.executable
        if exe_path:
            if entry.app_id not in REGISTERED_APPS and _is_installer_or_untrusted_exe(exe_path) and not entry.launch_args:
                raise ApplicationNotFoundError(
                    f"Refusing to launch installer/updater binary for '{entry.app_id}': {exe_path}"
                )
            cmd = [exe_path, *list(entry.launch_args or ()), *clean_args]
        elif entry.aumid and sys.platform == "win32":
            explorer = shutil.which("explorer.exe") or os.path.expandvars(r"%SystemRoot%\explorer.exe")
            cmd = [explorer, f"shell:AppsFolder\\{entry.aumid}"]
            exe_path = explorer
        else:
            raise ApplicationNotFoundError(
                f"Executable for application '{entry.app_id}' was not found. Automatic installation is disabled."
            )

        proc_names_lower = {p.lower() for p in entry.process_names}
        if exe_path:
            proc_names_lower.add(Path(exe_path).name.lower())

        # Reuse an existing visible browser window instead of spawning a duplicate browser process
        is_browser_app = (
            entry.app_id.lower() in ("edge", "chrome", "firefox")
            or bool(proc_names_lower & BROWSER_PROCESS_NAMES)
        )
        if is_browser_app and not clean_args and cwd is None:
            existing_wins = [
                w for w in self.list_windows()
                if (w.get("process_name") or "").lower() in proc_names_lower
            ]
            if existing_wins:
                primary_win = existing_wins[0]
                primary_hwnd = primary_win["hwnd"]
                try:
                    self.focus_window(hwnd=primary_hwnd)
                except Exception:
                    pass
                pids = sorted({int(w["pid"]) for w in existing_wins if w.get("pid")})
                result = {
                    "launched": True,
                    "reused": True,
                    "app_id": entry.app_id,
                    "display_name": entry.display_name,
                    "output_type": "screenshot",
                    "executable": exe_path,
                    "aumid": entry.aumid,
                    "pid": pids[0] if pids else None,
                    "pids": pids,
                    "hwnd": primary_hwnd,
                    "windows": existing_wins,
                    "window_detected": True,
                }
                self._emit_app_state(
                    {
                        "action": "reused",
                        "app_id": entry.app_id,
                        "pid": pids[0] if pids else None,
                        "hwnd": primary_hwnd,
                        "running": True,
                        "window_title": primary_win.get("title"),
                    }
                )
                return result

        proc = subprocess.Popen(
            cmd,
            cwd=work_dir,
            shell=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        windows = self._find_launched_windows(
            int(proc.pid),
            proc_names_lower,
            wait_for_window_sec,
            real_process=isinstance(_REAL_POPEN, type) and isinstance(proc, _REAL_POPEN),
        )
        # Ensure UWP/WinUI packaged apps (e.g. Windows 11 Notepad.exe spawned by launcher stub) settle briefly if still starting
        if (
            not windows
            and wait_for_window_sec >= 1.0
            and isinstance(_REAL_POPEN, type)
            and isinstance(proc, _REAL_POPEN)
        ):
            windows = self._find_launched_windows(
                int(proc.pid),
                proc_names_lower,
                min(3.0, wait_for_window_sec),
                real_process=True,
            )
        primary_hwnd = windows[0]["hwnd"] if windows else None

        result = {
            "launched": True,
            "app_id": entry.app_id,
            "display_name": entry.display_name,
            "output_type": "screenshot",
            "executable": exe_path,
            "aumid": entry.aumid,
            "pid": int(proc.pid),
            "pids": sorted({int(proc.pid), *(int(w["pid"]) for w in windows if w.get("pid"))}),
            "hwnd": primary_hwnd,
            "windows": windows,
            "window_detected": primary_hwnd is not None,
        }
        self._emit_app_state(
            {
                "action": "launched",
                "app_id": entry.app_id,
                "pid": int(proc.pid),
                "hwnd": primary_hwnd,
                "window_title": windows[0]["title"] if windows else None,
            }
        )
        return result

    def _set_window_state(self, hwnd: int, show_cmd: int, state_name: str) -> dict[str, Any]:
        if sys.platform != "win32":
            raise RuntimeError("Window state operations are only supported on Windows.")
        if isinstance(hwnd, bool) or not isinstance(hwnd, int) or hwnd <= 0:
            raise ValueError("hwnd must be a positive integer.")
        if not win32gui.IsWindow(hwnd):
            ensure_thread_input_desktop()
        if not win32gui.IsWindow(hwnd):
            raise LookupError(f"Window handle {hwnd} does not exist.")
        win32gui.ShowWindow(hwnd, show_cmd)
        _, pid = win32process.GetWindowThreadProcessId(hwnd)
        app_id = self._lookup_app_id_for_pid(pid)
        self._emit_app_state(
            {
                "action": state_name,
                "app_id": app_id,
                "hwnd": hwnd,
                "pid": pid,
                "running": True,
                "state": state_name,
            }
        )
        return {"hwnd": hwnd, "state": state_name}

    def minimize_window(self, hwnd: int) -> dict[str, Any]:
        return self._set_window_state(hwnd, win32con.SW_MINIMIZE if sys.platform == "win32" else 6, "minimized")

    def maximize_window(self, hwnd: int) -> dict[str, Any]:
        return self._set_window_state(hwnd, win32con.SW_MAXIMIZE if sys.platform == "win32" else 3, "maximized")

    def restore_window(self, hwnd: int) -> dict[str, Any]:
        return self._set_window_state(hwnd, win32con.SW_RESTORE if sys.platform == "win32" else 9, "restored")

    def close_window(self, hwnd: int, confirmation_token: str | None = None, force: bool = False) -> dict[str, Any]:
        if sys.platform != "win32":
            raise RuntimeError("Window close is only supported on Windows.")
        if isinstance(hwnd, bool) or not isinstance(hwnd, int) or hwnd <= 0:
            raise ValueError("hwnd must be a positive integer.")
        if self._permissions is not None:
            self._permissions.consume_confirmation(
                confirmation_token,
                expected_action="app.close",
                expected_target=str(hwnd),
            )
        if not win32gui.IsWindow(hwnd):
            ensure_thread_input_desktop()
        if not win32gui.IsWindow(hwnd):
            raise LookupError(f"Window handle {hwnd} does not exist.")
        _, pid = win32process.GetWindowThreadProcessId(hwnd)
        app_id = self._lookup_app_id_for_pid(pid)
        win32gui.PostMessage(hwnd, win32con.WM_CLOSE, 0, 0)
        terminated = False
        if force and pid > 0:
            time.sleep(0.25)
            if win32gui.IsWindow(hwnd):
                try:
                    psutil.Process(pid).terminate()
                    terminated = True
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
        self._emit_app_state(
            {
                "action": "close_requested",
                "app_id": app_id,
                "hwnd": hwnd,
                "pid": pid,
                "running": False if terminated else None,
                "force": bool(force),
                "terminated": terminated,
            }
        )
        return {"hwnd": hwnd, "pid": pid, "close_requested": True, "force_terminated": terminated}
