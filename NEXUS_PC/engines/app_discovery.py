"""Automatic Windows application discovery, deduplication, and icon extraction."""

from __future__ import annotations

import base64
import ctypes
import hashlib
import io
import json
import logging
import os
import re
import shutil
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from PIL import Image

if sys.platform == "win32":
    import winreg


BUILTIN_APP_SPECS: dict[str, dict[str, Any]] = {
    "vscode": {
        "name": "Visual Studio Code",
        "process_names": ["Code.exe", "Code - Insiders.exe"],
        "which_candidates": ["code", "code.cmd"],
        "path_candidates": [
            r"%LOCALAPPDATA%\Programs\Microsoft VS Code\Code.exe",
            r"%ProgramFiles%\Microsoft VS Code\Code.exe",
        ],
    },
    "edge": {
        "name": "Microsoft Edge",
        "process_names": ["msedge.exe"],
        "which_candidates": ["msedge"],
        "path_candidates": [
            r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe",
            r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe",
        ],
    },
    "notepad": {
        "name": "Notepad",
        "process_names": ["notepad.exe"],
        "which_candidates": ["notepad.exe"],
        "path_candidates": [r"%SystemRoot%\System32\notepad.exe"],
    },
    "calculator": {
        "name": "Windows Calculator",
        "process_names": ["CalculatorApp.exe", "calc.exe"],
        "which_candidates": ["calc.exe"],
        "path_candidates": [r"%SystemRoot%\System32\calc.exe"],
    },
}

_SKIP_SHORTCUT_KEYWORDS = ("uninstall", "unins000", "readme", "help", "license", "release notes", "manual")
_INSTALLER_EXE_RE = re.compile(
    r"^(unins\d*|uninstall.*|setup.*|install(er)?.*|vc_?redist.*|vcredist.*|dxsetup.*|dotnetfx.*|ndp\d+.*|bootstrapper.*|update(r)?|squirrel)\.(exe|msi)$",
    re.IGNORECASE,
)
_INSTALLER_PATH_SUBSTRINGS = (
    "\\package cache\\",
    "\\windows\\installer\\",
)
_SHARED_HOST_EXES = {
    "applicationframehost.exe",
    "explorer.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "conhost.exe",
    "rundll32.exe",
    "msiexec.exe",
}
_SLUG_RE = re.compile(r"[^a-z0-9]+")


def _is_installer_or_untrusted_exe(exe_path: str | None) -> bool:
    """Return True if exe_path points to an installer, uninstaller, redist, temp, or Squirrel updater binary."""
    if not exe_path:
        return True
    norm = os.path.expandvars(str(exe_path).strip().strip('"')).replace("/", "\\").lower()
    if not norm or not norm.endswith(".exe"):
        return True
    if any(sub in norm for sub in _INSTALLER_PATH_SUBSTRINGS):
        return True
    name = Path(norm).name
    if _INSTALLER_EXE_RE.match(name):
        return True
    return False


def _resolve_squirrel_target(exe_path: str, args_str: str | None) -> tuple[str | None, list[str]]:
    """Resolve Squirrel Update.exe --processStart <App.exe> to the actual installed <App.exe>."""
    if Path(exe_path).name.lower() != "update.exe":
        return exe_path, ([] if not args_str else [args_str])
    if not args_str:
        return None, []
    m = re.search(r'--processStart\s+"?([^"\s]+\.exe)"?', args_str, re.IGNORECASE)
    if not m:
        return None, []
    target_name = Path(m.group(1)).name
    if _is_installer_or_untrusted_exe(target_name):
        return None, []
    parent = Path(exe_path).parent
    if parent.exists():
        app_dirs = sorted(
            (d for d in parent.glob("app-*") if d.is_dir()),
            key=lambda d: d.name,
            reverse=True,
        )
        for app_dir in app_dirs:
            candidate = app_dir / target_name
            if candidate.exists() and candidate.is_file():
                return str(candidate.resolve()), []
    return exe_path, ["--processStart", target_name]


def _slugify(text: str) -> str:
    cleaned = _SLUG_RE.sub("_", (text or "").strip().lower()).strip("_")
    return cleaned[:24] or "app"


def _stable_app_id(canonical_key: str, label: str) -> str:
    digest = hashlib.sha1(canonical_key.encode("utf-8")).hexdigest()[:8]
    return f"{_slugify(label)}_{digest}"


def _clean_icon_spec(raw: str | None) -> tuple[str | None, int]:
    """Parse Windows icon spec such as 'C:\\path\\app.exe,0' into (path, index)."""
    if not raw:
        return None, 0
    text = raw.strip().strip('"')
    if not text:
        return None, 0
    idx = 0
    if "," in text:
        head, tail = text.rsplit(",", 1)
        try:
            idx = int(tail.strip())
            text = head.strip().strip('"')
        except ValueError:
            pass
    expanded = os.path.expandvars(text)
    return (expanded or None), idx


def _parse_exe_from_icon_or_cmd(raw: str | None) -> str | None:
    if not raw:
        return None
    cleaned, _ = _clean_icon_spec(raw)
    if not cleaned:
        return None
    low = cleaned.lower()
    if low.endswith(".exe"):
        return cleaned
    if ".exe " in low:
        end = low.index(".exe ") + 4
        return cleaned[:end]
    return None


@dataclass
class DiscoveredApp:
    """Normalized representation of an installed or registered Windows application."""

    app_id: str
    display_name: str
    executable: str | None = None
    aumid: str | None = None
    available: bool = False
    installed: bool = False
    source: str = "builtin"
    sources: list[str] = field(default_factory=list)
    process_names: list[str] = field(default_factory=list)
    icon_path: str | None = None
    icon_index: int = 0
    launch_args: list[str] = field(default_factory=list)
    working_dir: str | None = None

    def to_catalog_dict(self) -> dict[str, Any]:
        has_icon = bool(self.icon_path or (self.executable and Path(self.executable).exists()))
        return {
            "app_id": self.app_id,
            "name": self.display_name,
            "display_name": self.display_name,
            "available": self.available,
            "installed": self.installed,
            "source": self.source,
            "sources": list(self.sources),
            "executable": self.executable,
            "aumid": self.aumid,
            "icon_ref": f"app_icon:{self.app_id}",
            "has_icon": has_icon,
            "icon_available": has_icon,
            "process_names": list(self.process_names),
        }


class WindowsAppDiscoverer:
    """Discovers, deduplicates, caches, and extracts icons for Windows applications."""

    def __init__(self, cache_ttl_sec: float = 60.0) -> None:
        self._cache_ttl_sec = max(5.0, float(cache_ttl_sec))
        self._lock = threading.RLock()
        self._logger = logging.getLogger("remote296.app_discovery")
        self._catalog: dict[str, DiscoveredApp] = {}
        self._last_refresh_mono: float = 0.0
        self._last_refresh_iso: str = ""
        self._icon_cache: dict[tuple[str, int], dict[str, Any]] = {}

    @property
    def refreshed_at(self) -> str:
        with self._lock:
            return self._last_refresh_iso

    def get_catalog(self, refresh: bool = False) -> dict[str, DiscoveredApp]:
        """Return cached or freshly scanned catalog mapped by app_id."""
        with self._lock:
            now = time.monotonic()
            if (
                not refresh
                and self._catalog
                and (now - self._last_refresh_mono) < self._cache_ttl_sec
            ):
                return dict(self._catalog)

        scanned = self._scan_all()
        now_mono = time.monotonic()
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._catalog = scanned
            self._last_refresh_mono = now_mono
            self._last_refresh_iso = now_iso
            if refresh:
                self._icon_cache.clear()
            return dict(self._catalog)

    def refresh(self) -> dict[str, Any]:
        """Force immediate re-scan of application discovery sources."""
        catalog = self.get_catalog(refresh=True)
        return {
            "refreshed": True,
            "count": len(catalog),
            "available_count": sum(1 for a in catalog.values() if a.available),
            "refreshed_at": self.refreshed_at,
        }

    def get_app(self, app_id: str) -> DiscoveredApp | None:
        key = (app_id or "").strip().lower()
        if not key:
            return None
        catalog = self.get_catalog(refresh=False)
        return catalog.get(key)

    def get_icon_png_b64(self, app_id: str, size: int = 48) -> dict[str, Any]:
        """Extract a PNG icon for the given app_id, suitable for mobile UI rendering."""
        target_size = max(16, min(128, int(size)))
        key = (app_id or "").strip().lower()
        app = self.get_app(key)
        if app is None:
            raise LookupError(f"Application '{app_id}' was not found.")

        with self._lock:
            cached = self._icon_cache.get((key, target_size))
            if cached is not None:
                return dict(cached)

        candidate = app.icon_path or app.executable
        no_icon_result = {
            "app_id": key,
            "has_icon": False,
            "icon_available": False,
            "format": "PNG",
            "width": 0,
            "height": 0,
            "bytes": 0,
            "image_base64": None,
        }
        if not candidate or not Path(candidate).exists():
            with self._lock:
                self._icon_cache[(key, target_size)] = no_icon_result
            return dict(no_icon_result)

        if sys.platform != "win32":
            raise RuntimeError("Application icon extraction is only supported on Windows.")

        try:
            png_bytes = self._extract_icon_bytes_win32(candidate, app.icon_index, target_size)
        except FileNotFoundError:
            with self._lock:
                self._icon_cache[(key, target_size)] = no_icon_result
            return dict(no_icon_result)

        b64 = base64.b64encode(png_bytes).decode("ascii")
        result = {
            "app_id": key,
            "has_icon": True,
            "icon_available": True,
            "format": "PNG",
            "width": target_size,
            "height": target_size,
            "bytes": len(png_bytes),
            "image_base64": b64,
        }
        with self._lock:
            if len(self._icon_cache) > 256:
                self._icon_cache.clear()
            self._icon_cache[(key, target_size)] = result
        return dict(result)

    # ------------------------------------------------------------------
    # Scanning & Deduplication
    # ------------------------------------------------------------------
    @staticmethod
    def _resolve_builtin_executable(spec: dict[str, Any]) -> str | None:
        for cmd in spec.get("which_candidates", ()):
            found = shutil.which(cmd)
            if found:
                return found
        for raw_path in spec.get("path_candidates", ()):
            expanded = Path(os.path.expandvars(raw_path))
            if expanded.exists() and expanded.is_file():
                return str(expanded)
        return None

    def _scan_all(self) -> dict[str, DiscoveredApp]:
        entries: dict[str, DiscoveredApp] = {}
        canonical_to_id: dict[str, str] = {}

        # 1. Seed pinned built-in compatibility entries first
        for app_id, spec in BUILTIN_APP_SPECS.items():
            exe = self._resolve_builtin_executable(spec)
            avail = bool(exe and Path(exe).exists())
            entry = DiscoveredApp(
                app_id=app_id,
                display_name=spec["name"],
                executable=exe,
                available=avail,
                installed=avail,
                source="builtin",
                sources=["builtin"],
                process_names=list(spec.get("process_names", ())),
                icon_path=exe,
            )
            entries[app_id] = entry
            if exe:
                canonical_to_id[str(Path(exe).resolve()).lower()] = app_id
            for pname in spec.get("process_names", ()):
                canonical_to_id[f"proc:{pname.lower()}"] = app_id

        # 2. Gather OS discovery candidates (overridable in tests)
        candidates: list[dict[str, Any]] = []
        candidates.extend(self._scan_start_menu_shortcuts())
        candidates.extend(self._scan_registry_apps())
        candidates.extend(self._scan_start_apps_uwp())

        for cand in candidates:
            self._merge_candidate(entries, canonical_to_id, cand)

        return entries

    def _merge_candidate(
        self,
        entries: dict[str, DiscoveredApp],
        canonical_to_id: dict[str, str],
        cand: dict[str, Any],
    ) -> None:
        display_name = str(cand.get("display_name") or "").strip()
        raw_exe = cand.get("executable")
        aumid = str(cand.get("aumid") or "").strip() or None
        source = str(cand.get("source") or "discovered")
        icon_path = cand.get("icon_path")
        icon_index = int(cand.get("icon_index") or 0)
        launch_args = [str(a) for a in (cand.get("launch_args") or []) if str(a).strip()]
        working_dir = str(cand.get("working_dir") or "").strip() or None

        exe_str: str | None = None
        exe_exists = False
        if raw_exe:
            expanded = os.path.expandvars(str(raw_exe).strip().strip('"'))
            if expanded:
                try:
                    p = Path(expanded)
                    exe_exists = p.exists() and p.is_file()
                    exe_str = str(p.resolve()) if exe_exists else expanded
                except OSError:
                    exe_str = expanded

        if exe_str and _is_installer_or_untrusted_exe(exe_str) and not launch_args:
            return
        if not exe_str and not aumid:
            return
        if not display_name:
            display_name = Path(exe_str).stem if exe_str else (aumid or "Application")

        # Match existing builtin or previously seen app
        canonical_key = exe_str.lower() if exe_str else f"uwp:{aumid.lower()}"
        matched_id = canonical_to_id.get(canonical_key)
        if matched_id is None and exe_str:
            exe_name = Path(exe_str).name.lower()
            if exe_name not in _SHARED_HOST_EXES:
                matched_id = canonical_to_id.get(f"proc:{exe_name}")
        if matched_id is None and aumid and "windowscalculator" in aumid.lower():
            matched_id = "calculator"

        if matched_id and matched_id in entries:
            existing = entries[matched_id]
            if source not in existing.sources:
                existing.sources.append(source)
            if exe_exists and not existing.available:
                existing.executable = exe_str
                existing.available = True
                existing.installed = True
            if launch_args and not existing.launch_args:
                existing.launch_args = launch_args
            if working_dir and not existing.working_dir:
                existing.working_dir = working_dir
            if aumid and not existing.aumid:
                existing.aumid = aumid
                if not existing.available:
                    existing.available = True
                    existing.installed = True
            if icon_path and not existing.icon_path:
                existing.icon_path = icon_path
                existing.icon_index = icon_index
            if exe_str:
                p_name = Path(exe_str).name
                if p_name.lower() not in _SHARED_HOST_EXES and p_name.lower() not in {x.lower() for x in existing.process_names}:
                    existing.process_names.append(p_name)
            return

        app_id = _stable_app_id(canonical_key, display_name)
        if app_id in entries:
            existing = entries[app_id]
            if source not in existing.sources:
                existing.sources.append(source)
            return

        avail = exe_exists or bool(aumid)
        proc_names: list[str] = []
        if exe_str and Path(exe_str).name.lower() not in _SHARED_HOST_EXES:
            proc_names.append(Path(exe_str).name)
        elif aumid:
            proc_names.append("ApplicationFrameHost.exe")

        entries[app_id] = DiscoveredApp(
            app_id=app_id,
            display_name=display_name,
            executable=exe_str,
            aumid=aumid,
            available=avail,
            installed=avail,
            source=source,
            sources=[source],
            process_names=proc_names,
            icon_path=icon_path or (exe_str if exe_exists else None),
            icon_index=icon_index,
            launch_args=launch_args,
            working_dir=working_dir,
        )
        canonical_to_id[canonical_key] = app_id

    @staticmethod
    def _parse_lnk_shortcut(lnk_path: Path) -> tuple[str | None, str | None, int, str | None, str | None]:
        """Parse MS-SHLLINK (.lnk) binary format cleanly without in-process COM calls."""
        data = lnk_path.read_bytes()
        if len(data) < 76 or data[:4] != b"L\x00\x00\x00":
            return None, None, 0, None, None
        flags = struct.unpack_from("<I", data, 0x14)[0]
        pos = 76
        if flags & 0x01:  # HasLinkTargetIDList
            if pos + 2 > len(data):
                return None, None, 0, None, None
            idlist_len = struct.unpack_from("<H", data, pos)[0]
            pos += 2 + idlist_len

        target_path: str | None = None
        if flags & 0x02:  # HasLinkInfo
            if pos + 28 > len(data):
                return None, None, 0, None, None
            info_size, hdr_size, info_flags, _vol_off, local_off, _net_off, common_off = struct.unpack_from("<7I", data, pos)
            info_end = pos + info_size
            if (info_flags & 0x01) and info_end <= len(data):
                # Prefer Unicode path when LinkInfoHeaderSize >= 0x24
                if hdr_size >= 0x24 and pos + 0x24 <= len(data):
                    u_local_off, u_common_off = struct.unpack_from("<2I", data, pos + 0x1C)
                    if u_local_off:
                        u_start = pos + u_local_off
                        raw_u = data[u_start:info_end]
                        end_idx = raw_u.find(b"\x00\x00")
                        if end_idx != -1:
                            if end_idx % 2 == 1:
                                end_idx += 1
                            target_path = raw_u[:end_idx].decode("utf-16-le", errors="ignore")
                if not target_path and local_off:
                    a_start = pos + local_off
                    a_end = data.find(b"\x00", a_start, info_end)
                    if a_end != -1:
                        target_path = data[a_start:a_end].decode("mbcs", errors="ignore")
            pos = info_end

        icon_file: str | None = None
        icon_idx = 0
        work_dir: str | None = None
        args_str: str | None = None
        is_unicode = bool(flags & 0x80)
        for bit in (0x04, 0x08, 0x10, 0x20, 0x40):
            if not (flags & bit):
                continue
            if pos + 2 > len(data):
                break
            count = struct.unpack_from("<H", data, pos)[0]
            pos += 2
            byte_len = count * (2 if is_unicode else 1)
            raw_str = data[pos : pos + byte_len]
            pos += byte_len
            decoded = raw_str.decode("utf-16-le" if is_unicode else "mbcs", errors="ignore").strip()
            if bit == 0x10 and decoded:
                work_dir = os.path.expandvars(decoded.strip('"')) or None
            elif bit == 0x20 and decoded:
                args_str = decoded
            elif bit == 0x40:
                icon_file, icon_idx = _clean_icon_spec(decoded)
        return (target_path or None), icon_file, icon_idx, args_str, work_dir

    def _scan_start_menu_shortcuts(self) -> list[dict[str, Any]]:
        if sys.platform != "win32":
            return []
        roots = [
            Path(os.path.expandvars(r"%ProgramData%\Microsoft\Windows\Start Menu\Programs")),
            Path(os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs")),
        ]
        results: list[dict[str, Any]] = []
        for root in roots:
            if not root.exists():
                continue
            for lnk in root.rglob("*.lnk"):
                name_lower = lnk.stem.lower()
                if any(skip in name_lower for skip in _SKIP_SHORTCUT_KEYWORDS):
                    continue
                try:
                    target, icon_file, icon_idx, args_str, work_dir = self._parse_lnk_shortcut(lnk)
                    if not target or not target.lower().endswith(".exe"):
                        continue
                    resolved_exe, launch_args = _resolve_squirrel_target(target, args_str)
                    if not resolved_exe:
                        continue
                    if _is_installer_or_untrusted_exe(resolved_exe) and not launch_args:
                        continue
                    results.append(
                        {
                            "display_name": lnk.stem,
                            "executable": resolved_exe,
                            "icon_path": icon_file,
                            "icon_index": icon_idx,
                            "launch_args": launch_args,
                            "working_dir": work_dir,
                            "source": "start_menu",
                        }
                    )
                except Exception:
                    continue
        return results

    def _scan_registry_apps(self) -> list[dict[str, Any]]:
        if sys.platform != "win32":
            return []
        results: list[dict[str, Any]] = []

        app_path_roots = [
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"),
            (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"),
        ]
        for hive, subkey in app_path_roots:
            try:
                with winreg.OpenKey(hive, subkey) as key:
                    count, _, _ = winreg.QueryInfoKey(key)
                    for i in range(count):
                        try:
                            name = winreg.EnumKey(key, i)
                            with winreg.OpenKey(key, name) as entry_key:
                                val, _ = winreg.QueryValueEx(entry_key, "")
                            exe = _parse_exe_from_icon_or_cmd(str(val))
                            if exe and not _is_installer_or_untrusted_exe(exe):
                                results.append(
                                    {
                                        "display_name": Path(name).stem,
                                        "executable": exe,
                                        "source": "registry_app_paths",
                                    }
                                )
                        except OSError:
                            continue
            except OSError:
                continue

        # Note: Do NOT treat Uninstall\DisplayIcon as a launchable executable (it frequently
        # points to installers/updaters/uninstallers such as setup.exe or Update.exe).
        return results

    def _scan_start_apps_uwp(self) -> list[dict[str, Any]]:
        if sys.platform != "win32":
            return []
        ps_exe = shutil.which("powershell.exe") or shutil.which("pwsh.exe")
        if not ps_exe:
            return []
        results: list[dict[str, Any]] = []
        try:
            proc = subprocess.run(
                [
                    ps_exe,
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    "Get-StartApps | Select-Object Name,AppID | ConvertTo-Json -Compress",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=4.0,
                shell=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if sys.platform == "win32" else 0,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                return results
            parsed = json.loads(proc.stdout)
            if isinstance(parsed, dict):
                parsed = [parsed]
            if not isinstance(parsed, list):
                return results
            for item in parsed:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("Name") or "").strip()
                appid = str(item.get("AppID") or "").strip()
                if not name or not appid or any(k in name.lower() for k in _SKIP_SHORTCUT_KEYWORDS):
                    continue
                if appid.lower().endswith(".exe") or (len(appid) >= 2 and appid[1] == ":"):
                    results.append({"display_name": name, "executable": appid, "source": "start_apps"})
                elif "!" in appid:
                    results.append({"display_name": name, "aumid": appid, "source": "uwp_start_apps"})
        except Exception as exc:
            self._logger.debug("Get-StartApps discovery skipped: %s", exc)
        return results

    @staticmethod
    def _extract_icon_bytes_win32(file_path: str, icon_index: int, target_size: int) -> bytes:
        import win32api
        import win32con
        import win32gui
        import win32ui

        large_icons: list[int] = []
        small_icons: list[int] = []
        try:
            large_icons, small_icons = win32gui.ExtractIconEx(file_path, icon_index, 1)
        except Exception:
            pass

        hicon = large_icons[0] if large_icons else (small_icons[0] if small_icons else 0)
        if not hicon:
            raise FileNotFoundError(f"No embedded icon found in {file_path}")

        ico_w = max(32, win32api.GetSystemMetrics(win32con.SM_CXICON))
        ico_h = max(32, win32api.GetSystemMetrics(win32con.SM_CYICON))
        hdc_screen = None
        mfc_screen = None
        mem_dc = None
        bmp = None
        old_bmp = None
        try:
            hdc_screen = win32gui.GetDC(0)
            mfc_screen = win32ui.CreateDCFromHandle(hdc_screen)
            mem_dc = mfc_screen.CreateCompatibleDC()
            bmp = win32ui.CreateBitmap()
            bmp.CreateCompatibleBitmap(mfc_screen, ico_w, ico_h)
            old_bmp = mem_dc.SelectObject(bmp)
            mem_dc.FillSolidRect((0, 0, ico_w, ico_h), 0x000000)
            win32gui.DrawIconEx(
                mem_dc.GetSafeHdc(),
                0,
                0,
                hicon,
                ico_w,
                ico_h,
                0,
                0,
                win32con.DI_NORMAL,
            )
            bmp_bits = bmp.GetBitmapBits(True)
            img = Image.frombuffer("RGBA", (ico_w, ico_h), bmp_bits, "raw", "BGRA", 0, 1)
            if img.size != (target_size, target_size):
                img = img.resize((target_size, target_size), Image.Resampling.LANCZOS)
            buf = io.BytesIO()
            img.save(buf, format="PNG")
            return buf.getvalue()
        finally:
            if old_bmp is not None and mem_dc is not None:
                try:
                    mem_dc.SelectObject(old_bmp)
                except Exception:
                    pass
            if bmp is not None:
                try:
                    win32gui.DeleteObject(bmp.GetHandle())
                except Exception:
                    pass
            if mem_dc is not None:
                try:
                    mem_dc.DeleteDC()
                except Exception:
                    pass
            if mfc_screen is not None:
                try:
                    mfc_screen.DeleteDC()
                except Exception:
                    pass
            if hdc_screen is not None:
                try:
                    win32gui.ReleaseDC(0, hdc_screen)
                except Exception:
                    pass
            for icon in [*large_icons, *small_icons]:
                try:
                    win32gui.DestroyIcon(icon)
                except Exception:
                    pass
