"""Project registration and path-isolation manager for NEXUS."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from storage.database import Database


PROJECT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class ProjectError(Exception):
    """Base error for project management."""


class PathTraversalError(PermissionError):
    """Raised when a path attempts to escape a registered project root."""


class ProjectNotFoundError(LookupError):
    """Raised when a project is not registered or its directory is missing."""


WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


class ProjectManager:
    """Manages approved project directories and enforces strict path isolation."""

    def __init__(self, db: Database, config: Any | None = None) -> None:
        self._db = db
        self._config = config

    @staticmethod
    def validate_project_name(name: str) -> str:
        if not isinstance(name, str) or not PROJECT_NAME_RE.match(name):
            raise ProjectError(
                "Project name must be 1-64 chars, start with alphanumeric, and contain only A-Z, a-z, 0-9, '.', '_', '-'."
            )
        return name

    def register_project(self, name: str, path: str) -> dict[str, Any]:
        """Validate and register an existing directory as an approved project."""
        clean_name = self.validate_project_name(name)
        if not isinstance(path, str) or not path.strip():
            raise ProjectError("Project path must be a non-empty string.")
        raw_path = Path(path)
        if not raw_path.is_absolute():
            raise ProjectError("Project path must be an absolute path.")
        if not raw_path.exists():
            raise ProjectNotFoundError(f"Project directory does not exist: {path}")
        if not raw_path.is_dir():
            raise ProjectError(f"Project path is not a directory: {path}")

        canonical = os.path.realpath(str(raw_path))
        return self._db.insert_project(clean_name, canonical)

    def get_project(self, name: str) -> dict[str, Any]:
        """Return a registered project record, verifying its directory still exists."""
        record = self._db.get_project_by_name(name)
        if record is None:
            raise ProjectNotFoundError(f"Project '{name}' is not registered.")
        root = Path(record["path"])
        record["exists"] = root.exists() and root.is_dir()
        return record

    def list_projects(self) -> list[dict[str, Any]]:
        """List all registered projects along with disk availability status."""
        projects = self._db.list_projects()
        for proj in projects:
            root = Path(proj["path"])
            proj["exists"] = root.exists() and root.is_dir()
        return projects

    def remove_project(self, name: str) -> bool:
        """Remove a project registration (does not delete files on disk)."""
        if not self._db.delete_project(name):
            raise ProjectNotFoundError(f"Project '{name}' is not registered.")
        return True

    def resolve_project_path(
        self,
        project_name: str,
        relative_path: str = ".",
        must_exist: bool = False,
    ) -> Path:
        """Safely resolve a path relative to a registered project root.

        Prevents absolute-path overrides, '..' traversal, drive escapes, and symlink/junction escapes.
        """
        if not isinstance(relative_path, str) or "\x00" in relative_path:
            raise PathTraversalError("Invalid path.")

        project = self.get_project(project_name)
        if not project["exists"]:
            raise ProjectNotFoundError(
                f"Registered directory for project '{project_name}' is missing: {project['path']}"
            )

        root_real = Path(os.path.realpath(project["path"]))
        rel_clean = relative_path.strip() or "."
        rel_obj = Path(rel_clean)
        if rel_obj.is_absolute() or rel_obj.drive:
            raise PathTraversalError("Absolute paths are not allowed; provide a path relative to the project root.")

        # Resolve symlinks/junctions on the candidate path
        candidate_real = Path(os.path.realpath(str(root_real / rel_obj)))
        try:
            is_inside = candidate_real.is_relative_to(root_real)
        except ValueError:
            is_inside = False

        if not is_inside:
            raise PathTraversalError(
                f"Path '{relative_path}' escapes registered project root '{project_name}'."
            )

        if must_exist and not candidate_real.exists():
            raise FileNotFoundError(f"Path does not exist inside project '{project_name}': {relative_path}")

        return candidate_real

    def get_approved_browse_roots(self) -> list[Path]:
        """Return configured approved roots for direct PC file browsing."""
        if self._config is not None and getattr(self._config, "approved_browse_roots", ()):
            return [Path(os.path.realpath(str(p))) for p in self._config.approved_browse_roots]
        return [Path(os.path.realpath(str(Path.home())))]

    def _is_blocked_system_or_agent_path(self, candidate_real: Path) -> bool:
        """Block sensitive Windows system directories and PC Agent internal secret/DB paths."""
        norm = os.path.normcase(os.path.realpath(str(candidate_real)))
        if os.name == "nt":
            sys_drive = os.environ.get("SystemDrive", "C:").rstrip("\\/")
            win_dir = os.environ.get("SystemRoot", f"{sys_drive}\\Windows")
            blocked_prefixes = [
                win_dir,
                f"{sys_drive}\\Program Files",
                f"{sys_drive}\\Program Files (x86)",
                f"{sys_drive}\\ProgramData",
                f"{sys_drive}\\$Recycle.Bin",
                f"{sys_drive}\\System Volume Information",
            ]
            for prefix in blocked_prefixes:
                p_norm = os.path.normcase(os.path.realpath(prefix))
                if norm == p_norm or norm.startswith(p_norm + os.sep):
                    return True

        if self._config is not None:
            for protected_attr in ("storage_dir", "secrets_dir", "database_dir"):
                p_val = getattr(self._config, protected_attr, None)
                if p_val is not None:
                    p_norm = os.path.normcase(os.path.realpath(str(p_val)))
                    if norm == p_norm or norm.startswith(p_norm + os.sep):
                        return True
            base_dir = getattr(self._config, "base_dir", None)
            if base_dir is not None:
                env_norm = os.path.normcase(os.path.realpath(str(Path(base_dir) / ".env")))
                if norm == env_norm:
                    return True
        return False

    @staticmethod
    def _has_reserved_windows_name(rel_path: str) -> bool:
        for part in Path(rel_path).parts:
            stem = part.split(".")[0].upper()
            if stem in WINDOWS_RESERVED_NAMES:
                return True
        return False

    def resolve_browse_path(
        self,
        relative_path: str = ".",
        root_path: str | None = None,
        must_exist: bool = False,
    ) -> tuple[Path, Path]:
        """Safely resolve a path inside an approved PC browsing root."""
        if not isinstance(relative_path, str) or "\x00" in relative_path:
            raise PathTraversalError("Invalid path.")
        if self._has_reserved_windows_name(relative_path):
            raise PathTraversalError("Reserved Windows device names are not allowed.")

        approved_roots = self.get_approved_browse_roots()
        if not approved_roots:
            raise PermissionError("No approved browsing roots are configured.")

        if root_path:
            raw_root = Path(os.path.realpath(root_path))
            if not any(raw_root == r or raw_root.is_relative_to(r) for r in approved_roots):
                raise PathTraversalError(f"Browse root '{root_path}' is outside approved browsing roots.")
            active_root = raw_root
        else:
            init_dir = getattr(self._config, "initial_browse_dir", None) if self._config is not None else None
            if init_dir is not None:
                cand_root = Path(os.path.realpath(str(init_dir)))
                active_root = (
                    cand_root
                    if any(cand_root == r or cand_root.is_relative_to(r) for r in approved_roots)
                    else approved_roots[0]
                )
            else:
                active_root = approved_roots[0]

        if not active_root.exists() or not active_root.is_dir():
            raise ProjectNotFoundError(f"Approved browse root does not exist: {active_root}")

        rel_clean = relative_path.strip() or "."
        rel_obj = Path(rel_clean)
        if rel_obj.is_absolute() or rel_obj.drive:
            # Allow an absolute path ONLY if it falls strictly inside the active approved root
            cand_abs = Path(os.path.realpath(str(rel_obj)))
            if not cand_abs.is_relative_to(active_root):
                raise PathTraversalError("Path escapes approved browsing root.")
            candidate_real = cand_abs
        else:
            candidate_real = Path(os.path.realpath(str(active_root / rel_obj)))
            if not candidate_real.is_relative_to(active_root):
                raise PathTraversalError(f"Path '{relative_path}' escapes approved browsing root.")

        if self._is_blocked_system_or_agent_path(candidate_real):
            raise PathTraversalError(f"Access to protected system or agent directory is denied: {relative_path}")

        if must_exist and not candidate_real.exists():
            raise FileNotFoundError(f"Path does not exist: {relative_path}")

        return candidate_real, active_root

    def resolve_target_path(
        self,
        project_name: str | None,
        relative_path: str = ".",
        must_exist: bool = False,
        root_path: str | None = None,
    ) -> tuple[Path, Path, str]:
        """Resolve either a registered project path or (when empty/__pc__) an approved PC browse path."""
        clean_proj = (project_name or "").strip()
        if clean_proj in ("", "__pc__", "pc_root"):
            target, root = self.resolve_browse_path(
                relative_path=relative_path,
                root_path=root_path,
                must_exist=must_exist,
            )
            return target, root, "__pc__"
        target = self.resolve_project_path(clean_proj, relative_path, must_exist=must_exist)
        root = self.resolve_project_path(clean_proj, ".")
        return target, root, clean_proj

    @property
    def approved_browse_roots(self) -> list[Path]:
        return self.get_approved_browse_roots()

    def default_browse_dir(self) -> Path:
        init_dir = getattr(self._config, "initial_browse_dir", None) if self._config is not None else None
        roots = self.get_approved_browse_roots()
        if init_dir is not None:
            cand = Path(os.path.realpath(str(init_dir)))
            if not roots or any(cand == r or cand.is_relative_to(r) for r in roots):
                return cand
        return roots[0] if roots else Path.home().resolve()

    def is_path_within_approved_roots(self, path: Path) -> bool:
        real_p = Path(os.path.realpath(str(path)))
        for r in self.get_approved_browse_roots():
            if real_p == r or real_p.is_relative_to(r):
                return True
        for proj in self.list_projects():
            proj_root = Path(os.path.realpath(str(proj["path"])))
            if real_p == proj_root or real_p.is_relative_to(proj_root):
                return True
        return False
