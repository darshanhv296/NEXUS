"""Configuration for NEXUS Headless Windows Agent (V1)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv


BASE_DIR = Path(__file__).resolve().parent


class ConfigurationError(ValueError):
    """Raised when security configuration is invalid or unsafe."""


def _parse_bool(val: str | None, default: bool) -> bool:
    if val is None or val.strip() == "":
        return default
    return val.strip().lower() in ("1", "true", "yes", "on", "enabled")


def _resolve_project_path(root: Path, raw_path: str) -> Path:
    p = Path(raw_path)
    return p.resolve() if p.is_absolute() else (root / p).resolve()


@dataclass
class AgentConfig:
    """Runtime configuration for the NEXUS local agent.

    Note: No secrets, cryptographic keys, or remote network endpoints are stored here
    in V1. Future 296-STP transport configuration will live outside this file.
    """

    base_dir: Path = field(default_factory=lambda: BASE_DIR)
    storage_dir: Path = field(default_factory=lambda: BASE_DIR / "storage")
    logs_dir: Path = field(default_factory=lambda: BASE_DIR / "storage" / "logs")
    task_logs_dir: Path = field(default_factory=lambda: BASE_DIR / "storage" / "logs" / "tasks")
    database_dir: Path = field(default_factory=lambda: BASE_DIR / "storage" / "database")
    database_path: Path = field(default_factory=lambda: BASE_DIR / "storage" / "database" / "remote296.db")
    captures_dir: Path = field(default_factory=lambda: BASE_DIR / "storage" / "captures")

    pid_file: Path = field(default_factory=lambda: BASE_DIR / "storage" / "agent.pid")
    stop_file: Path = field(default_factory=lambda: BASE_DIR / "storage" / "agent.stop")
    heartbeat_file: Path = field(default_factory=lambda: BASE_DIR / "storage" / "heartbeat.json")

    # Lifecycle & performance
    heartbeat_interval_sec: float = 2.0
    event_queue_maxsize: int = 256
    log_max_bytes: int = 5 * 1024 * 1024
    log_backup_count: int = 5

    # Desktop capture defaults
    capture_max_width: int = 1920
    capture_max_height: int = 1080
    capture_jpeg_quality: int = 75
    capture_min_interval_sec: float = 0.25

    # Command & task defaults
    default_command_timeout_sec: int = 300
    max_command_timeout_sec: int = 3600
    max_concurrent_tasks: int = 4
    max_text_file_read_bytes: int = 2 * 1024 * 1024  # 2 MB
    max_task_output_preview_chars: int = 16384
    file_chunk_size_bytes: int = 65536  # 64 KB
    max_file_transfer_bytes: int = 50 * 1024 * 1024  # 50 MB
    max_active_file_transfers: int = 2
    file_transfer_timeout_sec: int = 120

    # Security & confirmation defaults
    confirmation_ttl_sec: int = 120
    power_default_delay_sec: int = 20
    power_min_delay_sec: int = 5
    power_max_delay_sec: int = 300

    # Input defaults
    input_enabled_on_start: bool = True

    # V2 Communication Server (defaults to localhost; configurable ports)
    bind_address: str = "127.0.0.1"
    http_port: int = 29600
    ws_port: int = 29601
    enable_network_servers: bool = True
    tls_certfile: Path | None = None
    tls_keyfile: Path | None = None
    keystore_file: Path = field(default_factory=lambda: BASE_DIR / "storage" / ".keystore")
    secrets_dir: Path = field(default_factory=lambda: BASE_DIR / "storage" / "secrets")

    # V2 Security & Session defaults
    env: str = "development"
    connection_mode: str = "api"  # render | lan | api
    manual_password: str = field(default="", repr=False)
    rotating_password_file: Path | None = None
    rotating_credential_mode: str = "enabled"
    rotating_policy: str = "dynamic_rotation"  # dynamic_rotation | sequential
    rotation_pattern: str = "123"
    rotating_wraparound: bool = False
    auth_max_failures: int = 3
    auth_cooldown_sec: int = 300
    device_pairing_enabled: bool = True
    device_registration_enabled: bool = True
    pairing_code_ttl_sec: int = 300
    session_ttl_sec: int = 3600
    session_rekey_sec: int = 1800
    app_encryption_enabled: bool = True
    outer_encryption_enabled: bool = False
    tls_enabled: bool = False
    render_enabled: bool = False
    render_server_url: str = ""
    render_device_id: str = ""
    render_max_message_bytes: int = 65536
    render_auto_approve_connect: bool = False
    render_auto_approve_paired: bool = False
    security_log_level: str = "INFO"
    # Legacy/control rate-limit window (seconds) and max requests per window
    rate_limit_max_requests: int = 120
    rate_limit_window_sec: int = 60
    # Category-specific traffic budgets (requests per rate_limit_category_window_sec, except control)
    rate_limit_category_window_sec: int = 10
    rate_limit_input_max_requests: int = 1200  # 120 req/s burst headroom for 60 Hz mouse/keyboard input
    rate_limit_stream_max_requests: int = 800  # 80 req/s for 60 FPS stream control/captures
    rate_limit_file_max_requests: int = 400    # 40 req/s for chunked file transfers
    rate_limit_heartbeat_max_requests: int = 60  # 6 req/s for heartbeats
    rate_limit_control_max_requests: int = 120   # per rate_limit_window_sec for auth/admin/commands

    # V2 Desktop Streaming & Bounded Queue defaults
    stream_default_fps: int = 15
    stream_max_fps: int = 60
    stream_queue_maxsize: int = 4
    outbound_queue_maxsize: int = 512
    outbound_max_screen_frames: int = 2

    # NEXUS App Discovery, Direct File Browsing, Idle & Terminal defaults
    app_discovery_cache_ttl_sec: float = 60.0
    terminal_enabled: bool = True
    terminal_require_confirmation: bool = False
    max_terminal_sessions: int = 4
    terminal_idle_timeout_sec: int = 1800
    terminal_max_buffer_chunks: int = 1000
    session_idle_timeout_sec: int = 300
    approved_browse_roots: tuple[Path, ...] = ()
    initial_browse_dir: Path | None = None

    def __post_init__(self) -> None:
        if not self.approved_browse_roots:
            try:
                self.approved_browse_roots = (Path.home().resolve(),)
            except Exception:
                self.approved_browse_roots = (self.base_dir.resolve(),)
        else:
            self.approved_browse_roots = tuple(Path(p).resolve() for p in self.approved_browse_roots)
        if self.initial_browse_dir is not None:
            self.initial_browse_dir = Path(self.initial_browse_dir).resolve()
        if self.base_dir != BASE_DIR:
            default_storage = (BASE_DIR / "storage").resolve()
            if self.storage_dir.resolve() == default_storage:
                self.storage_dir = (self.base_dir / "storage").resolve()
            if self.logs_dir.resolve() == (default_storage / "logs").resolve():
                self.logs_dir = (self.storage_dir / "logs").resolve()
            if self.task_logs_dir.resolve() == (default_storage / "logs" / "tasks").resolve():
                self.task_logs_dir = (self.logs_dir / "tasks").resolve()
            if self.database_dir.resolve() == (default_storage / "database").resolve():
                self.database_dir = (self.storage_dir / "database").resolve()
            if self.database_path.resolve() == (default_storage / "database" / "remote296.db").resolve():
                self.database_path = (self.database_dir / "remote296.db").resolve()
            if self.captures_dir.resolve() == (default_storage / "captures").resolve():
                self.captures_dir = (self.storage_dir / "captures").resolve()
            if self.pid_file.resolve() == (default_storage / "agent.pid").resolve():
                self.pid_file = (self.storage_dir / "agent.pid").resolve()
            if self.stop_file.resolve() == (default_storage / "agent.stop").resolve():
                self.stop_file = (self.storage_dir / "agent.stop").resolve()
            if self.heartbeat_file.resolve() == (default_storage / "heartbeat.json").resolve():
                self.heartbeat_file = (self.storage_dir / "heartbeat.json").resolve()
            if self.keystore_file.resolve() == (default_storage / ".keystore").resolve():
                self.keystore_file = (self.storage_dir / ".keystore").resolve()
            if self.secrets_dir.resolve() == (default_storage / "secrets").resolve():
                self.secrets_dir = (self.storage_dir / "secrets").resolve()

    def ensure_directories(self) -> None:
        """Create required runtime directories if they do not exist."""
        for directory in (
            self.storage_dir,
            self.logs_dir,
            self.task_logs_dir,
            self.database_dir,
            self.captures_dir,
            self.secrets_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)

    def validate_security_config(self) -> None:
        """Fail closed on unsafe or inconsistent security configuration without revealing secrets."""
        if self.connection_mode not in ("render", "lan", "api"):
            raise ConfigurationError("CONNECTION_MODE must be 'render', 'lan', or 'api'.")
        if self.session_ttl_sec <= 0 or self.session_rekey_sec <= 0:
            raise ConfigurationError("SESSION_TTL_SECONDS and SESSION_REKEY_SECONDS must be positive integers.")
        if self.rotating_credential_mode not in ("enabled", "disabled"):
            raise ConfigurationError("ROTATING_CREDENTIAL_MODE must be 'enabled' or 'disabled'.")
        if self.rotating_policy not in ("dynamic_rotation", "dynamic_296", "sequential"):
            raise ConfigurationError("ROTATING_POLICY must be 'dynamic_rotation' or 'sequential'.")
        if self.tls_enabled:
            if not self.tls_certfile or not self.tls_keyfile:
                raise ConfigurationError("TLS_ENABLED=true requires both TLS_CERT_PATH and TLS_KEY_PATH.")
            if not self.tls_certfile.exists() or not self.tls_keyfile.exists():
                raise ConfigurationError("Configured TLS_CERT_PATH or TLS_KEY_PATH does not exist.")
        if self.bind_address not in ("127.0.0.1", "::1", "localhost") and not self.tls_enabled:
            raise ConfigurationError(
                "Binding to a non-localhost address without TLS_ENABLED=true is prohibited."
            )
        render_active = self.render_enabled or self.connection_mode == "render"
        if render_active:
            url = self.render_server_url.strip()
            if not url:
                raise ConfigurationError("Render mode/RENDER_ENABLED=true requires a non-empty RENDER_SERVER_URL.")
            if not (url.startswith("wss://") or url.startswith("ws://")):
                raise ConfigurationError("RENDER_SERVER_URL must start with wss:// or ws://.")
            if self.env == "production" and not url.startswith("wss://"):
                raise ConfigurationError("Production Render relay connections must use wss://.")

    @classmethod
    def from_env(cls, base_dir: Path | None = None) -> "AgentConfig":
        """Build configuration with .env and environment variable overrides."""
        raw_home = (
            os.environ.get("NEXUS_BASE_DIR")
            or os.environ.get("NEXUS_HOME")
            or os.environ.get("REMOTE296_BASE_DIR")
            or os.environ.get("REMOTE296_HOME")
            or str(BASE_DIR)
        )
        root = base_dir or Path(raw_home).resolve()
        env_file = root / ".env"
        if env_file.exists():
            load_dotenv(dotenv_path=env_file, override=False)

        raw_storage = (os.environ.get("NEXUS_STORAGE_DIR") or os.environ.get("REMOTE296_STORAGE_DIR") or "").strip()
        storage = _resolve_project_path(root, raw_storage) if raw_storage else (root / "storage").resolve()
        db_dir = storage / "database"
        logs_dir = storage / "logs"
        raw_db = (os.environ.get("NEXUS_DB_PATH") or os.environ.get("REMOTE296_DB_PATH") or "").strip()
        db_path = _resolve_project_path(root, raw_db) if raw_db else (db_dir / "remote296.db").resolve()
        tls_cert = (
            os.environ.get("TLS_CERT_PATH")
            or os.environ.get("NEXUS_TLS_CERT")
            or os.environ.get("REMOTE296_TLS_CERT")
            or ""
        ).strip()
        tls_key = (
            os.environ.get("TLS_KEY_PATH")
            or os.environ.get("NEXUS_TLS_KEY")
            or os.environ.get("REMOTE296_TLS_KEY")
            or ""
        ).strip()
        rot_file = (os.environ.get("ROTATING_PASSWORD_FILE") or "").strip()
        raw_roots = (os.environ.get("APPROVED_BROWSE_ROOTS") or "").strip()
        browse_roots: tuple[Path, ...] = ()
        if raw_roots:
            sep = ";" if ";" in raw_roots else ","
            parsed = [Path(item.strip()).resolve() for item in raw_roots.split(sep) if item.strip()]
            browse_roots = tuple(parsed)
        raw_init_dir = (os.environ.get("INITIAL_BROWSE_DIR") or "").strip()
        init_browse_dir = Path(raw_init_dir).resolve() if raw_init_dir else None
        raw_idle = (
            os.environ.get("SESSION_IDLE_TIMEOUT_SECONDS")
            or os.environ.get("NEXUS_SESSION_IDLE_TIMEOUT_SEC")
            or os.environ.get("REMOTE296_SESSION_IDLE_TIMEOUT_SEC")
            or "300"
        )

        return cls(
            base_dir=root,
            storage_dir=storage,
            logs_dir=logs_dir,
            task_logs_dir=logs_dir / "tasks",
            database_dir=db_dir,
            database_path=db_path,
            captures_dir=storage / "captures",
            pid_file=storage / "agent.pid",
            stop_file=storage / "agent.stop",
            heartbeat_file=storage / "heartbeat.json",
            keystore_file=storage / ".keystore",
            secrets_dir=storage / "secrets",
            env=(os.environ.get("NEXUS_ENV") or os.environ.get("REMOTE296_ENV") or "development").strip(),
            connection_mode=os.environ.get("CONNECTION_MODE", "api").strip().lower(),
            manual_password=os.environ.get("MANUAL_PASSWORD", ""),
            rotating_password_file=_resolve_project_path(root, rot_file) if rot_file else None,
            rotating_credential_mode=os.environ.get("ROTATING_CREDENTIAL_MODE", "enabled").strip().lower(),
            rotating_policy=os.environ.get("ROTATING_POLICY", "dynamic_rotation").strip().lower(),
            rotation_pattern=os.environ.get("ROTATION_PATTERN", "123").strip(),
            rotating_wraparound=_parse_bool(os.environ.get("ROTATING_WRAPAROUND"), False),
            auth_max_failures=int(os.environ.get("AUTH_MAX_FAILURES", "3")),
            auth_cooldown_sec=int(os.environ.get("AUTH_COOLDOWN_SECONDS", "300")),
            device_pairing_enabled=_parse_bool(os.environ.get("DEVICE_PAIRING_ENABLED"), True),
            device_registration_enabled=_parse_bool(os.environ.get("DEVICE_REGISTRATION_ENABLED"), True),
            session_ttl_sec=int(os.environ.get("SESSION_TTL_SECONDS", "3600")),
            session_rekey_sec=int(os.environ.get("SESSION_REKEY_SECONDS", "1800")),
            app_encryption_enabled=_parse_bool(os.environ.get("APP_ENCRYPTION_ENABLED"), True),
            outer_encryption_enabled=_parse_bool(os.environ.get("OUTER_ENCRYPTION_ENABLED"), False),
            tls_enabled=_parse_bool(os.environ.get("TLS_ENABLED"), False),
            render_enabled=_parse_bool(os.environ.get("RENDER_ENABLED"), False),
            render_server_url=os.environ.get("RENDER_SERVER_URL", "").strip(),
            render_device_id=os.environ.get("RENDER_DEVICE_ID", "").strip(),
            render_max_message_bytes=int(os.environ.get("RENDER_MAX_MESSAGE_BYTES", "65536")),
            render_auto_approve_connect=_parse_bool(os.environ.get("RENDER_AUTO_APPROVE_CONNECT"), False),
            render_auto_approve_paired=_parse_bool(os.environ.get("RENDER_AUTO_APPROVE_PAIRED"), False),
            security_log_level=os.environ.get("SECURITY_LOG_LEVEL", "INFO").strip().upper(),
            rate_limit_max_requests=max(10, int(os.environ.get("RATE_LIMIT_MAX_REQUESTS", "120"))),
            rate_limit_window_sec=max(1, int(os.environ.get("RATE_LIMIT_WINDOW_SEC", "60"))),
            rate_limit_category_window_sec=max(1, int(os.environ.get("RATE_LIMIT_CATEGORY_WINDOW_SEC", "10"))),
            rate_limit_input_max_requests=max(60, int(os.environ.get("RATE_LIMIT_INPUT_MAX_REQUESTS", "1200"))),
            rate_limit_stream_max_requests=max(30, int(os.environ.get("RATE_LIMIT_STREAM_MAX_REQUESTS", "800"))),
            rate_limit_file_max_requests=max(20, int(os.environ.get("RATE_LIMIT_FILE_MAX_REQUESTS", "400"))),
            rate_limit_heartbeat_max_requests=max(10, int(os.environ.get("RATE_LIMIT_HEARTBEAT_MAX_REQUESTS", "60"))),
            rate_limit_control_max_requests=max(10, int(os.environ.get("RATE_LIMIT_CONTROL_MAX_REQUESTS", "120"))),
            stream_default_fps=max(1, min(60, int(os.environ.get("STREAM_DEFAULT_FPS", "15")))),
            stream_max_fps=max(1, min(60, int(os.environ.get("STREAM_MAX_FPS", "60")))),
            stream_queue_maxsize=max(2, min(16, int(os.environ.get("STREAM_QUEUE_MAXSIZE", "4")))),
            outbound_queue_maxsize=max(64, min(2048, int(os.environ.get("OUTBOUND_QUEUE_MAXSIZE", "512")))),
            outbound_max_screen_frames=max(1, min(8, int(os.environ.get("OUTBOUND_MAX_SCREEN_FRAMES", "2")))),
            app_discovery_cache_ttl_sec=max(5.0, float(os.environ.get("APP_DISCOVERY_CACHE_TTL_SECONDS", "60"))),
            terminal_enabled=_parse_bool(os.environ.get("TERMINAL_ENABLED"), True),
            terminal_require_confirmation=_parse_bool(os.environ.get("TERMINAL_REQUIRE_CONFIRMATION"), False),
            max_terminal_sessions=max(1, min(16, int(os.environ.get("MAX_TERMINAL_SESSIONS", "4")))),
            terminal_idle_timeout_sec=max(60, int(os.environ.get("TERMINAL_IDLE_TIMEOUT_SECONDS", "1800"))),
            terminal_max_buffer_chunks=max(100, min(5000, int(os.environ.get("TERMINAL_MAX_BUFFER_CHUNKS", "1000")))),
            session_idle_timeout_sec=max(0, int(raw_idle)),
            approved_browse_roots=browse_roots,
            initial_browse_dir=init_browse_dir,
            bind_address=(os.environ.get("NEXUS_BIND_ADDRESS") or os.environ.get("REMOTE296_BIND_ADDRESS") or "127.0.0.1").strip(),
            http_port=int(os.environ.get("NEXUS_HTTP_PORT") or os.environ.get("REMOTE296_HTTP_PORT") or "29600"),
            ws_port=int(os.environ.get("NEXUS_WS_PORT") or os.environ.get("REMOTE296_WS_PORT") or "29601"),
            tls_certfile=_resolve_project_path(root, tls_cert) if tls_cert else None,
            tls_keyfile=_resolve_project_path(root, tls_key) if tls_key else None,
        )
