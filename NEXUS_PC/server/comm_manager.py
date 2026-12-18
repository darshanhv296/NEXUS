"""Manages HTTP (29600) and WebSocket (29601) Uvicorn servers with strict port checks."""

from __future__ import annotations

import hashlib
import logging
import socket
import ssl
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING

import uvicorn
from cryptography import x509

from config import AgentConfig, ConfigurationError
from server.http_server import create_http_app
from server.ws_server import create_ws_app

if TYPE_CHECKING:
    from agent import Remote296Agent


class PortInUseError(OSError):
    """Raised when a configured HTTP or WebSocket port is already occupied."""


def _assert_port_available(host: str, port: int, label: str) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((host, port))
    except OSError as exc:
        raise PortInUseError(
            f"{label} port {host}:{port} is already in use or cannot be bound: {exc}"
        ) from exc
    finally:
        sock.close()


def build_tls13_ssl_context(cert_path: Path, key_path: Path) -> ssl.SSLContext:
    """Create a strict TLS 1.3-only SSLContext and validate certificate & key files."""
    if not cert_path.exists() or not key_path.exists():
        raise ConfigurationError("TLS certificate or private key file does not exist.")
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        return ctx
    except ssl.SSLError as exc:
        raise ConfigurationError(f"Invalid TLS certificate or private key: {exc}") from exc


def get_tls_cert_fingerprint(cert_path: Path) -> str:
    """Return SHA-256 fingerprint of a PEM X.509 certificate for Android certificate pinning."""
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    from cryptography.hazmat.primitives import hashes

    return cert.fingerprint(hashes.SHA256()).hex()


class _TLS13UvicornConfig(uvicorn.Config):
    """Uvicorn Config subclass that enforces TLS 1.3 minimum/maximum on the live SSLContext."""

    def load(self) -> None:
        super().load()
        if self.ssl is not None:
            self.ssl.minimum_version = ssl.TLSVersion.TLSv1_3
            self.ssl.maximum_version = ssl.TLSVersion.TLSv1_3


class CommunicationManager:
    """Starts and stops the HTTP and WebSocket servers alongside the agent lifecycle."""

    def __init__(self, config: AgentConfig, agent: "Remote296Agent") -> None:
        self._config = config
        self._agent = agent
        self._logger = logging.getLogger("remote296.comm_manager")
        self._http_server: uvicorn.Server | None = None
        self._ws_server: uvicorn.Server | None = None
        self._http_thread: threading.Thread | None = None
        self._ws_thread: threading.Thread | None = None

    def start(self) -> None:
        self._config.validate_security_config()
        if not self._config.enable_network_servers:
            self._logger.info("Network servers disabled by configuration.")
            return

        host = self._config.bind_address
        _assert_port_available(host, self._config.http_port, "HTTP API")
        _assert_port_available(host, self._config.ws_port, "WebSocket")

        ssl_kwargs: dict[str, object] = {}
        if self._config.tls_enabled:
            assert self._config.tls_certfile is not None and self._config.tls_keyfile is not None
            build_tls13_ssl_context(self._config.tls_certfile, self._config.tls_keyfile)
            ssl_kwargs["ssl_certfile"] = str(self._config.tls_certfile)
            ssl_kwargs["ssl_keyfile"] = str(self._config.tls_keyfile)
            ssl_kwargs["ssl_version"] = ssl.PROTOCOL_TLS_SERVER
            ssl_kwargs["ssl_cert_reqs"] = ssl.CERT_NONE

        http_app = create_http_app(self._agent)
        ws_app = create_ws_app(self._agent)

        http_cfg = _TLS13UvicornConfig(
            app=http_app,
            host=host,
            port=self._config.http_port,
            log_level="warning",
            log_config=None,
            access_log=False,
            **ssl_kwargs,
        )
        ws_cfg = _TLS13UvicornConfig(
            app=ws_app,
            host=host,
            port=self._config.ws_port,
            log_level="warning",
            log_config=None,
            access_log=False,
            **ssl_kwargs,
        )

        self._http_server = uvicorn.Server(http_cfg)
        self._ws_server = uvicorn.Server(ws_cfg)

        self._http_thread = threading.Thread(target=self._http_server.run, name="HTTPServer", daemon=True)
        self._ws_thread = threading.Thread(target=self._ws_server.run, name="WSServer", daemon=True)

        self._http_thread.start()
        self._ws_thread.start()

        # Wait briefly for servers to start accepting
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if self._http_server.started and self._ws_server.started:
                break
            time.sleep(0.05)

        self._logger.info(
            "Communication servers started (HTTP=%s:%d, WS=%s:%d, TLS=%s)",
            host,
            self._config.http_port,
            host,
            self._config.ws_port,
            bool(ssl_kwargs),
        )

    def stop(self) -> None:
        for srv in (self._http_server, self._ws_server):
            if srv is not None:
                srv.should_exit = True
        for th in (self._http_thread, self._ws_thread):
            if th is not None and th.is_alive():
                th.join(timeout=3.0)
        self._logger.info("Communication servers stopped.")
