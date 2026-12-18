import uvicorn

from server import app


def main() -> None:
    config = app.state.config
    config.validate_security()
    uvicorn.run(
        app,
        host=config.host,
        port=config.port,
        ws_max_size=config.max_message_bytes,
        ws_ping_interval=float(config.heartbeat_interval),
        ws_ping_timeout=float(max(config.heartbeat_timeout, 30)),
        proxy_headers=False,
        log_level="info",
    )


if __name__ == "__main__":
    main()
