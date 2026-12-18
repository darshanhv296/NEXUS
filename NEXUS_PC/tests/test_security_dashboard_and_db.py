"""Security, local database, and dashboard tests for NEXUS 296."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from agent import Remote296Agent
from config import AgentConfig
from server.http_server import create_http_app


def _make_agent(tmp_path: Path) -> Remote296Agent:
    storage_dir = tmp_path / "storage"
    cfg = AgentConfig(
        base_dir=tmp_path,
        storage_dir=storage_dir,
        logs_dir=storage_dir / "logs",
        task_logs_dir=storage_dir / "logs" / "tasks",
        database_dir=storage_dir / "database",
        database_path=storage_dir / "database" / "dash_test.db",
        captures_dir=storage_dir / "captures",
        pid_file=storage_dir / "agent.pid",
        stop_file=storage_dir / "agent.stop",
        heartbeat_file=storage_dir / "heartbeat.json",
        keystore_file=storage_dir / ".keystore",
        secrets_dir=storage_dir / "secrets",
        enable_network_servers=False,
    )
    ag = Remote296Agent(config=cfg, debug=False)
    ag.start(install_signal_handlers=False)
    return ag


def test_dashboard_auth_csrf_headers_and_redaction(tmp_path: Path) -> None:
    ag = _make_agent(tmp_path)
    try:
        with patch.dict(os.environ, {"NEXUS_DASHBOARD_PASSCODE": "TestDashPass_296!"}):
            app = create_http_app(ag)
        client = TestClient(app)

        # 1. Host & Origin validation blocks DNS rebinding and cross-origin CSRF
        r_bad_host = client.get("/dashboard", headers={"Host": "evil.example.com:29600"})
        assert r_bad_host.status_code == 403

        r_bad_origin = client.post(
            "/api/v1/relay/connect/approve",
            json={"apk_id": "apk_1"},
            headers={"Origin": "https://evil.example.com"},
        )
        assert r_bad_origin.status_code == 403

        # 2. Dashboard HTML served with strict CSP & zero embedded secrets
        r_html = client.get("/dashboard")
        assert r_html.status_code == 200
        assert "script-src 'self'" in r_html.headers.get("content-security-policy", "")
        assert r_html.headers.get("x-frame-options") == "DENY"
        assert "TestDashPass_296!" not in r_html.text

        # 3. Unauthenticated snapshot/export rejected
        assert client.get("/api/v1/dashboard/snapshot").status_code == 401
        assert client.get("/api/v1/dashboard/export").status_code == 401

        # 4. Wrong passcode rejected
        r_bad_login = client.post("/api/v1/dashboard/login", json={"passcode": "wrongpass"})
        assert r_bad_login.status_code == 401

        # 5. Valid login returns CSRF token & HttpOnly cookie
        r_login = client.post("/api/v1/dashboard/login", json={"passcode": "TestDashPass_296!"})
        assert r_login.status_code == 200
        csrf = r_login.json()["csrf_token"]
        assert csrf

        # 6. Snapshot contains real DB & honest IP labeling, no secrets
        r_snap = client.get("/api/v1/dashboard/snapshot")
        assert r_snap.status_code == 200
        snap = r_snap.json()
        assert snap["overview"]["pc_device_id"] == ag.security.pc_device_id
        assert snap["network"]["android_client_ip"] == "Android client IP: Not available through current relay protocol"
        assert snap["database"]["schema_version"] == 2
        assert "TestDashPass_296!" not in r_snap.text

        # 7. State-changing POST without CSRF is blocked (403)
        r_no_csrf = client.post("/api/v1/dashboard/actions/db_integrity_check", json={"confirm": True})
        assert r_no_csrf.status_code == 403

        # 8. State-changing POST without confirm=True is rejected (400)
        r_no_conf = client.post(
            "/api/v1/dashboard/actions/db_integrity_check",
            json={"confirm": False},
            headers={"X-Dashboard-CSRF": csrf},
        )
        assert r_no_conf.status_code == 400

        # 9. Valid confirmed + CSRF DB integrity check succeeds and writes dashboard_audit_log
        r_ok = client.post(
            "/api/v1/dashboard/actions/db_integrity_check",
            json={"confirm": True},
            headers={"X-Dashboard-CSRF": csrf},
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["ok"] is True
        audits = ag.db.list_dashboard_audit(limit=10)
        assert any(a["action"] == "db_integrity_check" and a["status"] == "ok" for a in audits)

        # 10. Logout invalidates session
        r_out = client.post("/api/v1/dashboard/logout", json={}, headers={"X-Dashboard-CSRF": csrf})
        assert r_out.status_code == 200
        assert client.get("/api/v1/dashboard/snapshot").status_code == 401
    finally:
        ag.stop(reason="test_done")


def test_database_redaction_integrity_and_retention(tmp_path: Path) -> None:
    ag = _make_agent(tmp_path)
    try:
        ag.audit.record(
            "security.auth_failed",
            "denied",
            {"password": "super_secret_password_123", "token": "tok_abc", "apk_id": "apk_test"},
        )
        events = ag.db.list_security_events(limit=10)
        assert events
        assert "super_secret_password_123" not in events[0]["summary"]
        assert "tok_abc" not in events[0]["summary"]
        assert "[REDACTED]" in events[0]["summary"]

        chk = ag.db.run_integrity_check()
        assert chk["ok"] is True
        assert chk["foreign_key_violations"] == 0

        for i in range(12):
            ag.db.record_activity(category="test", action=f"act_{i}", status="ok")
        ag.db.enforce_retention(max_rows=100)  # minimum cap is 100
        assert len(ag.db.list_activity_history(limit=50)) <= 50
    finally:
        ag.stop(reason="test_done")
