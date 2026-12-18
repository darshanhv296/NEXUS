# NEXUS 296 — Windows PC Agent (`NEXUS_PC`)

![NEXUS 296 Windows PC Agent Architecture](docs/nexus_pc_architecture.png)

`NEXUS_PC` is the headless Windows host agent for NEXUS 296. It captures real-time H.264 desktop and per-window video, injects serialized keyboard/mouse input, runs an allowlisted terminal, exposes a localhost-only security console (`dashboard.html`), and bootstraps dependencies & global CLI commands from `.env`.

---

## Key Capabilities

- **Portable Single-Root Design:** All runtime paths resolve relative to the repository root (`BASE_DIR`), with zero hardcoded machine paths.
- **Auto-Bootstrap Entrypoint ([main.py](main.py)):** Scans `requirements.txt` on startup and automatically installs any missing Python packages on first run before executing commands.
- **User-Configurable Global CLI (`CLI_COMMAND_NAME` in `.env`):** Defaults to `nexus` (`nexus start`, `nexus status`, `nexus connect pending`, `nexus connect approve <apk_id>`, `nexus stop`).
- **Multi-Layer Security:**
  - Ed25519 device identity + pinned APK public keys + `unpair_device` vs permanent `revoke_device`.
  - `MANUAL_PASSWORD` HMAC proof + `pass.txt` with configurable 3-digit `ROTATION_PATTERN` in `.env`.
  - DPAPI + HMAC-SHA256 protected rotation state (`rotating_state.dpapi`), auto-reset on new device pairing or pattern change, and auto-wrap when `pass.txt` row count changes.
  - `CommandSecurityGate` default-deny allowlist for terminal/project operations.
- **Real-Time H.264 & Input:** Latest-frame-first H.264 streamer for full desktop or single `HWND` windows, plus serialized `SendInput` keyboard/mouse control.

---

## Project Structure

```text
NEXUS_PC/
├── docs/nexus_pc_architecture.png
├── main.py                # Dependency auto-installer + unified CLI entrypoint
├── agent.py               # Headless PC Agent lifecycle
├── cli.py                 # Service controller CLI (start/stop/status/connect)
├── config.py              # Root-relative configuration loader (.env)
├── dashboard.html         # Localhost-only security & activity console
├── install_global.ps1     # Creates .venv + installs global CLI from .env
├── uninstall_global.ps1   # Removes global CLI shim cleanly
├── requirements.txt       # All Python dependencies
├── .env.example           # Safe configuration template (copy to .env)
├── core/                  # Security, crypto, rotating auth, audit, permissions
├── engines/               # H.264 streamer, desktop capture, keyboard/mouse, terminal
├── gateway/               # Local adapter & strict request schemas
├── server/                # Render relay client & local API/WS servers
├── storage/               # SQLite DB & DPAPI secret storage (gitignored at runtime)
└── tests/                 # Automated security, rotation & protocol test suite
```

---

## Quick Start

1. **Configure `.env` and `pass.txt`:**
   ```powershell
   copy .env.example .env
   ```
   Edit `.env` to set:
   - `CLI_COMMAND_NAME=nexus` (or any command name you prefer)
   - `MANUAL_PASSWORD=<your-strong-secret>`
   - `ROTATION_PATTERN=123` (any 3 digits `1–9` matching your APK Settings)
   - `RENDER_ENABLED=true` and `RENDER_SERVER_URL=wss://<your-relay>.onrender.com/ws`
   - Create `pass.txt` in the root folder with 50+ random secret lines (`>= 8` chars each) and import the same file in your APK.

2. **One-click setup (creates `.venv`, installs `requirements.txt`, and registers `nexus` globally):**
   ```powershell
   python main.py
   ```
   *(Or run `powershell -ExecutionPolicy Bypass -File .\install_global.ps1` directly.)*

3. **Run from any terminal:**
   ```powershell
   nexus start
   nexus status
   nexus connect pending
   nexus connect approve <apk_id>
   nexus stop
   ```

4. **Run tests:**
   ```powershell
   .venv\Scripts\python.exe -m pytest tests -q
   ```
