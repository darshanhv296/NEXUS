# NEXUS 296 — Render WebSocket Relay (`NEXUS_SERVER`)

![NEXUS 296 Render Relay Architecture](docs/nexus_server_architecture.png)

`NEXUS_SERVER` is a blind, zero-trust FastAPI WebSocket relay that bridges authenticated Android APK clients (`NEXUS_APK`) and Windows PC Agents (`NEXUS_PC`) across the internet without ever seeing plaintext passwords, `pass.txt`, session keys, video frames, or commands.

---

## Key Capabilities

- **Ed25519 Challenge-Response Gatekeeper:** Rejects unauthenticated `subscribe_devices` or routing attempts (`"Device must authenticate with register_pc or register_apk first."`) and enforces timestamp + nonce anti-replay.
- **Device Presence & Pairing:** Tracks `WAITING_FOR_DEVICE` PCs, forwards `first_connection_pairing_request`, and separates `unpair_device` (removes link so the same APK ID can re-pair) from `revoke_device` (permanent ban).
- **Blind Encrypted Routing:** Only relays `encrypted_message` payloads between an authenticated APK and its paired PC; enforces 64 KB frame limits and per-category rate limits.
- **Abuse & Flood Protection:** Global/per-IP connection limits, temporary connection timeouts, and strict Pydantic schema validation (`extra="forbid"`).

---

## Project Structure

```text
NEXUS_SERVER/
├── docs/nexus_server_architecture.png
├── server.py            # FastAPI WebSocket relay & SQLite device/pairing registry
├── render_start.py      # Production ASGI startup entrypoint for Render
├── requirements.txt     # Python dependencies (FastAPI, Uvicorn, Cryptography, etc.)
├── render.yaml          # Render Blueprint deployment config
├── .python-version      # Pinned Python version
├── .env.example         # Environment configuration template
├── .gitignore
└── tests/               # Relay protocol & security test suite
```

---

## Quick Start (Local or Render)

### Run Locally
```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python render_start.py
```

### Deploy on Render
1. Push `NEXUS_SERVER/` to a GitHub repository.
2. In Render, create a **New Web Service** (or **Blueprint** using `render.yaml`).
3. Set any optional environment overrides from `.env.example`, deploy, and point both `NEXUS_PC` (`RENDER_SERVER_URL`) and `NEXUS_APK` (**Relay Server URL**) to `wss://<your-service>.onrender.com/ws`.
