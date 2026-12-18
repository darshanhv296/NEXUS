# NEXUS

**Your devices. Your server. Your control.**

NEXUS is a security-conscious, self-hostable Android-to-Windows remote control system. It connects an Android application (`NEXUS_APK`) to a Windows PC Agent (`NEXUS_PC`) through an encrypted communication channel routed by a FastAPI WebSocket relay (`NEXUS_SERVER`) that users can host themselves.

![Android](https://img.shields.io/badge/Android-Kotlin%20%2F%20Compose-3DDC84)
![Windows](https://img.shields.io/badge/Windows-Python%203.11%2B%20%2F%20H.264-0078D6)
![Render Server](https://img.shields.io/badge/Render%20Server-FastAPI%20%2F%20WebSocket-009688)
![Encryption](https://img.shields.io/badge/Security-X25519%20%2B%20AES--256--GCM-6E56CF)
![License](https://img.shields.io/badge/License-MIT-blue)

---

## Table of Contents

1. [Project Overview](#1-project-overview)
   - [Download NEXUS APK](#download-nexus-apk)
2. [Architecture & Connection Lifecycle](#2-architecture--connection-lifecycle)
3. [Repository & File Structure](#3-repository--file-structure)
4. [Security & Cryptographic Design](#4-security--cryptographic-design)
   - [Security Assumptions & Limitations](#security-assumptions--limitations)
5. [Secure Password Generator](#5-secure-password-generator)
6. [Before You Run — Required Configuration](#6-before-you-run--required-configuration)
7. [Setup & Installation Guide](#7-setup--installation-guide)
8. [Daily Usage & CLI Commands](#8-daily-usage--cli-commands)
9. [Remote Desktop, App Streaming & Terminal](#9-remote-desktop-app-streaming--terminal)
10. [Self-Hosting Your Own Render Server](#10-self-hosting-your-own-render-server)
11. [Configuration Reference](#11-configuration-reference)
12. [Privacy & Threat Model](#12-privacy--threat-model)
13. [Testing & Verification](#13-testing--verification)
14. [Troubleshooting](#14-troubleshooting)
15. [Contributing](#15-contributing)
16. [License](#16-license)

---

## 1. Project Overview

NEXUS is designed to give users direct control over their endpoints, credentials, and server hosting instead of relying exclusively on a third-party remote-desktop broker:

- **Self-Hosted Render Server (`NEXUS_SERVER`):** Acts as a WebSocket routing bridge. Application-level encryption is designed to keep session payloads unreadable to the relay server, though the relay still observes connection metadata needed for routing.
- **Local-Authority Windows Host (`NEXUS_PC`):** The Windows PC Agent performs local authentication, device authorization, rotating credential verification, and allowlisted terminal validation before executing protected operations.
- **Android Client (`NEXUS_APK`):** A Kotlin / Jetpack Compose application with hardware `MediaCodec` H.264 decoding, Android Keystore device identity, and zoom/pan-aware remote input.

---

## Download NEXUS APK

[Download NEXUS for Android](https://drive.google.com/drive/folders/1szbQ_iR1lMCibjqUOnLE3rJHOdVmEsbd?usp=sharing)

This link opens the official NEXUS APK download folder on Google Drive.

1. Open the Google Drive link above.
2. Select the available APK release.
3. Download the `.apk` file to your Android device.
4. Allow installation from the relevant source (browser/file manager) if Android requests permission.
5. Install and open **NEXUS**.
6. Configure your own Render server URL and authentication credentials (`password.txt`, `MANUAL_PASSWORD`, and matching 3-digit `ROTATION_PATTERN`) before connecting.

- **Compatibility:** Requires **Android 7.0+ (`minSdk 24`, `targetSdk 36`)**.
- **Server & PC Requirement:** You need a separately configured and running **NEXUS PC Agent (`NEXUS_PC`)** and **NEXUS Render Server (`NEXUS_SERVER`)** to use remote-control features.

---

## 2. Architecture & Connection Lifecycle

![NEXUS Android](docs/assets/nexus-apk.png)
![NEXUS Render Server](docs/assets/nexus-server.png)
![NEXUS PC](docs/assets/nexus-pc.png)

```mermaid
flowchart LR
    A["Android App (NEXUS_APK)<br/>Ed25519 Keystore + MediaCodec H.264"] <-- "WSS (TLS) + AES-256-GCM Payloads" --> R["Render Server (NEXUS_SERVER)<br/>FastAPI WebSocket Routing Bridge"]
    R <-- "WSS (TLS) + AES-256-GCM Payloads" --> P["Windows PC Agent (NEXUS_PC)<br/>FFmpeg H.264 + DPAPI + Allowlist"]
    P --> W["Windows Desktop, Applications, Input & Terminal"]
```

### Registration, Pairing & Session Establishment

```mermaid
sequenceDiagram
    participant APK as Android App (NEXUS_APK)
    participant Render as Render Server (NEXUS_SERVER)
    participant PC as Windows PC (NEXUS_PC)

    PC->>Render: WSS Connect -> auth_challenge -> register_pc (Ed25519 signature)
    Render-->>PC: Authenticated (WAITING_FOR_DEVICE)

    APK->>Render: WSS Connect -> auth_challenge -> register_apk (Ed25519 signature)
    Render-->>APK: Authenticated + device_list

    APK->>Render: first_connection_pairing_request (Ed25519 sig + rotating proof)
    Render->>PC: Forward pairing request
    PC->>PC: Verify Ed25519 signature, anti-replay & credential file proof
    PC->>Render: first_connection_pairing_authorized
    Render->>APK: Forward authorization (APK pins PC public key)

    APK->>PC: Encrypted Handshake (Ephemeral X25519 + Manual Password + Rotating Proof)
    PC-->>APK: AES-256-GCM Session Active (epoch=1)
```

---

## 3. Repository & File Structure

```text
NEXUS/
├── README.md                                  # Root system & setup documentation
├── LICENSE                                    # MIT License
├── docs/assets/                               # Visual architecture overview diagrams
│   ├── nexus-apk.png                          # Android client overview diagram
│   ├── nexus-server.png                       # Render server overview diagram
│   └── nexus-pc.png                           # Windows PC agent overview diagram
│
├── NEXUS_APK/                                 # Android Client (Kotlin + Jetpack Compose)
│   ├── build.gradle.kts                       # Root Gradle build configuration
│   ├── settings.gradle.kts                    # Gradle module & repository settings
│   ├── gradle.properties                      # AndroidX & Kotlin build properties
│   ├── gradlew                                # Gradle wrapper script
│   ├── .env.example                           # Optional build environment template
│   └── app/
│       ├── build.gradle.kts                   # Dependencies, compileSdk/targetSdk 36, minSdk 24
│       └── src/main/
│           ├── AndroidManifest.xml            # Network/foreground permissions & allowBackup=false
│           └── java/com/example/
│               ├── MainActivity.kt            # App entry point & Compose UI host
│               ├── control/                   # VideoStreamDecoder.kt (MediaCodec), H264StreamProtocol.kt, DesktopCoordinateMapper.kt
│               ├── crypto/                    # DeviceIdentityManager.kt (Ed25519), AuthCryptoEngine.kt (X25519/AES-GCM), PasswordFileManager.kt, RotatingAuthEngine.kt, KeystoreVault.kt
│               ├── data/                      # Remote296Repository.kt (pairing/session/stream logic), RelayWebSocketClient.kt, Room DB & DataStore prefs
│               ├── protocol/                  # ProtocolConfig.kt, ProtocolMessages.kt, AgentProtocolRouter.kt, UrlValidator.kt
│               ├── service/                   # Foreground connection service
│               ├── ui/screens/                # Compose UI screens (Dashboard, Devices, RemoteControl, LandscapeDesktop, Applications, AppOutputViewer, LiveApp, Terminal, Activity, Settings)
│               └── viewmodel/                 # Remote296ViewModel.kt (UI state holder)
│
├── NEXUS_SERVER/                              # Render WebSocket Server (Python + FastAPI)
│   ├── server.py                              # FastAPI WebSocket router, Ed25519 registration, SQLite registry & rate limits
│   ├── render_start.py                        # Production Uvicorn ASGI startup script
│   ├── render.yaml                            # Render Blueprint deployment configuration
│   ├── requirements.txt                       # Python dependencies (FastAPI, Uvicorn, Cryptography, Pydantic)
│   ├── .python-version                        # Pinned Python 3.12.16 runtime
│   ├── .env.example                           # Render server environment variable template
│   ├── .gitignore                             # Excludes .venv, .env, data/, and caches
│   └── tests/                                 # Automated Render server protocol & security tests
│
└── NEXUS_PC/                                  # Windows PC Agent (Python 3.11+ + FFmpeg)
    ├── main.py                                # 1-click bootstrap: creates .venv, installs requirements.txt & registers global CLI
    ├── agent.py                               # Headless PC agent lifecycle & engine composition
    ├── cli.py                                 # Service controller (start, stop, restart, status, logs, debug, connect)
    ├── config.py                              # Root-relative .env & runtime configuration loader
    ├── dashboard.html                         # Localhost-only (127.0.0.1) security & activity console
    ├── install_global.ps1                     # Installs custom CLI command from .env into Windows User PATH
    ├── uninstall_global.ps1                   # Cleanly removes the global CLI launcher shim
    ├── Generate-NexusPasswords.ps1            # PowerShell CSPRNG 128-char credential generator
    ├── requirements.txt                       # Required Python dependencies
    ├── pyproject.toml                         # Package metadata & CLI entry point
    ├── .env.example                           # Safe configuration template with inline guidance
    ├── .gitignore                             # Excludes .env, pass.txt, .venv/, and runtime storage/
    ├── config/
    │   └── command_allowlist.json             # Default-deny terminal command allowlist
    ├── core/
    │   ├── security.py                        # Pairing, session lifecycle & multi-layer auth verifier
    │   ├── crypto_channel.py                  # Ephemeral X25519 + HKDF-SHA256 + AES-256-GCM session channel
    │   ├── manual_auth.py                     # PBKDF2-HMAC-SHA256 manual password verifier
    │   ├── rotating_auth.py                   # Rotating credential file verifier & DPAPI state manager
    │   ├── auth_cooldown.py                   # Persistent lockout after repeated auth failures
    │   ├── command_security.py                # Enforces default-deny command validation
    │   ├── dpapi.py                           # Windows DPAPI encryption helper
    │   ├── permissions.py                     # Operation permission scopes
    │   ├── priority_queue.py                  # Prioritizes input events ahead of video frames
    │   ├── process_isolation.py               # Windows Job Object subprocess isolation
    │   ├── lifecycle.py                       # PID, heartbeat & desktop session checks
    │   └── audit.py                           # Local security & operation audit logger
    ├── engines/
    │   ├── video_streamer.py                  # Latest-frame-first FFmpeg H.264 encoder (Desktop & HWND)
    │   ├── desktop_capture.py                 # Win32 screen & window capture
    │   ├── keyboard_engine.py                 # Serialized Win32 SendInput keyboard injector
    │   ├── mouse_engine.py                    # DPI-aware mouse move, click & scroll injector
    │   ├── app_discovery.py                   # Installed Windows application discovery
    │   ├── application_manager.py             # App launch, focus, close & HWND tracking
    │   ├── terminal_manager.py                # Controlled interactive shell sessions
    │   ├── command_runner.py                  # Validated command execution runner
    │   ├── task_manager.py                    # Background task lifecycle & history
    │   ├── power_manager.py                   # Controlled shutdown/restart handler
    │   └── project_manager.py                 # Registered workspace directory manager
    ├── gateway/
    │   ├── local_adapter.py                   # Request validation & engine dispatch
    │   └── request_schema.py                  # Strict request/event schema validation
    ├── server/
    │   ├── relay_client.py                    # Persistent WSS client connecting PC to Render server
    │   ├── comm_manager.py                    # Local HTTP/WS & Render relay coordinator
    │   ├── dashboard_api.py                   # Localhost-only API backing dashboard.html
    │   ├── http_server.py                     # Local HTTP API server
    │   └── ws_server.py                       # Local WebSocket server
    ├── storage/
    │   ├── database.py                        # Thread-safe SQLite store (paired devices, sessions, audit)
    │   └── database/                          # Runtime SQLite directory (empty in repo)
    └── tests/                                 # Automated PC agent security, rotation & protocol suite
```

---

## 4. Security & Cryptographic Design

NEXUS is designed around defense-in-depth principles. Device identities and cryptographic keys are managed separately from user passwords, and security depends on correct implementation, secure configuration, endpoint integrity, and responsible credential handling rather than secrecy of the codebase:

1. **Layer 1 — Per-Device Ed25519 Identities:** The Android app and PC Agent generate separate Ed25519 keypairs locally (stored in Android Keystore and Windows DPAPI). Public keys are used to authenticate relay registration and pairing signatures.
2. **Layer 2 — Manual Password Verification:** Verified using **PBKDF2-HMAC-SHA256** (`120,000` iterations in `core/manual_auth.py`) and transcript-bound HMAC-SHA256 challenge-response proofs inside the session handshake. Raw passwords are not transmitted in plaintext.
3. **Layer 3 — Rotating Credential File & 3-Digit Pattern:** Both pairing (`process_first_connection_pairing`) and every session connection (`complete_handshake`) verify a transcript-bound HMAC proof derived from an entry in the user's shared credential file and 3-digit `ROTATION_PATTERN` (`core/rotating_auth.py`). Rotation state is persisted in `rotating_state.dpapi` (DPAPI + HMAC-SHA256 integrity) and protected by failure cooldown lockouts (`core/auth_cooldown.py`).
4. **Layer 4 — End-to-End Encrypted Session Channel:** Sessions negotiate fresh **ephemeral X25519** keys, derive separate directional 32-byte keys (`c2p` and `p2c`) via **HKDF-SHA256** bound to session/device metadata and transcript hash, and encrypt payloads with **AES-256-GCM** using 96-bit nonces (`3-byte epoch + 1-byte dir + 8-byte monotonic seq`) in `core/crypto_channel.py`. Keys are held in memory only and destroyed on disconnect.
5. **Layer 5 — Local Command & Device Controls:** Terminal operations pass through `CommandSecurityGate` (`config/command_allowlist.json`, `"default_action": "deny"`). Users can also unpair devices or permanently revoke compromised IDs (`revoke_device`).

### Security Assumptions & Limitations
- NEXUS uses multiple security mechanisms, including device identities, password verification, rotating credentials, encrypted communication, and local authorization controls. These mechanisms are designed to reduce attack surface and protect remote sessions, **but no software system can guarantee immunity from compromise**.
- **Compromised Windows PC:** Malware or an attacker with access to the Windows user session can access decrypted session data, local DPAPI-protected keys, or `.env` secrets.
- **Compromised Android Device:** Malware or an attacker controlling an unlocked phone may access app-private data, imported credentials, and active sessions.
- **Endpoint Integrity:** Transport and application-layer encryption do not protect against malware or physical compromise on either endpoint.
- **Relay Metadata Visibility:** While application payloads are encrypted end-to-end, the Render server still observes routing metadata such as device IDs, public keys, pairing state, connection timing, client IP addresses (for rate limiting), and message volume/frequency.
- **Separation of Responsibilities:** Authentication, device revocation, local authorization, and secure key storage are distinct controls; a weakness in one does not excuse misconfiguration in another.
- **Configuration & Credential Hygiene:** Weak `MANUAL_PASSWORD` values, permissive `RENDER_AUTO_APPROVE_*` settings, disabled TLS in production, or exposed credential files weaken overall security.
- **Software Vulnerabilities:** Bugs or logic flaws can exist despite cryptographic protections and automated tests; no third-party external security audit is claimed.

---

## 5. Secure Password Generator

NEXUS includes `NEXUS_PC/Generate-NexusPasswords.ps1` to generate high-entropy credential entries instead of relying on manually typed passwords.

### Implementation Details (Verified from `Generate-NexusPasswords.ps1`)
- **Cryptographically Secure RNG:** Uses `.NET System.Security.Cryptography.RandomNumberGenerator.GetInt32(0, 90)` rather than PowerShell's non-cryptographic `Get-Random`.
- **128-Character Passwords & 90-Character Alphabet:** Selects from **90 printable ASCII characters** (`33..126`, excluding `"`, `'`, `\`, and `` ` ``). Under independent uniform selection, the theoretical brute-force search space per entry is:
  $$128 \times \log_2(90) \approx 831 \text{ bits}$$
  *(Theoretical entropy describes only the search space size; it does not protect against endpoint compromise, credential file theft, or implementation bugs.)*
- **400 Unique Entries Appended per Execution:** Generates **400** unique 128-character passwords per run and **appends** them (UTF-8 without BOM) to `$PasswordFile` rather than overwriting existing entries.
- **Persistent SHA-256 Duplicate Detection & Locking:** Computes uppercase SHA-256 hashes (stored without raw passwords) in `%LOCALAPPDATA%\NEXUS\password_history.sha256`, hashes any pre-existing lines in `$PasswordFile` before generating, and acquires an exclusive file lock (`%LOCALAPPDATA%\NEXUS\generator.lock`) to prevent concurrent executions from racing.
- **Separate from PBKDF2 Auth:** The SHA-256 history file is strictly for local duplicate avoidance and does **not** replace NEXUS's PBKDF2-HMAC-SHA256 manual authentication or HMAC challenge-response proofs.

### Generator Output Path & Component Requirements
- **Output Path (`Join-Path $PSScriptRoot "password.txt"`):** Running `Generate-NexusPasswords.ps1` inside `NEXUS_PC/` appends directly to **`NEXUS_PC\password.txt`**, matching `ROTATING_PASSWORD_FILE=password.txt` in `NEXUS_PC\.env.example`. Copy that identical file to your Android device for import.
- **Distinction between generator output and endpoint validation limits:**
  - **Generator output:** `400` rows of `128` characters per run (`~50.8 KB` per run with Windows `\r\n` line endings).
  - **PC Agent requirement (`core/rotating_auth.py`):** Accepts any configured UTF-8 file with `>= 1` valid non-comment line where each trimmed entry is **`>= 8` characters**.
  - **Android APK requirement (`PasswordFileManager.kt`, `ProtocolConfig.kt`):** Enforces strict UTF-8, **`<= 256 KB`** (`262,144` bytes) total file size, **`1` to `10,000` entries**, **`>= 8` characters** per entry, and rejects duplicates or control characters.
  - **Repeated-run limit on Android:** Because each 400-entry run adds ~50.8 KB, appending more than **5 runs (~2,000 entries)** to the same `password.txt` exceeds Android's `256 KB` import limit. One run (400 entries) is sufficient; archive or replace `password.txt` if starting a new batch.

### Installation and Usage (Windows PowerShell)
Requires **Windows PowerShell 5.1+** or **PowerShell 7+** on Windows.

1. Open PowerShell in `NEXUS_PC/`:
   ```powershell
   cd NEXUS_PC
   ```
2. Record the current line count before generating (safe if the file already exists; never prints raw passwords):
   ```powershell
   $out = ".\password.txt"
   $before = if (Test-Path $out) { (Get-Content $out | Measure-Object -Line).Lines } else { 0 }
   ```
3. Run the generator script:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\Generate-NexusPasswords.ps1
   ```
4. Verify `NEXUS_PC\password.txt` exists and `400` new entries were appended without printing raw contents:
   ```powershell
   $after = if (Test-Path $out) { (Get-Content $out | Measure-Object -Line).Lines } else { 0 }
   Write-Host "Exists: $(Test-Path $out) | Before: $before | After: $after | Added: $($after - $before)"
   ```
5. Import that exact `NEXUS_PC\password.txt` file on your Android phone in **Settings**.

### Device ID and Windows Username Security Design
- Passwords are generated independently using `.NET RandomNumberGenerator`. Windows usernames and PC device IDs are **not** used as seeds for password generation.
- Device identity (`Ed25519` device keys and public `pc_id` / `apk_id` identifiers) is managed separately by NEXUS registration and authorization.
- HMAC-SHA256 in NEXUS is used for transcript-bound proofs and integrity checks, not as a substitute for CSPRNG password generation.
- Publicly discoverable identifiers (such as Windows username or PC device ID) must never be treated as secret credentials.

### Security & Privacy Warnings (Credentials & GitHub)
- **Never commit** `password.txt`, `pass.txt`, `.env` files containing real secrets, raw password history (`%LOCALAPPDATA%\NEXUS\password_history.sha256`), private keys, signing keystores, runtime SQLite databases (`*.db*`), or `storage/secrets/*.dpapi` files.
- **Verify `.gitignore` rules:** Both root `.gitignore` and `NEXUS_PC\.gitignore` exclude `password.txt`, `pass.txt`, `.env`, `*.dpapi`, and `storage/secrets/`; always confirm `git status` before pushing.
- **Restrict local access:** Protect credential files and `%LOCALAPPDATA%\NEXUS\` with Windows NTFS permissions scoped to your user account only.
- **Do not log or screenshot credentials:** Never print raw password files in logs, debugging output, terminal transcripts, or screenshots.

### Illustrative Output Format
The console displays only non-secret summary lines, and `$PasswordFile` receives 400 UTF-8 lines formatted as:

```text
[128-character generated password]
[128-character generated password]
[128-character generated password]
... (400 lines appended per execution)
```

---

## 6. Before You Run — Required Configuration

### A. Credential File (`NEXUS_PC/password.txt`)
Ensure your credential file matches `ROTATING_PASSWORD_FILE` in `.env` (UTF-8 lines, each `>= 8` characters, unique lines, `<= 256 KB` and `<= 10,000` entries for APK compatibility), and import the identical file in Android **Settings**.

### B. Required `.env` Values (`NEXUS_PC/.env`)
Copy `NEXUS_PC/.env.example` to `NEXUS_PC/.env` and configure these settings:

| Variable in `.env` | Example / What to set | Rule |
| :--- | :--- | :--- |
| `CONNECTION_MODE` | `render` | `render` for internet relay routing; `api` for local-only |
| `CLI_COMMAND_NAME` | `nexus` | Global CLI command (`2–40` chars: letters, digits, `-`, `_`) |
| `MANUAL_PASSWORD` | `YourStrongSecretPass` | Minimum **8 characters**; must match APK password prompt |
| `ROTATING_PASSWORD_FILE` | `password.txt` | Path to credential file (relative to `NEXUS_PC/` or absolute) |
| `ROTATION_PATTERN` | `123` | Exactly **3 digits from `1–9`** (`0` disallowed); must match APK Settings |
| `RENDER_ENABLED` | `true` | Enable persistent connection to `NEXUS_SERVER` |
| `RENDER_SERVER_URL` | `wss://your-app.onrender.com/ws` | Deployed `NEXUS_SERVER` WebSocket URL (`wss://...`) |
| `RENDER_DEVICE_ID` | *(optional)* | Custom PC identifier; auto-generates if omitted |

*(Keep `RENDER_AUTO_APPROVE_CONNECT=false` and `NEXUS_BIND_ADDRESS=127.0.0.1` so unapproved clients cannot auto-connect and the local dashboard stays loopback-only.)*

---

## 7. Setup & Installation Guide

### Step 1: Deploy Render Server (`NEXUS_SERVER`)
- **Render:** Push `NEXUS_SERVER/` to a repository and deploy using `NEXUS_SERVER/render.yaml` (`pip install -r requirements.txt`, `python render_start.py`, `/health` check).
- **Local:**
  ```bash
  cd NEXUS_SERVER
  python -m venv .venv
  pip install -r requirements.txt
  python render_start.py
  ```

### Step 2: Set Up Windows PC Agent (`NEXUS_PC`)
- **Prerequisites:** Windows 10/11, Python `3.11+`, and **FFmpeg** on `PATH` (for H.264 desktop/window streaming).
- **1-Click Setup:**
  ```powershell
  cd NEXUS_PC
  python main.py
  ```
  `main.py` creates `.venv`, installs `requirements.txt`, and registers your configured `CLI_COMMAND_NAME` (`nexus` by default) in Windows User `PATH`.
- **Open a new PowerShell window** to pick up the updated `PATH`.

### Step 3: Build & Configure Android App (`NEXUS_APK`)
1. Open `NEXUS_APK/` in **Android Studio** (`compileSdk 36`, `minSdk 24`, `targetSdk 36`) and build `./gradlew assembleDebug` (outputs `app/build/outputs/apk/debug/app-debug.apk`).
2. Install on your Android device and open **Settings**:
   - Enter your Render server `wss://` URL.
   - Import your credential file (`password.txt`).
   - Set the **3-digit Rotation Pattern** to match `ROTATION_PATTERN` in `NEXUS_PC/.env`.
3. On **Devices**, select your online PC, tap **Pair**, and authenticate with your `MANUAL_PASSWORD`.

---

## 8. Daily Usage & CLI Commands

After running `python main.py` once, use your configured CLI command (`nexus` by default) from any terminal:

| Command | When to run | What it does |
| :--- | :--- | :--- |
| `nexus start` | Start remote availability | Launches the background PC Agent and connects to `NEXUS_SERVER` |
| `nexus status` | Check live health | Prints PID, Render state (`WAITING_FOR_DEVICE` / connected), and paired count |
| `nexus stop` | Turn remote access off | Gracefully stops the PC Agent and closes active relay sessions |
| `nexus restart` | After editing `.env` | Stops and restarts the PC Agent so new `.env` settings apply |
| `nexus logs` | Inspect runtime behavior | Displays recent `storage/logs/agent.log` lines (`-f` to follow) |
| `nexus debug` | Troubleshoot interactively | Runs the PC Agent in foreground with live logs (`Ctrl+C` to exit) |
| `nexus connect pending` | Review incoming requests | Lists pending connection requests awaiting approval |
| `nexus connect approve <apk_id>` | Allow a waiting phone | Approves `<apk_id>` for encrypted session setup |
| `nexus connect reject <apk_id>` | Deny an unwanted request | Rejects `<apk_id>` |

To remove the global CLI shim without deleting your project or `.env`:
```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall_global.ps1
```

---

## 9. Remote Desktop, App Streaming & Terminal

- **H.264 Streaming Profiles (`engines/video_streamer.py`):**
  - `low_bandwidth`: `960x540` @ `20 fps`, `600 kbps`
  - `balanced`: `1280x720` @ `24 fps`, `1000 kbps`
  - `high_quality`: `1920x1080` @ `30 fps`, `2200 kbps`
- **Desktop & Single-Window Modes:** Supports full desktop streaming and per-`HWND` application window streaming decoded by Android `MediaCodec` (`VideoStreamDecoder.kt`).
- **Input & Terminal:** Serialized Win32 `SendInput` keyboard injection, DPI-aware mouse control, and allowlisted terminal sessions (`CommandSecurityGate`).
- **Remote File Transfer Status:** Backend `engines/file_manager.py` exists in `NEXUS_PC`, while `FilesScreen.kt` is removed in `NEXUS_APK`; remote file browsing/transfer is not an active Android UI feature.

---

## 10. Self-Hosting Your Own Render Server

- **Render Blueprint:** `NEXUS_SERVER/render.yaml` configures `render_start.py`, `/health`, and a persistent `/var/data` disk.
- **Linux VPS / Private Server:** Run `python render_start.py` (port `8000` by default) behind Nginx or Caddy terminating TLS (`wss://`), proxy WebSocket `Upgrade` / `Connection` headers, keep port `8000` bound locally behind your firewall, and configure `TRUST_PROXY_HEADERS` / `ALLOWED_WS_ORIGINS` appropriately.
- **Self-hosting note:** Operating your own server improves infrastructure control, but endpoint security, TLS certificates, firewall rules, and OS updates remain essential.

---

## 11. Configuration Reference

| Key | Purpose | Code Default / `.env.example` | Component | Sensitive |
| :--- | :--- | :--- | :--- | :---: |
| `NEXUS_ENV` | Runtime mode | `development` | PC | No |
| `CONNECTION_MODE` | `render` or `api` | `api` | PC | No |
| `CLI_COMMAND_NAME` | Global CLI command name | `nexus` | PC | No |
| `MANUAL_PASSWORD` | Layer 2 shared secret (`>= 8` chars) | *(unset)* / placeholder | PC / APK | **Yes** |
| `ROTATING_PASSWORD_FILE` | Credential file path | *(unset)* / `password.txt` in `.env.example` | PC | Ref (**file is Yes**) |
| `ROTATION_PATTERN` | 3 digits (`1–9`); **must match on PC & APK** | `123` (PC) / `296` (APK default) | PC / APK | **Yes** |
| `RENDER_ENABLED` | Enable Render relay client | `false` | PC | No |
| `RENDER_SERVER_URL` | `wss://.../ws` endpoint | *(blank)* | PC / APK | No |
| `RENDER_AUTO_APPROVE_CONNECT` | Auto-approve unknown connects | `false` | PC | Security |
| `RENDER_AUTO_APPROVE_PAIRED` | Auto-approve paired connects | `false` / `true` in `.env.example` | PC | Security |
| `NEXUS_BIND_ADDRESS` | Local API bind address | `127.0.0.1` | PC | No |
| `NEXUS_HTTP_PORT` / `NEXUS_WS_PORT` | Local API / WS ports | `29600` / `29601` | PC | No |
| `DATABASE_PATH` | SQLite registry path | `./data/nexus_relay.db` | Render Server | No |
| `MAX_MESSAGE_BYTES` | Max relay WebSocket frame bytes | `65536` | Render Server / PC | No |

---

## 12. Privacy & Threat Model

- **Stored on Android:** Local Ed25519 keypair (Keystore), imported credential file bytes (vaulted), pinned PC public keys, local Room activity history.
- **Stored on Windows:** Local Ed25519 keypair, `.env`, credential file (`password.txt` / `pass.txt`), DPAPI-protected rotation state, local SQLite audit DB, localhost `dashboard.html`.
- **Observed by Render Server:** Device IDs, Ed25519 public keys, pairing records, connection state/timing, IP addresses, and ciphertext frames (`encrypted_message`).

---

## 13. Testing & Verification

| Component | Command | Status | Observed Result |
| :--- | :--- | :--- | :--- |
| **`NEXUS_SERVER`** | `pytest tests -q` | Executed | **38 passed**, 0 failed |
| **`NEXUS_PC`** | `pytest tests -q` | Executed | **263 passed**, 2 failed (`test_04_real_windows_app_launch_and_unknown_error`, `test_08_real_win32_window_screenshot_capture` in `tests/test_nexus_windows_integration.py` — live Notepad desktop/minimized-window conditions) |
| **`NEXUS_APK`** | `./gradlew testDebugUnitTest` | Not executed in this pass | Unit/Robolectric test suites present in `app/src/test/`; requires Android SDK/Gradle environment (`gradlew.bat` not present) |

---

## 14. Troubleshooting

| Symptom | Likely Cause | Recommended Recovery |
| :--- | :--- | :--- |
| `nexus` not recognized | `python main.py` not run or old shell still open | Run `python main.py` in `NEXUS_PC/` and open a new PowerShell window |
| `auth.rotating.invalid` / Verification Mismatch | `.env` `ROTATION_PATTERN` changed without restarting PC, or credential files differ | Match `ROTATION_PATTERN` & credential file on PC and APK, then run `nexus restart` |
| `device_revoked` on pairing | APK ID was permanently revoked | Use **Rotate Device Identity** in APK Settings and re-pair |
| Stream fails to start | FFmpeg missing or Windows desktop locked/minimized | Install FFmpeg on Windows `PATH` and keep an active desktop session |

---

## 15. Contributing

1. Fork `NEXUS` and create a feature branch.
2. Run `pytest tests -q` in `NEXUS_PC` and `NEXUS_SERVER` (and `./gradlew testDebugUnitTest` in `NEXUS_APK`).
3. Changes touching cryptography, authentication, pairing, or wire schemas require cross-component verification across all three modules.
4. Never commit `.env`, `password.txt`, `pass.txt`, keystores, or runtime `storage/` data.

---

## 16. License

Licensed under the **MIT License** — see [LICENSE](LICENSE).
