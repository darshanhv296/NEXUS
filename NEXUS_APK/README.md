# NEXUS 296 — Android Client (`NEXUS_APK`)

![NEXUS 296 Android Client Architecture](docs/nexus_apk_architecture.png)

NEXUS 296 Android Client is a Kotlin / Jetpack Compose application for securely viewing and controlling a Windows PC over an end-to-end encrypted WebSocket tunnel through the Render relay (`NEXUS_SERVER`).

---

## Key Capabilities

- **Multi-Layer Cryptographic Authentication:**
  - **Layer 1 (Device Identity):** Local Ed25519 keypair stored in Android Keystore (`DeviceIdentityManager`), signed `register_apk` challenge, and pinned PC public keys (`DataStore`).
  - **Layer 2 (Manual Password):** User-entered password verified via transcript-bound HMAC-SHA256 (never sent in plaintext).
  - **Layer 3 (Rotating Verification File + Pattern):** Imports `pass.txt` via Storage Access Framework (SAF) and computes one-time proofs using a user-configurable 3-digit `ROTATION_PATTERN` (digits `1–9`, e.g. `123` or `296`).
  - **Automatic Sync & Recovery:** Resets to `d1` on fresh pairing, identity rotation, or pattern change, and wraps `((position - 1) % newCount) + 1` when `pass.txt` is updated.
- **End-to-End Encrypted Session:** Ephemeral X25519 ECDH + HKDF-SHA256 + AES-256-GCM with per-direction sequence nonces and replay protection.
- **Real-Time H.264 Video Streaming:** Hardware-accelerated `MediaCodec` + `SurfaceView` (`VideoStreamDecoder`) for both **Live Desktop** and **per-HWND Live Application** streams.
- **Accurate Remote Input & Terminal:** Zoom/pan-aware coordinate mapping, Unicode & shortcut keyboard injection, and an allowlisted interactive terminal.

---

## Project Structure

```text
NEXUS_APK/
├── docs/nexus_apk_architecture.png
├── app/
│   ├── build.gradle.kts
│   └── src/main/java/com/example/
│       ├── MainActivity.kt
│       ├── control/       # H.264 stream reassembly, decoder & coordinate mapping
│       ├── crypto/        # Ed25519, X25519, AES-GCM, SAF pass.txt & rotation engine
│       ├── data/          # Remote296Repository, Room DB, DataStore prefs, WebSocket client
│       ├── protocol/      # ProtocolConfig, ProtocolCodec, AgentProtocolRouter
│       ├── service/       # Foreground connection service
│       ├── ui/            # Jetpack Compose screens & Dark/OLED/Light themes
│       └── viewmodel/     # State management
├── build.gradle.kts
├── settings.gradle.kts
├── gradle.properties
├── gradlew
└── .env.example
```

---

## Quick Start

1. Open `NEXUS_APK/` in **Android Studio** (or Google AI Studio) and sync Gradle (`compileSdk 36`).
2. Build & install the APK:
   ```bash
   ./gradlew assembleDebug
   ```
3. On the phone:
   - Open **Settings**, set the **Relay Server URL** (e.g. `wss://<your-relay>.onrender.com/ws`), import your **`pass.txt`**, and set the **3-digit Rotation Pattern** matching your PC's `.env` (`ROTATION_PATTERN`).
   - Open **Devices**, select your online PC, tap **Pair**, and enter your `MANUAL_PASSWORD` when connecting.
