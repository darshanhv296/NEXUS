package com.example.protocol

/**
 * REMOTE296 v2.0 Authoritative Protocol Configuration.
 *
 * Strictly aligned with Render `server.py` and Windows PC Agent (`REMOTE_296_AGENT`).
 * Transport: Outbound TLS WebSocket (`wss://arc-link-kwkq.onrender.com/ws`), UTF-8 JSON text frames
 * only (maximum 65,536 bytes per frame; binary WebSocket frames are unsupported over Render).
 */
object ProtocolConfig {
    const val APP_VERSION = "2.0.0"
    const val PROTOCOL_NAME = "REMOTE296"
    const val PROTOCOL_VERSION = "2.0"
    const val DEFAULT_RELAY_URL = "wss://arc-link-kwkq.onrender.com/ws"
    const val DEFAULT_PC_PROJECT = "__pc__"
    const val DEFAULT_TERMINAL_CWD = """C:\Users\Darshan H V"""
    const val MIN_TERMINAL_LIST_SYNC_INTERVAL_MS = 2_000L

    // Render WebSocket text message ceiling & rate limits
    const val MAX_RELAY_MESSAGE_BYTES = 65_536
    const val MAX_RATE_MESSAGES_PER_10S = 120
    const val TEMP_CONNECTION_TTL_SEC = 300L

    // Default heartbeat settings observed from Render `auth_challenge` (server values override at runtime)
    const val DEFAULT_HEARTBEAT_INTERVAL_SEC = 20
    const val DEFAULT_HEARTBEAT_TIMEOUT_SEC = 60

    // Authenticated encrypted session heartbeat (inner `auth.heartbeat` over SessionCryptoChannel)
    const val SESSION_HEARTBEAT_INTERVAL_MS = 45_000L

    // App icon prefetch throttling & app refresh debounce (prevents PC Agent rate-limit bursts)
    const val ICON_PREFETCH_BATCH_SIZE = 3
    const val ICON_PREFETCH_INTER_ITEM_DELAY_MS = 180L
    const val ICON_PREFETCH_INTER_BATCH_DELAY_MS = 900L
    const val ICON_PREFETCH_RATE_LIMIT_BACKOFF_MS = 15_000L
    const val ICON_PREFETCH_MAX_BACKOFF_MS = 60_000L
    const val MIN_APP_REFRESH_INTERVAL_MS = 2_000L
    const val WINDOW_INPUT_ACK_TIMEOUT_MS = 8_000L

    // Manual password authentication (core/manual_auth.py)
    const val MANUAL_AUTH_PBKDF2_ITERATIONS = 120_000
    const val MANUAL_AUTH_PBKDF2_SALT = "REMOTE296-MANUAL-AUTH-VERIFIER-V2"
    const val PBKDF2_KEY_LENGTH_BITS = 256
    const val MIN_PBKDF2_ITERATIONS = 100_000
    const val MAX_PBKDF2_ITERATIONS = 2_000_000

    // SessionCryptoChannel AES-256-GCM parameters (core/crypto_channel.py)
    const val AES_GCM_NONCE_BYTES = 12
    const val AES_GCM_TAG_BITS = 128
    const val INITIAL_EPOCH = 1
    const val DIR_C2P = "c2p"
    const val DIR_P2C = "p2c"
    const val DIR_BYTE_C2P: Byte = 0x01
    const val DIR_BYTE_P2C: Byte = 0x02

    // Timestamp & session windows
    const val REGISTER_TIMESTAMP_WINDOW_SEC = 120L
    const val PAIR_TIMESTAMP_WINDOW_SEC = 300L
    const val HANDSHAKE_TTL_MS = 60_000L
    const val DEFAULT_SESSION_TTL_MS = 30L * 60L * 1000L // 30 minutes

    // Shared pass.txt Dynamic 2-9-6 rotating credential parameters (core/rotating_auth.py)
    const val PASSFILE_FORMAT_VERSION = "REMOTE296-PASSFILE-2.0"
    const val PASSFILE_ROTATION_VERSION = "REMOTE296-ROT-2.0"
    const val PASSFILE_MAX_BYTES = 256 * 1024 // 256 KB
    const val PASSFILE_MAX_ENTRIES = 10_000
    const val PASSFILE_MIN_ENTRY_LENGTH = 8
    const val PASSFILE_ROTATION_INITIAL_POSITION = 2 // 1-based initial position for dynamic 2-9-6 rotation
    val PASSFILE_DYNAMIC_JUMP_OFFSETS: IntArray = intArrayOf(9, 6, 2)
    const val DEFAULT_ROTATION_PATTERN = "296"
    const val ROTATION_PATTERN_LENGTH = 3
    const val ROTATION_PATTERN_VALIDATION_ERROR =
        "Enter exactly 3 digits using numbers 1\u20139. Zero is not allowed."

    // Authentication cooldown & request throttling
    const val MAX_FAILED_PASSWORD_ATTEMPTS = 3
    const val AUTH_COOLDOWN_MS = 5L * 60L * 1000L // 300 seconds
    const val MIN_DISCOVERY_REFRESH_INTERVAL_MS = 1_500L
    const val MIN_PAIR_REQUEST_INTERVAL_MS = 2_000L

    // Safe text-frame chunking respecting Render's 65,536-byte ceiling after Base64 + AES-GCM + JSON overhead
    const val MAX_FILE_CHUNK_BYTES = 32 * 1024 // <= 32,768 bytes per v2.0 contract
    const val MAX_PLAINTEXT_BYTES_FOR_RELAY_FRAME = 47_000
    const val MAX_SCREEN_FRAME_TOTAL_BYTES = 4 * 1024 * 1024 // 4 MB max reassembled frame
    val SUPPORTED_SCREEN_FORMATS = setOf("JPEG", "JPG", "PNG", "WEBP")
    val SUPPORTED_COMMAND_CATEGORIES = setOf(
        "approved_build_test",
        "dependency_install",
        "dir",
        "git_diff",
        "git_log",
        "git_status",
        "python_module",
        "python_script",
        "pytest",
        "type"
    )
    const val DEFAULT_MOUSE_UPDATE_HZ = 30
    const val MIN_MOUSE_UPDATE_HZ = 10
    const val MAX_MOUSE_UPDATE_HZ = 60
    const val MIN_STREAM_TARGET_FPS = 1
    const val DEFAULT_STREAM_TARGET_FPS = 24
    const val MAX_STREAM_TARGET_FPS = 30

    // H.264 live video streaming constants (30 FPS max, Low 540p@20/600k, Balanced 720p@24/1000k, High 1080p@30/2200k)
    const val VIDEO_CODEC_H264 = "h264"
    const val VIDEO_MIME_AVC = "video/avc"
    const val VIDEO_DEFAULT_WIDTH = 1280
    const val VIDEO_DEFAULT_HEIGHT = 720
    const val VIDEO_DEFAULT_FPS = 24
    const val VIDEO_DEFAULT_BITRATE_KBPS = 1000
    const val VIDEO_LOW_FPS = 20
    const val VIDEO_LOW_BITRATE_KBPS = 600
    const val VIDEO_HIGH_FPS = 30
    const val VIDEO_HIGH_BITRATE_KBPS = 2200
    const val VIDEO_MIN_WIDTH = 320
    const val VIDEO_MAX_WIDTH = 1920
    const val VIDEO_MIN_HEIGHT = 240
    const val VIDEO_MAX_HEIGHT = 1080
    const val VIDEO_MIN_FPS = 5
    const val VIDEO_MAX_FPS = 30
    const val VIDEO_MIN_BITRATE_KBPS = 250
    const val VIDEO_MAX_BITRATE_KBPS = 8000
    const val VIDEO_CHUNK_THRESHOLD_BYTES = 65_536
    const val MAX_VIDEO_FRAME_TOTAL_BYTES = 4 * 1024 * 1024 // 4 MB max reassembled Annex-B AU
    const val MAX_VIDEO_CHUNKS_PER_FRAME = 256
    const val VIDEO_KEYFRAME_REQUEST_COOLDOWN_MS = 1_000L

    fun normalizeVideoWidth(width: Int): Int =
        width.coerceIn(VIDEO_MIN_WIDTH, VIDEO_MAX_WIDTH) and 1.inv()

    fun normalizeVideoHeight(height: Int): Int =
        height.coerceIn(VIDEO_MIN_HEIGHT, VIDEO_MAX_HEIGHT) and 1.inv()

    fun normalizeVideoFps(fps: Int): Int =
        fps.coerceIn(VIDEO_MIN_FPS, VIDEO_MAX_FPS)

    /**
     * Honors an incoming PC-configured FPS without raising a lower value upward,
     * while enforcing the hard 30 FPS ceiling.
     */
    fun clampIncomingVideoFps(fps: Int, fallbackFps: Int = VIDEO_DEFAULT_FPS): Int =
        if (fps > 0) fps.coerceIn(1, VIDEO_MAX_FPS) else fallbackFps.coerceIn(1, VIDEO_MAX_FPS)

    fun normalizeVideoBitrateKbps(bitrateKbps: Int): Int =
        bitrateKbps.coerceIn(VIDEO_MIN_BITRATE_KBPS, VIDEO_MAX_BITRATE_KBPS)

    fun resolveVideoProfileFps(width: Int, height: Int): Int {
        val pixels = normalizeVideoWidth(width) * normalizeVideoHeight(height)
        return when {
            pixels <= 960 * 540 -> VIDEO_LOW_FPS
            pixels <= 1280 * 720 -> VIDEO_DEFAULT_FPS
            else -> VIDEO_HIGH_FPS
        }
    }

    fun resolveVideoBitrateKbps(width: Int, height: Int, fps: Int): Int {
        val pixels = normalizeVideoWidth(width) * normalizeVideoHeight(height)
        val clampedFps = normalizeVideoFps(fps)
        val base = when {
            pixels <= 960 * 540 -> VIDEO_LOW_BITRATE_KBPS
            pixels <= 1280 * 720 -> VIDEO_DEFAULT_BITRATE_KBPS
            else -> VIDEO_HIGH_BITRATE_KBPS
        }
        val profileFps = resolveVideoProfileFps(width, height)
        val scaled = if (clampedFps < profileFps) {
            (base * (clampedFps.toDouble() / profileFps.toDouble()).coerceAtLeast(0.6)).toInt()
        } else {
            base
        }
        return normalizeVideoBitrateKbps(scaled.coerceAtMost(base))
    }
    const val NON_CRITICAL_QUEUE_HIGH_WATER_BYTES = 256L * 1024L
    const val CRITICAL_QUEUE_HIGH_WATER_BYTES = 4L * 1024L * 1024L
    const val OKHTTP_MAX_QUEUE_BYTES = 16L * 1024L * 1024L
    const val NON_CRITICAL_PACING_BURST = 16
    const val NON_CRITICAL_PACING_RATE_PER_SEC = 65.0
    const val MAX_SCROLL_NOTCHES = 50
    const val SCROLL_PIXELS_PER_NOTCH = 24f
    const val DEFAULT_BUTTON_SCROLL_NOTCHES = 3
    const val COMMAND_TIMEOUT_MS = 300_000L
    const val AUTH_TIMEOUT_MS = 20_000L
    const val PAIRING_TIMEOUT_MS = 30_000L
    const val REGISTRATION_WAIT_TIMEOUT_MS = 5_000L
    const val REQUEST_CORRELATION_TIMEOUT_MS = 30_000L
    const val LIST_REQUEST_TIMEOUT_MS = 12_000L

    /**
     * Render Relay Layer flat JSON `"type"` values (`server.py`).
     */
    object MessageType {
        const val AUTH_CHALLENGE = "auth_challenge"
        const val REGISTER_PC = "register_pc"
        const val REGISTER_APK = "register_apk"
        const val SUBSCRIBE_DEVICES = "subscribe_devices"
        const val DEVICE_LIST = "device_list"
        const val DEVICE_STATUS = "device_status"
        const val FIRST_CONNECTION_PAIRING_REQUEST = "first_connection_pairing_request"
        const val FIRST_CONNECTION_PAIRING_AUTHORIZED = "first_connection_pairing_authorized"
        const val FIRST_CONNECTION_PAIRING_REJECTED = "first_connection_pairing_rejected"
        const val SELECT_DEVICE = "select_device"
        const val CONNECT_REQUEST = "connect_request"
        const val CONNECT_ACCEPTED = "connect_accepted"
        const val CONNECT_REJECTED = "connect_rejected"
        const val ENCRYPTED_MESSAGE = "encrypted_message"
        const val HEARTBEAT = "heartbeat"
        const val DISCONNECT = "disconnect"
        const val REVOKE_DEVICE = "revoke_device"
        const val UNPAIR_DEVICE = "unpair_device"
        const val ERROR = "error"
    }

    /**
     * Phase A relay-bridged handshake/control `"relay_type"` values inside `encrypted_message.payload`.
     */
    object RelayControlType {
        const val HANDSHAKE_INITIATE = "auth.handshake.initiate"
        const val HANDSHAKE_INITIATE_RESPONSE = "auth.handshake.initiate.response"
        const val HANDSHAKE_COMPLETE = "auth.handshake.complete"
        const val HANDSHAKE_COMPLETE_RESPONSE = "auth.handshake.complete.response"
        const val PAIRING_STATUS = "auth.pairing_status"
        const val AUTH_DISCONNECT = "auth.disconnect"
    }

    /**
     * Phase B encrypted PC Agent `"action"` values inside `AgentRequest` (`gateway/local_adapter.py`).
     */
    object InnerAction {
        // Mouse
        const val MOUSE_MOVE = "mouse.move"
        const val MOUSE_MOVE_RELATIVE = "mouse.move_relative"
        const val MOUSE_CLICK = "mouse.click"
        const val MOUSE_DOUBLE_CLICK = "mouse.double_click"
        const val MOUSE_PRESS = "mouse.press"
        const val MOUSE_RELEASE = "mouse.release"
        const val MOUSE_SCROLL = "mouse.scroll"
        const val MOUSE_DRAG = "mouse.drag"
        const val MOUSE_RELEASE_ALL = "mouse.release_all"

        // Keyboard
        const val KEYBOARD_TYPE = "keyboard.type"
        const val KEYBOARD_PRESS = "keyboard.press"
        const val KEYBOARD_RELEASE = "keyboard.release"
        const val KEYBOARD_SHORTCUT = "keyboard.shortcut"
        const val KEYBOARD_RELEASE_ALL = "keyboard.release_all"

        // Desktop & Screen / H.264 Live Video
        const val DESKTOP_DISPLAY_INFO = "desktop.display_info"
        const val DESKTOP_CAPTURE = "desktop.capture"
        const val DESKTOP_STREAM_START = "desktop.stream_start"
        const val DESKTOP_STREAM_STOP = "desktop.stream_stop"
        const val VIDEO_STREAM_START = "video.stream_start"
        const val VIDEO_STREAM_STOP = "video.stream_stop"
        const val VIDEO_REQUEST_KEYFRAME = "video.request_keyframe"

        // Commands & Tasks
        const val COMMAND_LIST_TYPES = "command.list_types"
        const val COMMAND_RUN = "command.run"
        const val TASK_CANCEL = "task.cancel"
        const val TASK_STATUS = "task.status"
        const val TASK_OUTPUT = "task.output"
        const val TASK_LIST = "task.list"
        const val TASK_SEND_INPUT = "task.send_input"

        // Interactive Terminal Sessions
        const val TERMINAL_SESSION_START = "terminal.session_start"
        const val TERMINAL_INPUT = "terminal.input"
        const val TERMINAL_OUTPUT = "terminal.output"
        const val TERMINAL_LIST = "terminal.list"
        const val TERMINAL_CLOSE = "terminal.close"

        // Projects
        const val PROJECT_REGISTER = "project.register"
        const val PROJECT_LIST = "project.list"
        const val PROJECT_REMOVE = "project.remove"

        // Files & Transfers
        const val FILE_LIST = "file.list"
        const val FILE_METADATA = "file.metadata"
        const val FILE_READ = "file.read"
        const val FILE_WRITE = "file.write"
        const val FILE_MKDIR = "file.mkdir"
        const val FILE_RENAME = "file.rename"
        const val FILE_COPY = "file.copy"
        const val FILE_DELETE = "file.delete"
        const val FILE_TRANSFER_INIT = "file.transfer_init"
        const val FILE_TRANSFER_CHUNK = "file.transfer_chunk"
        const val FILE_TRANSFER_COMPLETE = "file.transfer_complete"
        const val FILE_TRANSFER_CANCEL = "file.transfer_cancel"

        // Applications, Power, Security & Status
        const val APP_LIST = "app.list"
        const val APP_REFRESH = "app.refresh"
        const val APP_ICON = "app.icon"
        const val APP_CAPTURE_WINDOW = "app.capture_window"
        const val APP_LIST_WINDOWS = "app.list_windows"
        const val APP_FOCUS = "app.focus"
        const val APP_LAUNCH = "app.launch"
        const val APP_CLOSE = "app.close"
        const val POWER_REQUEST = "power.request"
        const val POWER_EXECUTE = "power.execute"
        const val POWER_CANCEL = "power.cancel"
        const val AUTH_HEARTBEAT = "auth.heartbeat"
        const val AGENT_STATUS = "agent.status"
        const val SECURITY_EMERGENCY_STOP = "security.emergency_stop"
        const val SECURITY_PERMISSIONS = "security.permissions"
        const val SECURITY_REQUEST_CONFIRMATION = "security.request_confirmation"
    }

    /**
     * Server-pushed `EventMessage` `"event_type"` values (direction `"p2c"`).
     */
    object EventType {
        const val SCREEN_FRAME = "screen.frame"
        const val SCREEN_FRAME_CHUNK = "screen.frame_chunk"
        const val VIDEO_CONFIG = "video.config"
        const val VIDEO_FRAME = "video.frame"
        const val VIDEO_FRAME_CHUNK = "video.frame_chunk"
        const val DESKTOP_CHANGED = "desktop.changed"
        const val TASK_PROGRESS = "task.progress"
        const val TASK_COMPLETED = "task.completed"
        const val TASK_FINISHED = "task.finished"
        const val FILE_TRANSFER_PROGRESS = "file.transfer_progress"
        const val APP_STATE_CHANGED = "app.state_changed"
        const val TERMINAL_OUTPUT = "terminal.output"
        const val TERMINAL_STATE_CHANGED = "terminal.state_changed"
    }

    object DeviceAvailability {
        const val AVAILABLE = "available"
        const val BUSY = "busy"
        const val REMOTE_DISABLED = "remote_disabled"
        const val OFFLINE = "offline"
    }

    object FilePermission {
        const val FILE_READ = "FILE_READ"
        const val FILE_WRITE = "FILE_WRITE"
    }
}
