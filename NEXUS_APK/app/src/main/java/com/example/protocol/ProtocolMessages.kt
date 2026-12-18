package com.example.protocol

import com.example.crypto.EncryptedEnvelopeData
import org.json.JSONArray
import org.json.JSONObject

enum class ConnectionLifecycleState(val label: String) {
    STOPPED("Service Offline"),
    CONNECTING("Connecting to Service"),
    RECONNECTING("Reconnecting to Service"),
    CONNECTED("Service Online"),
    REGISTERING("Device Recognition"),
    REGISTERED("Service Online"),
    WAITING_FOR_PC("Finding Available Computers"),
    PAIRING_REQUIRED("Approval Required"),
    AUTHENTICATION_REQUIRED("Identity Verification"),
    SESSION_ACTIVE("Secure Connection Active"),
    DISCONNECTED("Service Offline"),
    ERROR("Connection Error")
}

/**
 * Normalized user-facing session connection status guaranteed never to report
 * [CONNECTED] when the transport or encrypted session is dead.
 */
enum class SessionConnectionStatus(val label: String) {
    CONNECTED("Connected"),
    RECONNECTING("Reconnecting"),
    DISCONNECTED("Disconnected"),
    AUTHENTICATION_REQUIRED("Authentication Required")
}

/**
 * Shared 10-stage user-facing connection workflow.
 */
enum class ConnectionStage(val label: String) {
    SERVICE_OFFLINE("Service Offline"),
    CONNECTING_TO_SERVICE("Connecting to Service"),
    SERVICE_ONLINE("Service Online"),
    FINDING_COMPUTERS("Finding Available Computers"),
    SELECT_COMPUTER("Select a Computer"),
    CONNECTING_TO_COMPUTER("Connecting to Computer"),
    VERIFYING_ACCESS("Verifying Access"),
    SECURING_CONNECTION("Securing Your Connection"),
    ESTABLISHING_SESSION("Establishing Secure Session"),
    CONNECTED("Connected")
}

/**
 * 5-step automatic computer connection tracker displayed on the Dashboard.
 */
enum class ComputerConnectionStep(val stepNumber: Int, val label: String) {
    IDLE(0, "Not connected"),
    CONNECTING_TO_COMPUTER(1, "Connecting to computer"),
    VERIFYING_ACCESS(2, "Verifying access"),
    SECURING_CONNECTION(3, "Securing connection"),
    ESTABLISHING_SESSION(4, "Establishing session"),
    CONNECTED(5, "Connected")
}

/**
 * Render `auth_challenge` (`server.py:874-885`).
 * All timestamps are integer Unix epoch seconds.
 */
data class AuthChallengeMessage(
    val nonce: String,
    val connectionId: String,
    val connectionExpiresAtSec: Long,
    val serverTimeSec: Long,
    val heartbeatIntervalSec: Int,
    val heartbeatTimeoutSec: Int,
    val rawSummary: String
)

data class MonitorInfo(
    val monitorId: String,
    val name: String,
    val widthPx: Int,
    val heightPx: Int,
    val originX: Int = 0,
    val originY: Int = 0,
    val isPrimary: Boolean = false
)

/**
 * Render `device_list` / `device_status` item (`compute_pc_status_payload`, `server.py:796-824`).
 */
data class RemoteDeviceInfo(
    val deviceId: String,
    val name: String,
    val platform: String = "windows",
    val isOnline: Boolean,
    val remoteEnabled: Boolean,
    val isBusy: Boolean,
    val availabilityStatus: String, // "offline" | "remote_disabled" | "busy" | "available"
    val isPaired: Boolean,
    val lastSeenMs: Long = System.currentTimeMillis(),
    val reason: String? = null
)

data class IncomingPairRequest(
    val requestId: String,
    val deviceId: String,
    val deviceName: String,
    val platform: String,
    val fingerprint: String
)

data class RemoteFileEntry(
    val name: String,
    val path: String,
    val isDirectory: Boolean,
    val sizeBytes: Long,
    val modifiedMs: Long,
    val mimeHint: String = ""
)

data class RemoteProjectInfo(
    val name: String,
    val path: String = "",
    val description: String = ""
)

/**
 * Parsed inner payload of Render `encrypted_message` (either Phase A `relay_type` or Phase B AES-256-GCM envelope).
 */
sealed class RoutedPayload {
    data class HandshakeInitiateResponse(
        val requestId: String,
        val ok: Boolean,
        val sessionId: String?,
        val pcDeviceId: String?,
        val pcEd25519PublicKeyB64: String?,
        val pcX25519PubB64: String?,
        val serverNonce: String?,
        val pcSignatureB64: String?,
        val errorCode: String? = null,
        val errorMessage: String? = null
    ) : RoutedPayload()

    data class HandshakeCompleteResponse(
        val requestId: String,
        val ok: Boolean,
        val sessionId: String?,
        val sessionToken: String?,
        val deviceId: String?,
        val expiresAtIso: String?,
        val appEncryptionEnabled: Boolean = true,
        val outerEncryptionEnabled: Boolean = false,
        val errorCode: String? = null,
        val errorMessage: String? = null
    ) : RoutedPayload()

    data class AuthDisconnectNotice(
        val sessionId: String?,
        val reason: String
    ) : RoutedPayload()

    data class EncryptedAppEnvelope(
        val envelope: EncryptedEnvelopeData
    ) : RoutedPayload()

    data class Unknown(val rawType: String) : RoutedPayload()
}

/**
 * All incoming Render Relay Layer events (`server.py`).
 */
sealed class IncomingRelayEvent {
    data class Challenge(val challenge: AuthChallengeMessage) : IncomingRelayEvent()

    data class RegisterApkResult(
        val status: String,
        val deviceId: String,
        val deviceName: String
    ) : IncomingRelayEvent()

    data class Heartbeat(val serverTimeSec: Long) : IncomingRelayEvent()

    data class DeviceList(val devices: List<RemoteDeviceInfo>) : IncomingRelayEvent()

    data class DeviceStatusUpdate(val device: RemoteDeviceInfo) : IncomingRelayEvent()

    data class FirstConnectionPairingAuthorized(
        val requestId: String,
        val apkId: String,
        val pcDeviceId: String,
        val pcPublicKeyB64: String,
        val status: String
    ) : IncomingRelayEvent()

    data class FirstConnectionPairingRejected(
        val requestId: String,
        val apkId: String,
        val pcDeviceId: String,
        val reason: String
    ) : IncomingRelayEvent()

    data class SelectDeviceResult(
        val status: String,
        val pcId: String,
        val pcPublicKeyB64: String?,
        val device: RemoteDeviceInfo?
    ) : IncomingRelayEvent()

    data class ConnectAccepted(
        val pcId: String,
        val pcName: String,
        val pcPublicKeyB64: String?,
        val payload: JSONObject?
    ) : IncomingRelayEvent()

    data class ConnectRejected(
        val pcId: String,
        val reason: String
    ) : IncomingRelayEvent()

    data class EncryptedMessage(
        val senderId: String,
        val routedPayload: RoutedPayload
    ) : IncomingRelayEvent()

    data class DisconnectedByPeer(
        val senderId: String?,
        val targetId: String?,
        val reason: String
    ) : IncomingRelayEvent()

    data class DeviceRevoked(
        val status: String,
        val deviceId: String
    ) : IncomingRelayEvent()

    data class DeviceUnpaired(
        val pcId: String?,
        val apkId: String?,
        val status: String
    ) : IncomingRelayEvent()

    data class RelayError(
        val code: String,
        val message: String,
        val deviceId: String? = null
    ) : IncomingRelayEvent()

    data class Unrecognized(val type: String) : IncomingRelayEvent()
}

/**
 * Exact REMOTE296 v2.0 JSON wire encoder and parser.
 * Follows the authoritative Render `server.py` and Windows PC `REMOTE_296_AGENT` schemas with zero legacy v1 fields.
 */
object ProtocolCodec {

    // --- Render Relay Layer Encoders ---

    /**
     * Exact `register_apk` (`RegisterAPKMessage`, `extra="forbid"`, `server.py:451-458`).
     * ONLY the 7 permitted fields are emitted.
     */
    fun encodeRegisterApk(
        deviceId: String,
        deviceName: String,
        publicKeyB64: String,
        nonce: String,
        timestampSec: Long,
        signatureB64: String
    ): String {
        return JSONObject().apply {
            put("type", ProtocolConfig.MessageType.REGISTER_APK)
            put("device_id", deviceId)
            put("device_name", deviceName.take(64).ifBlank { "Android Device" })
            put("public_key", publicKeyB64)
            put("nonce", nonce)
            put("timestamp", timestampSec)
            put("signature", signatureB64)
        }.toString()
    }

    /**
     * `{"type": "subscribe_devices"}` (`server.py:472-473`).
     */
    fun encodeSubscribeDevices(): String {
        return JSONObject().apply {
            put("type", ProtocolConfig.MessageType.SUBSCRIBE_DEVICES)
        }.toString()
    }

    /**
     * `{"type": "heartbeat", "timestamp": <unix_sec>}` (`server.py:511-513`).
     */
    fun encodeHeartbeat(timestampSec: Long = System.currentTimeMillis() / 1000L): String {
        return JSONObject().apply {
            put("type", ProtocolConfig.MessageType.HEARTBEAT)
            put("timestamp", timestampSec)
        }.toString()
    }

    /**
     * `first_connection_pairing_request` (`server.py:533-543`, `security.py:445-554`).
     */
    fun encodeFirstConnectionPairingRequest(
        requestId: String,
        pcId: String,
        apkId: String,
        apkName: String,
        apkPublicKeyB64: String,
        nonce: String,
        timestampSec: Long,
        signatureB64: String,
        rotatingCredentialProofHex: String
    ): String {
        return JSONObject().apply {
            put("type", ProtocolConfig.MessageType.FIRST_CONNECTION_PAIRING_REQUEST)
            put("request_id", requestId)
            put("pc_id", pcId)
            put("apk_id", apkId)
            put("apk_name", apkName.take(64).ifBlank { "Android Device" })
            put("apk_public_key", apkPublicKeyB64)
            put("nonce", nonce)
            put("timestamp", timestampSec)
            put("signature", signatureB64)
            put("rotating_credential_proof", rotatingCredentialProofHex)
        }.toString()
    }

    /**
     * `{"type": "select_device", "pc_id": "..."}` (`server.py:482-484`).
     */
    fun encodeSelectDevice(pcId: String): String {
        return JSONObject().apply {
            put("type", ProtocolConfig.MessageType.SELECT_DEVICE)
            put("pc_id", pcId)
        }.toString()
    }

    /**
     * `{"type": "connect_request", "pc_id": "..."}` (optional `"payload"`, `server.py:487-490`).
     */
    fun encodeConnectRequest(pcId: String, payload: JSONObject? = null): String {
        return JSONObject().apply {
            put("type", ProtocolConfig.MessageType.CONNECT_REQUEST)
            put("pc_id", pcId)
            if (payload != null) {
                put("payload", payload)
            }
        }.toString()
    }

    /**
     * Render routing wrapper (`server.py:505-508`):
     * `{"type": "encrypted_message", "target_id": "{pc_id}", "payload": <inner_obj>}`
     */
    fun encodeEncryptedMessage(targetId: String, payload: JSONObject): String {
        return JSONObject().apply {
            put("type", ProtocolConfig.MessageType.ENCRYPTED_MESSAGE)
            put("target_id", targetId)
            put("payload", payload)
        }.toString()
    }

    /**
     * Clean Render disconnect (`server.py` Section 13):
     * `{"type": "disconnect", "target_id": "{pc_id}", "reason": "client_disconnect"}`
     */
    fun encodeDisconnect(targetId: String, reason: String = "client_disconnect"): String {
        return JSONObject().apply {
            put("type", ProtocolConfig.MessageType.DISCONNECT)
            put("target_id", targetId)
            put("reason", reason)
        }.toString()
    }

    /**
     * Unpair device (`server.py` Section 13).
     */
    fun encodeUnpairDevice(pcId: String, apkId: String): String {
        return JSONObject().apply {
            put("type", ProtocolConfig.MessageType.UNPAIR_DEVICE)
            put("pc_id", pcId)
            put("apk_id", apkId)
        }.toString()
    }

    // --- Phase A: Relay-Bridged Handshake & Session Control Inner Payloads ---

    fun buildHandshakeInitiatePayload(requestId: String, clientNonce: String): JSONObject {
        return JSONObject().apply {
            put("relay_type", ProtocolConfig.RelayControlType.HANDSHAKE_INITIATE)
            put("request_id", requestId)
            put("client_nonce", clientNonce)
        }
    }

    fun buildHandshakeCompletePayload(
        requestId: String,
        sessionId: String,
        clientX25519PubB64: String,
        clientSignatureB64: String,
        encryptedCredentials: EncryptedEnvelopeData
    ): JSONObject {
        return JSONObject().apply {
            put("relay_type", ProtocolConfig.RelayControlType.HANDSHAKE_COMPLETE)
            put("request_id", requestId)
            put("session_id", sessionId)
            put("client_x25519_pub_b64", clientX25519PubB64)
            put("client_signature_b64", clientSignatureB64)
            put("encrypted_credentials", encryptedCredentials.toJson())
        }
    }

    fun buildAuthDisconnectPayload(sessionId: String): JSONObject {
        return JSONObject().apply {
            put("relay_type", ProtocolConfig.RelayControlType.AUTH_DISCONNECT)
            put("session_id", sessionId)
        }
    }

    // --- Phase B: Encrypted PC Agent Request Builder (`AgentRequest`, Section 12) ---

    fun buildAgentRequest(
        requestId: String,
        sessionId: String,
        action: String,
        payload: Map<String, Any?> = emptyMap(),
        confirmationToken: String? = null
    ): JSONObject {
        val inner = JSONObject()
        payload.forEach { (k, v) ->
            when (v) {
                null -> Unit
                is List<*> -> {
                    val arr = JSONArray()
                    v.forEach { item -> if (item != null) arr.put(item) }
                    inner.put(k, arr)
                }
                is JSONObject -> inner.put(k, v)
                is JSONArray -> inner.put(k, v)
                else -> inner.put(k, v)
            }
        }
        return JSONObject().apply {
            put("protocol", ProtocolConfig.PROTOCOL_NAME)
            put("version", ProtocolConfig.PROTOCOL_VERSION)
            put("request_id", requestId)
            put("session_id", sessionId)
            put("action", action)
            put("payload", inner)
            put("confirmation_token", confirmationToken ?: JSONObject.NULL)
        }
    }

    // --- Incoming Render Wire Parser ---

    fun parseIncoming(rawText: String, nowMs: Long = System.currentTimeMillis()): IncomingRelayEvent {
        if (rawText.toByteArray(Charsets.UTF_8).size > ProtocolConfig.MAX_RELAY_MESSAGE_BYTES) {
            return IncomingRelayEvent.RelayError(
                "frame_too_large",
                "Incoming message exceeded Render 65,536-byte limit and was rejected."
            )
        }
        val json = try {
            JSONObject(rawText)
        } catch (_: Exception) {
            return IncomingRelayEvent.RelayError("malformed_json", "Invalid JSON frame received from relay.")
        }

        val type = json.optNullableString("type")
            ?: return IncomingRelayEvent.RelayError("invalid_schema", "Incoming relay message missing required 'type' field.")
        val nowSec = nowMs / 1000L

        return when (type) {
            ProtocolConfig.MessageType.AUTH_CHALLENGE -> {
                val nonce = json.optNullableString("nonce")
                val connId = json.optNullableString("connection_id")
                val serverTimeSec = json.optNullableLong("server_time")
                val connExpiresAtSec = json.optNullableLong("connection_expires_at")
                val hbInterval = (json.optNullableInt("heartbeat_interval") ?: ProtocolConfig.DEFAULT_HEARTBEAT_INTERVAL_SEC)
                    .coerceIn(5, 300)
                val hbTimeout = (json.optNullableInt("heartbeat_timeout") ?: ProtocolConfig.DEFAULT_HEARTBEAT_TIMEOUT_SEC)
                    .coerceIn(hbInterval + 5, 600)
                when {
                    nonce == null || nonce.length !in 16..128 ->
                        IncomingRelayEvent.RelayError("invalid_challenge", "auth_challenge nonce is missing or invalid length.")
                    connId == null ->
                        IncomingRelayEvent.RelayError("invalid_challenge", "auth_challenge connection_id is missing.")
                    serverTimeSec == null || serverTimeSec <= 0L || connExpiresAtSec == null || connExpiresAtSec < serverTimeSec ->
                        IncomingRelayEvent.RelayError("invalid_challenge", "auth_challenge timestamps are missing or invalid.")
                    else -> IncomingRelayEvent.Challenge(
                        AuthChallengeMessage(
                            nonce = nonce,
                            connectionId = connId,
                            connectionExpiresAtSec = connExpiresAtSec,
                            serverTimeSec = serverTimeSec,
                            heartbeatIntervalSec = hbInterval,
                            heartbeatTimeoutSec = hbTimeout,
                            rawSummary = "conn=$connId hb=${hbInterval}s/${hbTimeout}s"
                        )
                    )
                }
            }

            ProtocolConfig.MessageType.REGISTER_APK -> {
                val status = json.optNullableString("status")
                val deviceId = json.optNullableString("device_id")
                if (status == null || deviceId == null) {
                    IncomingRelayEvent.RelayError(
                        "invalid_schema",
                        "register_apk response missing required status or device_id."
                    )
                } else {
                    IncomingRelayEvent.RegisterApkResult(
                        status = status,
                        deviceId = deviceId,
                        deviceName = json.optNullableString("device_name").orEmpty()
                    )
                }
            }

            ProtocolConfig.MessageType.HEARTBEAT -> {
                IncomingRelayEvent.Heartbeat(
                    serverTimeSec = json.optNullableLong("server_time") ?: nowSec
                )
            }

            ProtocolConfig.MessageType.DEVICE_LIST -> {
                val arr = if (!json.isNull("devices")) json.optJSONArray("devices") else null
                if (arr == null) {
                    IncomingRelayEvent.RelayError("invalid_schema", "device_list missing required devices array.")
                } else {
                    val deduped = LinkedHashMap<String, RemoteDeviceInfo>()
                    for (i in 0 until arr.length()) {
                        val obj = arr.optJSONObject(i) ?: continue
                        val device = parseDevice(obj, nowMs) ?: continue
                        deduped[device.deviceId] = device
                    }
                    IncomingRelayEvent.DeviceList(deduped.values.toList())
                }
            }

            ProtocolConfig.MessageType.DEVICE_STATUS -> {
                val device = parseDevice(json, nowMs)
                if (device != null) {
                    IncomingRelayEvent.DeviceStatusUpdate(device)
                } else {
                    IncomingRelayEvent.RelayError("invalid_device", "Malformed device_status payload.")
                }
            }

            ProtocolConfig.MessageType.FIRST_CONNECTION_PAIRING_AUTHORIZED -> {
                val requestId = json.optNullableString("request_id")
                val apkId = json.optNullableString("apk_id")
                val pcDeviceId = json.optNullableString("pc_device_id")
                val pcPublicKey = json.optNullableString("pc_public_key")
                val status = json.optNullableString("status")
                if (requestId == null || apkId == null || pcDeviceId == null || pcPublicKey == null || status == null) {
                    IncomingRelayEvent.RelayError(
                        "invalid_schema",
                        "first_connection_pairing_authorized missing required field(s)."
                    )
                } else {
                    IncomingRelayEvent.FirstConnectionPairingAuthorized(
                        requestId = requestId,
                        apkId = apkId,
                        pcDeviceId = pcDeviceId,
                        pcPublicKeyB64 = pcPublicKey,
                        status = status
                    )
                }
            }

            ProtocolConfig.MessageType.FIRST_CONNECTION_PAIRING_REJECTED -> {
                val pcDeviceId = json.optNullableString("pc_device_id")
                if (pcDeviceId == null) {
                    IncomingRelayEvent.RelayError(
                        "invalid_schema",
                        "first_connection_pairing_rejected missing required pc_device_id."
                    )
                } else {
                    IncomingRelayEvent.FirstConnectionPairingRejected(
                        requestId = json.optNullableString("request_id").orEmpty(),
                        apkId = json.optNullableString("apk_id").orEmpty(),
                        pcDeviceId = pcDeviceId,
                        reason = json.optStringOrDefault("reason", "pairing_rejected")
                    )
                }
            }

            ProtocolConfig.MessageType.SELECT_DEVICE -> {
                val status = json.optNullableString("status")
                val pcId = json.optNullableString("pc_id")
                if (status == null || pcId == null) {
                    IncomingRelayEvent.RelayError("invalid_schema", "select_device missing required status or pc_id.")
                } else {
                    val devObj = json.optNullableJsonObject("device")
                    IncomingRelayEvent.SelectDeviceResult(
                        status = status,
                        pcId = pcId,
                        pcPublicKeyB64 = json.optNullableString("pc_public_key"),
                        device = devObj?.let { parseDevice(it, nowMs) }
                    )
                }
            }

            ProtocolConfig.MessageType.CONNECT_ACCEPTED -> {
                val pcId = json.optNullableString("pc_id")
                if (pcId == null) {
                    IncomingRelayEvent.RelayError("invalid_schema", "connect_accepted missing required pc_id.")
                } else {
                    IncomingRelayEvent.ConnectAccepted(
                        pcId = pcId,
                        pcName = json.optNullableString("pc_name").orEmpty(),
                        pcPublicKeyB64 = json.optNullableString("pc_public_key"),
                        payload = json.optNullableJsonObject("payload")
                    )
                }
            }

            ProtocolConfig.MessageType.CONNECT_REJECTED -> {
                val pcId = json.optNullableString("pc_id")
                if (pcId == null) {
                    IncomingRelayEvent.RelayError("invalid_schema", "connect_rejected missing required pc_id.")
                } else {
                    IncomingRelayEvent.ConnectRejected(
                        pcId = pcId,
                        reason = json.optStringOrDefault("reason", "connect_rejected")
                    )
                }
            }

            ProtocolConfig.MessageType.ENCRYPTED_MESSAGE -> {
                val senderId = json.optNullableString("sender_id")
                val payloadObj = json.optNullableJsonObject("payload")
                if (senderId == null || payloadObj == null) {
                    IncomingRelayEvent.RelayError("malformed_encrypted_message", "encrypted_message missing sender_id or payload.")
                } else {
                    IncomingRelayEvent.EncryptedMessage(
                        senderId = senderId,
                        routedPayload = parseRoutedPayload(payloadObj)
                    )
                }
            }

            ProtocolConfig.MessageType.DISCONNECT -> {
                IncomingRelayEvent.DisconnectedByPeer(
                    senderId = json.optNullableString("sender_id"),
                    targetId = json.optNullableString("target_id"),
                    reason = json.optStringOrDefault("reason", "peer_disconnected")
                )
            }

            ProtocolConfig.MessageType.REVOKE_DEVICE -> {
                val deviceId = json.optNullableString("device_id")
                if (deviceId == null) {
                    IncomingRelayEvent.RelayError("invalid_schema", "revoke_device missing required device_id.")
                } else {
                    IncomingRelayEvent.DeviceRevoked(
                        status = json.optStringOrDefault("status", "revoked"),
                        deviceId = deviceId
                    )
                }
            }

            ProtocolConfig.MessageType.UNPAIR_DEVICE -> {
                IncomingRelayEvent.DeviceUnpaired(
                    pcId = json.optNullableString("pc_id"),
                    apkId = json.optNullableString("apk_id"),
                    status = json.optStringOrDefault("status", "unpaired")
                )
            }

            ProtocolConfig.MessageType.ERROR -> {
                IncomingRelayEvent.RelayError(
                    code = json.optStringOrDefault("code", "relay_error"),
                    message = json.optStringOrDefault("message", "Relay reported an error."),
                    deviceId = json.optNullableString("device_id")
                )
            }

            else -> IncomingRelayEvent.Unrecognized(type)
        }
    }

    internal fun parseRoutedPayload(payloadObj: JSONObject): RoutedPayload {
        val relayType = payloadObj.optNullableString("relay_type")
        if (relayType != null) {
            return when (relayType) {
                ProtocolConfig.RelayControlType.HANDSHAKE_INITIATE_RESPONSE -> {
                    val ok = payloadObj.optNullableBoolean("ok") ?: false
                    val data = payloadObj.optNullableJsonObject("data")
                    val err = payloadObj.optNullableJsonObject("error")
                    RoutedPayload.HandshakeInitiateResponse(
                        requestId = payloadObj.optNullableString("request_id").orEmpty(),
                        ok = ok,
                        sessionId = data?.optNullableString("session_id"),
                        pcDeviceId = data?.optNullableString("pc_device_id"),
                        pcEd25519PublicKeyB64 = data?.optNullableString("pc_ed25519_public_key_b64"),
                        pcX25519PubB64 = data?.optNullableString("pc_x25519_pub_b64"),
                        serverNonce = data?.optNullableString("server_nonce"),
                        pcSignatureB64 = data?.optNullableString("pc_signature_b64"),
                        errorCode = err?.optNullableString("code"),
                        errorMessage = err?.optNullableString("message")
                    )
                }

                ProtocolConfig.RelayControlType.HANDSHAKE_COMPLETE_RESPONSE -> {
                    val ok = payloadObj.optNullableBoolean("ok") ?: false
                    val data = payloadObj.optNullableJsonObject("data")
                    val err = payloadObj.optNullableJsonObject("error")
                    RoutedPayload.HandshakeCompleteResponse(
                        requestId = payloadObj.optNullableString("request_id").orEmpty(),
                        ok = ok,
                        sessionId = data?.optNullableString("session_id"),
                        sessionToken = data?.optNullableString("session_token"),
                        deviceId = data?.optNullableString("device_id"),
                        expiresAtIso = data?.optNullableString("expires_at"),
                        appEncryptionEnabled = data?.optNullableBoolean("app_encryption_enabled") ?: true,
                        outerEncryptionEnabled = data?.optNullableBoolean("outer_encryption_enabled") ?: false,
                        errorCode = err?.optNullableString("code"),
                        errorMessage = err?.optNullableString("message")
                    )
                }

                ProtocolConfig.RelayControlType.AUTH_DISCONNECT -> {
                    RoutedPayload.AuthDisconnectNotice(
                        sessionId = payloadObj.optNullableString("session_id"),
                        reason = payloadObj.optStringOrDefault("reason", "Session closed by computer.")
                    )
                }

                else -> RoutedPayload.Unknown(relayType)
            }
        }

        val envelope = EncryptedEnvelopeData.fromJson(payloadObj)
        return if (envelope != null) {
            RoutedPayload.EncryptedAppEnvelope(envelope)
        } else {
            RoutedPayload.Unknown(payloadObj.optNullableString("type") ?: "unknown")
        }
    }

    private fun parseDevice(obj: JSONObject, nowMs: Long): RemoteDeviceInfo? {
        val id = obj.optNullableString("device_id") ?: return null
        val online = obj.optNullableBoolean("online") ?: false
        val remoteEnabled = obj.optNullableBoolean("remote_enabled") ?: false
        val busy = obj.optNullableBoolean("busy") ?: false
        val status = obj.optNullableString("status") ?: when {
            !online -> ProtocolConfig.DeviceAvailability.OFFLINE
            !remoteEnabled -> ProtocolConfig.DeviceAvailability.REMOTE_DISABLED
            busy -> ProtocolConfig.DeviceAvailability.BUSY
            else -> ProtocolConfig.DeviceAvailability.AVAILABLE
        }
        return RemoteDeviceInfo(
            deviceId = id,
            name = obj.optNullableString("device_name") ?: id,
            platform = obj.optStringOrDefault("platform", "windows"),
            isOnline = online,
            remoteEnabled = remoteEnabled,
            isBusy = busy,
            availabilityStatus = status,
            isPaired = obj.optNullableBoolean("paired") ?: false,
            lastSeenMs = nowMs,
            reason = obj.optNullableString("reason")
        )
    }
}

/**
 * Shared null-safe string accessor for Android `org.json.JSONObject`.
 *
 * Unlike `JSONObject.optString(key)` — which converts explicit JSON `null` (`JSONObject.NULL`)
 * into the literal string `"null"` — returns Kotlin `null` when [key] is missing, explicitly
 * JSON `null`, non-string, or blank after trimming.
 */
fun JSONObject.optNullableString(key: String): String? {
    if (!has(key) || isNull(key)) return null
    val raw = opt(key) ?: return null
    if (raw === JSONObject.NULL) return null
    val str = raw as? String ?: return null
    return str.trim().takeIf { it.isNotEmpty() }
}

/**
 * Null-safe string accessor returning [default] when [key] is missing, JSON `null`,
 * non-string, or blank — never returning `"null"` for JSON `null`.
 */
fun JSONObject.optStringOrDefault(key: String, default: String): String =
    optNullableString(key) ?: default

/**
 * Null-safe JSONObject accessor returning `null` when [key] is missing, JSON `null`,
 * or not a JSON object.
 */
fun JSONObject.optNullableJsonObject(key: String): JSONObject? {
    if (!has(key) || isNull(key)) return null
    return optJSONObject(key)
}

/**
 * Null-safe Boolean accessor returning `null` when [key] is missing, JSON `null`,
 * or not a JSON boolean.
 */
fun JSONObject.optNullableBoolean(key: String): Boolean? {
    if (!has(key) || isNull(key)) return null
    return opt(key) as? Boolean
}

/**
 * Null-safe Long accessor returning `null` when [key] is missing, JSON `null`,
 * or not a JSON number.
 */
fun JSONObject.optNullableLong(key: String): Long? {
    if (!has(key) || isNull(key)) return null
    val raw = opt(key)
    return if (raw is Number) raw.toLong() else null
}

/**
 * Null-safe Int accessor returning `null` when [key] is missing, JSON `null`,
 * or not a JSON number.
 */
fun JSONObject.optNullableInt(key: String): Int? {
    if (!has(key) || isNull(key)) return null
    val raw = opt(key)
    return if (raw is Number) raw.toInt() else null
}

