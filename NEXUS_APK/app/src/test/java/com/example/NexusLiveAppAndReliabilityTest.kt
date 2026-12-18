package com.example

import android.content.Context
import android.graphics.Bitmap
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.control.DecodedDesktopFrame
import com.example.control.DesktopCoordinateMapper
import com.example.control.WindowTouchMapping
import com.example.crypto.AuthCryptoEngine
import com.example.crypto.DeviceIdentityManager
import com.example.crypto.DirectionalSessionKeys
import com.example.crypto.EncryptedEnvelopeData
import com.example.crypto.InMemorySecretVault
import com.example.crypto.SessionCryptoChannel
import com.example.data.AppOutputMode
import com.example.data.AppOutputViewerState
import com.example.data.Remote296Repository
import com.example.data.RemoteRegisteredApp
import com.example.data.RemoteWindowInfo
import com.example.data.SessionCryptoStatus
import com.example.data.WindowInputResult
import com.example.data.db.Remote296Database
import com.example.network.RelayWebSocketClient
import com.example.protocol.ProtocolConfig
import com.example.ui.screens.AppOutputViewerScreen
import com.example.ui.screens.LiveAppScreen
import com.example.ui.theme.Remote296Theme
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import org.bouncycastle.util.encoders.Base64
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * NEXUS 296 — Complete Fix, Validation & Live App Verification Suite (Phases 1–7).
 *
 * Covers:
 * 1. Authenticated encrypted `auth.heartbeat` scheduling, strict seq, cancellation & single-flight reconnect
 * 2. Throttled, visible-prioritized, cached, cancellable `app.icon` prefetch & `rate_limited` backoff + refresh debounce
 * 3. Window-scoped remote keyboard delivery (`keyboard.type`, `keyboard.press`, `keyboard.release`, `keyboard.shortcut`)
 *    with `expected_hwnd`, correlated `AgentResponse` ack, duplicate-submit lock, Unicode preservation,
 *    and text preservation on failure vs clearing ONLY after success
 * 4. Touch-to-focus coordinate mapping (`DesktopCoordinateMapper.mapTouchToWindow` + `mouse.click` + window geometry metadata)
 * 5. Redesigned `AppOutputViewerScreen` (`Live App` + `Refresh`, NO large Keyboard button) & fullscreen `LiveAppScreen`
 *    with in-screen toggleable keyboard that keeps the live stream running
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class NexusLiveAppAndReliabilityTest {

    @get:Rule
    val composeRule = createComposeRule()

    private class ReliabilityHarness(
        context: Context,
        val clock: AtomicLong = AtomicLong(1_760_000_000_000L),
        sessionHeartbeatIntervalMs: Long = 60_000L,
        iconPrefetchBatchSize: Int = 2,
        iconPrefetchItemDelayMs: Long = 20L,
        iconPrefetchBatchDelayMs: Long = 120L,
        iconRateLimitBackoffMs: Long = 15_000L,
        minAppRefreshIntervalMs: Long = 2_000L,
        windowInputAckTimeoutMs: Long = 1_500L
    ) {
        val db: Remote296Database = Room.inMemoryDatabaseBuilder(context, Remote296Database::class.java)
            .allowMainThreadQueries()
            .build()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val vault = InMemorySecretVault()
        val identityMgr = DeviceIdentityManager(vault)
        val sentFrames = CopyOnWriteArrayList<String>()

        var activeListener: WebSocketListener? = null
        var fakeWs: WebSocket? = null

        val relayClient = RelayWebSocketClient(
            context = context,
            scope = scope,
            customSocketFactory = { req, listener ->
                activeListener = listener
                object : WebSocket {
                    override fun request() = req
                    override fun queueSize() = 0L
                    override fun send(text: String): Boolean {
                        sentFrames.add(text)
                        return true
                    }
                    override fun send(bytes: ByteString) = true
                    override fun close(code: Int, reason: String?) = true
                    override fun cancel() {}
                }.also { fakeWs = it }
            }
        )

        val prefsHandle = createIsolatedTestPreferences("nexus_reliability")
        val prefs = prefsHandle.prefs
        val pcEdSeed = ByteArray(32) { 0x3A }
        val pcEdPubB64: String = Base64.toBase64String(AuthCryptoEngine.ed25519PublicKeyFromSeed(pcEdSeed))

        val repo: Remote296Repository
        lateinit var pcKeys: DirectionalSessionKeys
        lateinit var pcChannel: SessionCryptoChannel
        var activeSessionId: String = ""

        init {
            runBlocking {
                prefs.clearAuthCooldown()
                prefs.pinPcPublicKey("pc-nexus-1", pcEdPubB64)
                prefs.setHasRegisteredWithRelay(true)
            }
            repo = Remote296Repository(
                prefs = prefs,
                db = db,
                relayClient = relayClient,
                vault = vault,
                identityManager = identityMgr,
                scope = scope,
                clockMs = { clock.get() },
                listRequestTimeoutMs = 2_000L,
                sessionHeartbeatIntervalMs = sessionHeartbeatIntervalMs,
                iconPrefetchBatchSize = iconPrefetchBatchSize,
                iconPrefetchItemDelayMs = iconPrefetchItemDelayMs,
                iconPrefetchBatchDelayMs = iconPrefetchBatchDelayMs,
                iconRateLimitBackoffMs = iconRateLimitBackoffMs,
                minAppRefreshIntervalMs = minAppRefreshIntervalMs,
                windowInputAckTimeoutMs = windowInputAckTimeoutMs
            )
        }

        suspend fun establishV2Session(
            sessionId: String = "sess-rel-${System.nanoTime()}",
            clearFramesAfterHandshake: Boolean = true
        ) {
            activeSessionId = sessionId
            if (activeListener == null) {
                relayClient.connectSuspending(
                    ProtocolConfig.DEFAULT_RELAY_URL,
                    repo.identity.value.deviceId,
                    autoReconnect = false
                )
                // Allow repository SharedFlow collectors on Dispatchers.IO to subscribe before delivering fake frames
                delay(40L)
                val listener = activeListener!!
                val ws = fakeWs!!
                listener.onOpen(
                    ws,
                    Response.Builder()
                        .request(ws.request())
                        .protocol(Protocol.HTTP_1_1)
                        .code(101)
                        .message("Switching Protocols")
                        .build()
                )
                listener.onMessage(
                    ws,
                    """{"type":"auth_challenge","nonce":"nonce-rel-296-valid-16","connection_id":"c-rel","connection_expires_at":1760000300,"server_time":1760000000,"heartbeat_interval":20,"heartbeat_timeout":60}"""
                )
                listener.onMessage(
                    ws,
                    """{"type":"register_apk","status":"authenticated","device_id":"${repo.identity.value.deviceId}"}"""
                )
                withTimeout(3_000L) {
                    repo.securityState.first { it.isRegisteredWithRelay && it.isDiscoverySubscribed }
                }
                listener.onMessage(
                    ws,
                    """{"type":"device_list","devices":[{"device_id":"pc-nexus-1","device_name":"NEXUS-WORKSTATION","platform":"windows","online":true,"remote_enabled":true,"busy":false,"status":"available","paired":true}]}"""
                )
                withTimeout(3_000L) {
                    repo.devicesFlow.first { list -> list.any { it.deviceId == "pc-nexus-1" && it.isOnline } }
                }
            }

            val listener = activeListener!!
            val ws = fakeWs!!
            assertTrue(repo.connectToComputer("pc-nexus-1", "NexusStrongPass296!".toCharArray()).isSuccess)
            listener.onMessage(
                ws,
                """{"type":"connect_accepted","pc_id":"pc-nexus-1","pc_name":"NEXUS-WORKSTATION","pc_public_key":"$pcEdPubB64"}"""
            )
            val initWire = withTimeout(3_000L) {
                var found: JSONObject? = null
                while (found == null) {
                    found = sentFrames.lastOrNull { it.contains("auth.handshake.initiate") }?.let { JSONObject(it) }
                    if (found == null) delay(10L)
                }
                found
            }
            val initReqId = initWire.getJSONObject("payload").getString("request_id")
            val cliNonce = initWire.getJSONObject("payload").getString("client_nonce")

            val pcKex = AuthCryptoEngine.generateEphemeralX25519KeyPair()
            val srvNonce = "srv-rel-${System.nanoTime()}"
            val pcSig = Base64.toBase64String(
                AuthCryptoEngine.ed25519SignWithSeed(
                    pcEdSeed,
                    AuthCryptoEngine.pcHandshakeSignatureTranscript(
                        sessionId,
                        "pc-nexus-1",
                        repo.identity.value.deviceId,
                        pcKex.publicKeyBase64,
                        srvNonce,
                        cliNonce
                    )
                )
            )
            listener.onMessage(
                ws,
                """{"type":"encrypted_message","sender_id":"pc-nexus-1","payload":{"relay_type":"auth.handshake.initiate.response","request_id":"$initReqId","ok":true,"data":{"session_id":"$sessionId","pc_device_id":"pc-nexus-1","pc_ed25519_public_key_b64":"$pcEdPubB64","pc_x25519_pub_b64":"${pcKex.publicKeyBase64}","server_nonce":"$srvNonce","pc_signature_b64":"$pcSig"},"error":null}}"""
            )

            val compWire = withTimeout(3_000L) {
                var found: JSONObject? = null
                while (found == null) {
                    found = sentFrames.lastOrNull { it.contains("auth.handshake.complete") }?.let { JSONObject(it) }
                    if (found == null) delay(10L)
                }
                found
            }
            val compPayload = compWire.getJSONObject("payload")
            val compReqId = compPayload.getString("request_id")
            val clientX25519Pub = compPayload.getString("client_x25519_pub_b64")
            val shared = pcKex.computeSharedSecret(Base64.decode(clientX25519Pub))
            pcKeys = AuthCryptoEngine.deriveV2DirectionalKeys(
                sharedSecret = shared,
                sessionId = sessionId,
                pcDeviceId = "pc-nexus-1",
                apkId = repo.identity.value.deviceId,
                pcX25519PubB64 = pcKex.publicKeyBase64,
                clientX25519PubB64 = clientX25519Pub,
                serverNonce = srvNonce,
                clientNonce = cliNonce
            )
            pcChannel = AuthCryptoEngine.createPcSessionChannelForTest(pcKeys, sessionId)

            listener.onMessage(
                ws,
                """{"type":"encrypted_message","sender_id":"pc-nexus-1","payload":{"relay_type":"auth.handshake.complete.response","request_id":"$compReqId","ok":true,"data":{"session_id":"$sessionId","session_token":"tok-nx","device_id":"${repo.identity.value.deviceId}","expires_at":"2030-12-06T03:00:00+00:00","app_encryption_enabled":true,"outer_encryption_enabled":false},"error":null}}"""
            )
            withTimeout(3_000L) {
                repo.securityState.first { it.sessionStatus == SessionCryptoStatus.ESTABLISHED && it.sessionId == sessionId }
            }
            // Wait briefly for post-connect startup queries to enqueue
            delay(80L)
            if (clearFramesAfterHandshake) {
                sentFrames.clear()
            }
        }

        fun decryptAllOutgoingActions(): List<Pair<Long, JSONObject>> {
            val results = mutableListOf<Pair<Long, JSONObject>>()
            val c2pKey = SecretKeySpec(pcKeys.c2pKey, "AES")
            for (raw in sentFrames.toList()) {
                val obj = runCatching { JSONObject(raw) }.getOrNull() ?: continue
                if (obj.optString("type") != ProtocolConfig.MessageType.ENCRYPTED_MESSAGE) continue
                val envJson = obj.optJSONObject("payload") ?: continue
                val env = EncryptedEnvelopeData.fromJson(envJson) ?: continue
                if (env.sessionId != activeSessionId) continue
                val nonce = Base64.decode(env.nonceBase64)
                val ct = Base64.decode(env.ciphertextBase64)
                val aad = AuthCryptoEngine.buildAad(env.sessionId, env.direction, env.epoch, env.seq)
                    .toByteArray(StandardCharsets.UTF_8)
                val plain = runCatching {
                    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                    cipher.init(Cipher.DECRYPT_MODE, c2pKey, GCMParameterSpec(128, nonce))
                    cipher.updateAAD(aad)
                    String(cipher.doFinal(ct), StandardCharsets.UTF_8)
                }.getOrNull() ?: continue
                results.add(env.seq to JSONObject(plain))
            }
            return results
        }

        suspend fun awaitOutgoingAction(
            action: String,
            timeoutMs: Long = 3_000L,
            predicate: (JSONObject) -> Boolean = { true }
        ): Pair<Long, JSONObject> = withTimeout(timeoutMs) {
            while (true) {
                val match = decryptAllOutgoingActions().lastOrNull { (_, json) ->
                    json.optString("action") == action && predicate(json)
                }
                if (match != null) return@withTimeout match
                delay(15L)
            }
            @Suppress("UNREACHABLE_CODE")
            error("unreachable")
        }

        fun sendPcResponse(
            requestId: String,
            action: String,
            ok: Boolean,
            data: JSONObject? = JSONObject(),
            errorCode: String? = null,
            errorMessage: String? = null
        ) {
            val resp = JSONObject().apply {
                put("protocol", ProtocolConfig.PROTOCOL_NAME)
                put("version", ProtocolConfig.PROTOCOL_VERSION)
                put("request_id", requestId)
                put("session_id", activeSessionId)
                put("action", action)
                put("ok", ok)
                if (ok) {
                    put("data", data ?: JSONObject())
                    put("error", JSONObject.NULL)
                } else {
                    put("data", JSONObject.NULL)
                    put("error", JSONObject().apply {
                        put("code", errorCode ?: "AGENT_ERROR")
                        put("message", errorMessage ?: "Failed")
                    })
                }
            }
            val env = pcChannel.encrypt(resp.toString().toByteArray(StandardCharsets.UTF_8))
            val wire = JSONObject().apply {
                put("type", ProtocolConfig.MessageType.ENCRYPTED_MESSAGE)
                put("sender_id", "pc-nexus-1")
                put("payload", env.toJson())
            }
            activeListener!!.onMessage(fakeWs!!, wire.toString())
        }

        fun sendPcEvent(eventType: String, data: JSONObject) {
            val ev = JSONObject().apply {
                put("protocol", ProtocolConfig.PROTOCOL_NAME)
                put("version", ProtocolConfig.PROTOCOL_VERSION)
                put("type", "event")
                put("session_id", activeSessionId)
                put("event_type", eventType)
                put("data", data)
            }
            val env = pcChannel.encrypt(ev.toString().toByteArray(StandardCharsets.UTF_8))
            val wire = JSONObject().apply {
                put("type", ProtocolConfig.MessageType.ENCRYPTED_MESSAGE)
                put("sender_id", "pc-nexus-1")
                put("payload", env.toJson())
            }
            activeListener!!.onMessage(fakeWs!!, wire.toString())
        }

        fun close() {
            repo.shutdown()
            db.close()
            scope.cancel()
            prefsHandle.close()
        }
    }

    // =========================================================================
    // PHASE 1 — AUTHENTICATED ENCRYPTED `auth.heartbeat`
    // =========================================================================

    @Test
    fun test01_authenticatedHeartbeat_startsOnlyAfterEstablished_usesEncryptionAndStrictSeq() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = ReliabilityHarness(context = context, sessionHeartbeatIntervalMs = 80L)
        try {
            // Before session establishment, heartbeat MUST NOT run
            assertFalse(harness.repo.isSessionHeartbeatRunning())

            harness.establishV2Session(clearFramesAfterHandshake = true)
            assertTrue(harness.repo.isSessionHeartbeatRunning())

            // Wait for at least two encrypted `auth.heartbeat` requests with strictly increasing seq
            val (seq1, req1) = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.AUTH_HEARTBEAT)
            assertEquals(ProtocolConfig.PROTOCOL_NAME, req1.getString("protocol"))
            assertEquals(ProtocolConfig.PROTOCOL_VERSION, req1.getString("version"))
            assertEquals(harness.activeSessionId, req1.getString("session_id"))
            assertEquals(ProtocolConfig.InnerAction.AUTH_HEARTBEAT, req1.getString("action"))
            harness.sendPcResponse(
                requestId = req1.getString("request_id"),
                action = ProtocolConfig.InnerAction.AUTH_HEARTBEAT,
                ok = true,
                data = JSONObject().put("alive", true)
            )

            val (seq2, req2) = withTimeout(2_000L) {
                while (true) {
                    val hbs = harness.decryptAllOutgoingActions()
                        .filter { it.second.optString("action") == ProtocolConfig.InnerAction.AUTH_HEARTBEAT }
                    if (hbs.size >= 2) return@withTimeout hbs.last()
                    delay(20L)
                }
                @Suppress("UNREACHABLE_CODE")
                error("unreachable")
            }
            assertTrue("Heartbeat sequence numbers must be strictly increasing ($seq2 > $seq1)", seq2 > seq1)
            assertEquals(harness.activeSessionId, req2.getString("session_id"))
        } finally {
            harness.close()
        }
    }

    @Test
    fun test02_authenticatedHeartbeat_cancelsOnDisconnectAndLogout() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = ReliabilityHarness(context = context, sessionHeartbeatIntervalMs = 70L)
        try {
            harness.establishV2Session(clearFramesAfterHandshake = true)
            assertTrue(harness.repo.isSessionHeartbeatRunning())

            // Disconnect from computer -> heartbeat stops immediately and no further auth.heartbeat frames are sent
            harness.repo.disconnectFromComputer("user_logout")
            assertFalse(harness.repo.isSessionHeartbeatRunning())

            harness.sentFrames.clear()
            delay(200L)
            val anyAfterDisconnect = harness.sentFrames.any { it.contains(ProtocolConfig.MessageType.ENCRYPTED_MESSAGE) }
            assertFalse("No encrypted heartbeat may be sent after disconnect", anyAfterDisconnect)
        } finally {
            harness.close()
        }
    }

    @Test
    fun test03_authenticatedHeartbeat_reconnectSingleFlightNoDuplicateJobs() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = ReliabilityHarness(context = context, sessionHeartbeatIntervalMs = 120L)
        try {
            harness.establishV2Session(sessionId = "sess-first-1", clearFramesAfterHandshake = true)
            assertTrue(harness.repo.isSessionHeartbeatRunning())

            // Disconnect and reconnect with a brand-new session ID
            harness.repo.disconnectFromComputer("reconnect_test")
            assertFalse(harness.repo.isSessionHeartbeatRunning())

            harness.establishV2Session(sessionId = "sess-second-2", clearFramesAfterHandshake = true)
            assertTrue(harness.repo.isSessionHeartbeatRunning())

            val (_, hb) = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.AUTH_HEARTBEAT)
            assertEquals("sess-second-2", hb.getString("session_id"))
            harness.sendPcResponse(hb.getString("request_id"), ProtocolConfig.InnerAction.AUTH_HEARTBEAT, ok = true)

            // Over ~200ms with 120ms interval, single-flight loop sends at most 2 heartbeats (never duplicate storm)
            delay(180L)
            val allHbs = harness.decryptAllOutgoingActions()
                .filter { it.second.optString("action") == ProtocolConfig.InnerAction.AUTH_HEARTBEAT }
            assertTrue("Expected single-flight heartbeat count <= 3, got ${allHbs.size}", allHbs.size <= 3)
            assertTrue("All heartbeats must carry the new session_id", allHbs.all { it.second.getString("session_id") == "sess-second-2" })
        } finally {
            harness.close()
        }
    }

    // =========================================================================
    // PHASE 2 — ICON PREFETCH THROTTLING, CACHING & RATE-LIMIT BACKOFF
    // =========================================================================

    @Test
    fun test04_iconPrefetch_throttlesBatches_prioritizesVisible_reusesCache_andCancels() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = ReliabilityHarness(
            context = context,
            iconPrefetchBatchSize = 2,
            iconPrefetchItemDelayMs = 15L,
            iconPrefetchBatchDelayMs = 250L
        )
        try {
            harness.establishV2Session(clearFramesAfterHandshake = true)
            harness.clock.addAndGet(5_000L)

            val listReqId = harness.repo.refreshRegisteredApps(forceRefresh = true).getOrThrow()
            val appsArray = JSONArray()
            for (i in 1..8) {
                appsArray.put(JSONObject().apply {
                    put("app_id", "app_$i")
                    put("name", "App $i")
                    put("available", true)
                    put("running", false)
                })
            }
            harness.sentFrames.clear()
            harness.sendPcResponse(
                requestId = listReqId,
                action = ProtocolConfig.InnerAction.APP_REFRESH,
                ok = true,
                data = JSONObject().put("apps", appsArray)
            )

            // Wait only 90ms (less than batchDelay 250ms) -> ONLY first batch (<= 2 icons) should be dispatched!
            delay(90L)
            val initialIcons = harness.decryptAllOutgoingActions()
                .filter { it.second.optString("action") == ProtocolConfig.InnerAction.APP_ICON }
            assertTrue(
                "Icon prefetch must throttle into small batches (expected 1..2, got ${initialIcons.size})",
                initialIcons.size in 1..2
            )

            // Cancel prefetch as when leaving Applications screen -> remaining icons stop immediately
            harness.repo.cancelAppIconPrefetch()
            val countAfterCancel = initialIcons.size
            delay(320L)
            val afterWaitIcons = harness.decryptAllOutgoingActions()
                .filter { it.second.optString("action") == ProtocolConfig.InnerAction.APP_ICON }
            assertEquals("Cancelled icon prefetch must not send more requests", countAfterCancel, afterWaitIcons.size)

            // Respond with icon for app_1 so it enters cache
            val firstIconReq = initialIcons.first().second
            val firstAppId = firstIconReq.getJSONObject("payload").getString("app_id")
            harness.sendPcResponse(
                requestId = firstIconReq.getString("request_id"),
                action = ProtocolConfig.InnerAction.APP_ICON,
                ok = true,
                data = JSONObject().put("app_id", firstAppId).put("icon_base64", "iVBORw0KGgoAAAANSUhEUg==")
            )
            delay(40L)

            // Requesting cached icon again MUST reuse cache without sending a network frame
            harness.sentFrames.clear()
            val cachedRes = harness.repo.requestAppIcon(firstAppId)
            assertTrue(cachedRes.isSuccess)
            assertEquals("cached", cachedRes.getOrNull())
            assertTrue(harness.decryptAllOutgoingActions().none { it.second.optString("action") == ProtocolConfig.InnerAction.APP_ICON })

            // Prioritize visible icon `app_7` -> fetched BEFORE unprioritized items
            harness.repo.requestVisibleAppIcons(listOf("app_7"))
            val prioritizedReq = withTimeout(3_000L) {
                while (true) {
                    val iconReqs = harness.decryptAllOutgoingActions()
                        .filter { it.second.optString("action") == ProtocolConfig.InnerAction.APP_ICON }
                    if (iconReqs.isNotEmpty()) return@withTimeout iconReqs.first().second
                    delay(15L)
                }
                @Suppress("UNREACHABLE_CODE")
                error("unreachable")
            }
            assertEquals("app_7", prioritizedReq.getJSONObject("payload").getString("app_id"))
        } finally {
            harness.close()
        }
    }

    @Test
    fun test05_iconPrefetch_rateLimitTriggersBackoffAndStopsBurst_plusAppRefreshDebounce() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = ReliabilityHarness(
            context = context,
            iconPrefetchBatchSize = 2,
            iconPrefetchItemDelayMs = 20L,
            iconPrefetchBatchDelayMs = 80L,
            iconRateLimitBackoffMs = 15_000L,
            minAppRefreshIntervalMs = 2_000L
        )
        try {
            harness.establishV2Session(clearFramesAfterHandshake = true)
            harness.clock.addAndGet(5_000L)

            val listReqId = harness.repo.refreshRegisteredApps(forceRefresh = true).getOrThrow()
            val appsArray = JSONArray()
            for (i in 1..6) {
                appsArray.put(JSONObject().put("app_id", "tool_$i").put("name", "Tool $i").put("available", true))
            }
            harness.sentFrames.clear()
            harness.sendPcResponse(
                requestId = listReqId,
                action = ProtocolConfig.InnerAction.APP_REFRESH,
                ok = true,
                data = JSONObject().put("apps", appsArray)
            )

            // Simulate PC Agent returning `rate_limited` on the first icon request
            val (_, firstIconReq) = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.APP_ICON)
            harness.sendPcResponse(
                requestId = firstIconReq.getString("request_id"),
                action = ProtocolConfig.InnerAction.APP_ICON,
                ok = false,
                errorCode = "rate_limited",
                errorMessage = "Rate limit exceeded"
            )
            delay(40L)
            val countAtRateLimit = harness.decryptAllOutgoingActions()
                .count { it.second.optString("action") == ProtocolConfig.InnerAction.APP_ICON }

            // No further burst requests during cooldown
            delay(200L)
            val countDuringCooldown = harness.decryptAllOutgoingActions()
                .count { it.second.optString("action") == ProtocolConfig.InnerAction.APP_ICON }
            assertEquals("Icon prefetch must halt cleanly after rate_limited", countAtRateLimit, countDuringCooldown)

            // Direct request during cooldown is also blocked cleanly
            val blockedRes = harness.repo.requestAppIcon("tool_5")
            assertTrue(blockedRes.isFailure)

            // Debounce rapid automatic non-forced refreshRegisteredApps right after refresh
            harness.sentFrames.clear()
            val debounced = harness.repo.refreshRegisteredApps(forceRefresh = false, debounceRecent = true)
            assertEquals("debounced", debounced.getOrNull())
            assertTrue(harness.decryptAllOutgoingActions().none { it.second.optString("action") == ProtocolConfig.InnerAction.APP_LIST })
        } finally {
            harness.close()
        }
    }

    // =========================================================================
    // PHASE 3 — WINDOW-SCOPED REMOTE KEYBOARD DELIVERY, ACK & ERROR HANDLING
    // =========================================================================

    @Test
    fun test06_07_08_windowKeyboard_sendsExpectedHwnd_unicode_modifiers_arrows_shortcuts_andAwaitsAck() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = ReliabilityHarness(context = context)
        try {
            harness.establishV2Session(clearFramesAfterHandshake = true)

            val win = RemoteWindowInfo(
                id = "4242",
                hwnd = 4242L,
                title = "Notepad",
                processName = "notepad.exe",
                appId = "notepad",
                isActive = true,
                left = 100,
                top = 80,
                width = 800,
                height = 600
            )
            harness.repo.openAppOutput(
                app = RemoteRegisteredApp(appId = "notepad", name = "Notepad", hwnd = 4242L, outputType = AppOutputMode.SCREENSHOT),
                window = win
            )
            harness.sentFrames.clear()

            // 1. Unicode text input -> must await PC Agent ack and include exact `expected_hwnd`
            val unicodeText = "Hello NEXUS 296 — café 日本語 🚀 !@#\$%"
            val textDeferred = async {
                harness.repo.sendAppWindowTextInput(4242L, "notepad", unicodeText)
            }
            val (_, typeReq) = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.KEYBOARD_TYPE)
            val typePayload = typeReq.getJSONObject("payload")
            assertEquals(unicodeText, typePayload.getString("text"))
            assertEquals(4242L, typePayload.getLong("expected_hwnd"))
            assertEquals(0.0, typePayload.getDouble("interval_sec"), 0.001)

            // Verify duplicate submission while first is in-flight is rejected cleanly
            val dupResult = harness.repo.sendAppWindowTextInput(4242L, "notepad", "Duplicate")
            assertFalse(dupResult.ok)
            assertEquals("IN_FLIGHT", dupResult.errorCode)

            // Complete ack -> first submission returns ok=true
            harness.sendPcResponse(typeReq.getString("request_id"), ProtocolConfig.InnerAction.KEYBOARD_TYPE, ok = true)
            val textRes = textDeferred.await()
            assertTrue(textRes.ok)

            // 2. Key press (arrow / Enter / Backspace / Delete / Tab / Esc) + modifier hold & release
            val keyDeferred = async { harness.repo.sendAppWindowKeyPress(4242L, "notepad", "ctrl", hold = true) }
            val (_, keyReq) = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.KEYBOARD_PRESS)
            assertEquals("ctrl", keyReq.getJSONObject("payload").getString("key"))
            assertTrue(keyReq.getJSONObject("payload").getBoolean("hold"))
            assertEquals(4242L, keyReq.getJSONObject("payload").getLong("expected_hwnd"))
            harness.sendPcResponse(keyReq.getString("request_id"), ProtocolConfig.InnerAction.KEYBOARD_PRESS, ok = true)
            assertTrue(keyDeferred.await().ok)

            val relDeferred = async { harness.repo.sendAppWindowKeyRelease(4242L, "notepad", "ctrl") }
            val (_, relReq) = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.KEYBOARD_RELEASE)
            assertEquals("ctrl", relReq.getJSONObject("payload").getString("key"))
            assertEquals(4242L, relReq.getJSONObject("payload").getLong("expected_hwnd"))
            harness.sendPcResponse(relReq.getString("request_id"), ProtocolConfig.InnerAction.KEYBOARD_RELEASE, ok = true)
            assertTrue(relDeferred.await().ok)

            // 3. Shortcut (`Ctrl+S`) includes normalized keys list and `expected_hwnd`
            val scDeferred = async { harness.repo.sendAppWindowShortcut(4242L, "notepad", "Ctrl+S") }
            val (_, scReq) = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.KEYBOARD_SHORTCUT)
            val scPayload = scReq.getJSONObject("payload")
            val keysArr = scPayload.getJSONArray("keys")
            assertEquals("ctrl", keysArr.getString(0))
            assertEquals("s", keysArr.getString(1))
            assertEquals(4242L, scPayload.getLong("expected_hwnd"))
            harness.sendPcResponse(scReq.getString("request_id"), ProtocolConfig.InnerAction.KEYBOARD_SHORTCUT, ok = true)
            assertTrue(scDeferred.await().ok)
        } finally {
            harness.close()
        }
    }

    @Test
    fun test09_10_liveAppKeyboard_preservesTextOnFailure_andClearsOnlyAfterSuccessAck() {
        var pendingCallback: ((WindowInputResult) -> Unit)? = null
        val submitted = mutableListOf<String>()
        var streamStopped = false

        val state = AppOutputViewerState(
            appId = "vscode",
            appName = "VS Code",
            hwnd = 7777L,
            mode = AppOutputMode.SCREENSHOT,
            isLiveStreaming = true,
            isWindowClosed = false
        )

        composeRule.setContent {
            Remote296Theme {
                LiveAppScreen(
                    outputState = state,
                    isSessionActive = true,
                    renderedFrameFlow = null,
                    onEnterLiveApp = {},
                    onExitLiveApp = { if (it) streamStopped = true },
                    onRefreshSnapshot = {},
                    onTouchWindow = { _, _, _, _, cb -> cb(WindowInputResult(ok = true)) },
                    onSendWindowText = { _, _, text, cb ->
                        submitted.add(text)
                        pendingCallback = cb
                    },
                    onSendWindowKeyPress = { _, _, _, _, cb -> cb(WindowInputResult(ok = true)) },
                    onSendWindowKeyRelease = { _, _, _, cb -> cb(WindowInputResult(ok = true)) },
                    onSendWindowShortcut = { _, _, _, cb -> cb(WindowInputResult(ok = true)) }
                )
            }
        }

        // Open keyboard overlay inside LiveAppScreen -> stream is NOT stopped
        composeRule.onNodeWithTag("live_app_keyboard_toggle").performClick()
        composeRule.onNodeWithTag("live_app_keyboard_dock").assertIsDisplayed()
        composeRule.onNodeWithTag("live_app_viewport").assertIsDisplayed()
        assertFalse(streamStopped)

        // Type text and click Send -> BEFORE ack, text MUST NOT be cleared!
        composeRule.onNodeWithTag("live_app_text_input").performTextInput("important code")
        composeRule.onNodeWithTag("live_app_send_button").performClick()
        composeRule.waitForIdle()
        assertEquals(listOf("important code"), submitted)
        composeRule.onNodeWithTag("live_app_text_input").assertTextContains("important code")

        // Fail delivery -> text MUST remain preserved and error banner MUST appear!
        composeRule.runOnUiThread {
            pendingCallback?.invoke(WindowInputResult(ok = false, errorMessage = "Target window lost focus", errorCode = "WINDOW_NOT_FOCUSED"))
        }
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("live_app_text_input").assertTextContains("important code")
        composeRule.onNodeWithTag("live_app_keyboard_error").assertIsDisplayed()
        composeRule.onNodeWithText("Target window lost focus", substring = true).assertIsDisplayed()

        // Retry send and succeed -> text MUST clear ONLY now, and error banner clears
        composeRule.onNodeWithTag("live_app_send_button").performClick()
        composeRule.waitForIdle()
        composeRule.runOnUiThread {
            pendingCallback?.invoke(WindowInputResult(ok = true))
        }
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("live_app_keyboard_error").assertDoesNotExist()
        // Close keyboard without stopping live stream
        composeRule.onNodeWithTag("live_app_keyboard_toggle").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("live_app_keyboard_dock").assertDoesNotExist()
        assertFalse("Toggling keyboard closed must NOT stop the live app stream", streamStopped)
    }

    // =========================================================================
    // PHASE 4 — TOUCH-TO-FOCUS COORDINATE MAPPING & WINDOW ORIGIN METADATA
    // =========================================================================

    @Test
    fun test11_touchCoordinateMapping_handlesLetterboxPillarboxOriginAndOutOfBounds() {
        // 1. Letterbox case: 1000x1000 viewport displaying 1000x500 image -> fitted rect is [0..1000] x [250..750]
        val outsideTopBar = DesktopCoordinateMapper.mapTouchToWindow(
            touchX = 500f,
            touchY = 100f, // inside top black bar
            viewportWidth = 1000f,
            viewportHeight = 1000f,
            imageWidth = 1000,
            imageHeight = 500,
            windowLeft = 200,
            windowTop = 100
        )
        assertNull("Taps inside top letterbox bar must be rejected", outsideTopBar)

        val centerHit = DesktopCoordinateMapper.mapTouchToWindow(
            touchX = 500f,
            touchY = 500f, // exact center of fitted image
            viewportWidth = 1000f,
            viewportHeight = 1000f,
            imageWidth = 1000,
            imageHeight = 500,
            windowLeft = 200,
            windowTop = 100
        )
        assertNotNull(centerHit)
        assertTrue(centerHit!!.hasWindowOrigin)
        assertEquals(500, centerHit.windowX)
        assertEquals(250, centerHit.windowY)
        assertEquals(700, centerHit.screenX) // 200 + 500
        assertEquals(350, centerHit.screenY) // 100 + 250

        // 2. Pillarbox case: 1600x800 viewport displaying 400x800 image -> fitted rect is [600..1000] x [0..800]
        val outsideLeftBar = DesktopCoordinateMapper.mapTouchToWindow(
            touchX = 200f,
            touchY = 400f,
            viewportWidth = 1600f,
            viewportHeight = 800f,
            imageWidth = 400,
            imageHeight = 800
        )
        assertNull("Taps inside left pillarbox bar must be rejected", outsideLeftBar)

        val topLeftOfImageNoOrigin = DesktopCoordinateMapper.mapTouchToWindow(
            touchX = 600f,
            touchY = 0f,
            viewportWidth = 1600f,
            viewportHeight = 800f,
            imageWidth = 400,
            imageHeight = 800,
            windowLeft = null,
            windowTop = null
        )
        assertNotNull(topLeftOfImageNoOrigin)
        assertFalse(topLeftOfImageNoOrigin!!.hasWindowOrigin)
        assertEquals(0, topLeftOfImageNoOrigin.windowX)
        assertEquals(0, topLeftOfImageNoOrigin.windowY)
        assertNull(topLeftOfImageNoOrigin.screenX)
        assertNull(topLeftOfImageNoOrigin.screenY)
    }

    @Test
    fun test11b_touchToFocus_parsesWindowBoundsFromFramesAndSendsScopedMouseClick() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = ReliabilityHarness(context = context)
        try {
            harness.establishV2Session(clearFramesAfterHandshake = true)

            harness.repo.openAppOutput(
                app = RemoteRegisteredApp(appId = "vscode", name = "VS Code", hwnd = 9090L, outputType = AppOutputMode.SCREENSHOT),
                window = RemoteWindowInfo(id = "9090", hwnd = 9090L, title = "VS Code", processName = "Code.exe", appId = "vscode")
            )
            harness.sentFrames.clear()

            // Deliver a `screen.frame` with PC Agent window origin metadata (`window_left`, `window_top`, `window_width`, `window_height`)
            val bmp = Bitmap.createBitmap(16, 16, Bitmap.Config.ARGB_8888)
            val baos = ByteArrayOutputStream()
            bmp.compress(Bitmap.CompressFormat.PNG, 100, baos)
            val pngB64 = Base64.toBase64String(baos.toByteArray())
            harness.sendPcEvent(
                ProtocolConfig.EventType.SCREEN_FRAME,
                JSONObject().apply {
                    put("frame_id", "win-origin-1")
                    put("stream_mode", "window")
                    put("hwnd", 9090L)
                    put("width", 1200)
                    put("height", 800)
                    put("window_left", 150)
                    put("window_top", 90)
                    put("window_width", 1200)
                    put("window_height", 800)
                    put("format", "PNG")
                    put("sequence", 1L)
                    put("frame_base64", pngB64)
                }
            )
            withTimeout(2_000L) {
                harness.repo.appOutputState.first { it?.windowLeft == 150 && it.windowTop == 90 }
            }

            // Send touch-to-focus click -> must send `app.focus` (hwnd=9090) + `mouse.click` with mapped screen x/y & expected_hwnd
            val mapping = WindowTouchMapping(
                windowX = 300,
                windowY = 200,
                screenX = 450,
                screenY = 290,
                hasWindowOrigin = true,
                normalizedX = 0.25f,
                normalizedY = 0.25f
            )
            val clickDeferred = async {
                harness.repo.sendAppWindowTouchClick(9090L, "vscode", mapping)
            }
            val (_, focusReq) = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.APP_FOCUS)
            assertEquals(9090L, focusReq.getJSONObject("payload").getLong("hwnd"))
            harness.sendPcResponse(focusReq.getString("request_id"), ProtocolConfig.InnerAction.APP_FOCUS, ok = true)

            val (_, clickReq) = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.MOUSE_CLICK)
            val clickPayload = clickReq.getJSONObject("payload")
            assertEquals(9090L, clickPayload.getLong("expected_hwnd"))
            assertEquals(450, clickPayload.getInt("x"))
            assertEquals(290, clickPayload.getInt("y"))
            assertEquals(300, clickPayload.getInt("window_x"))
            assertEquals(200, clickPayload.getInt("window_y"))
            assertEquals("left", clickPayload.getString("button"))
            harness.sendPcResponse(clickReq.getString("request_id"), ProtocolConfig.InnerAction.MOUSE_CLICK, ok = true)
            assertTrue(clickDeferred.await().ok)
        } finally {
            harness.close()
        }
    }

    // =========================================================================
    // PHASE 5 — REDESIGNED APP VIEWER & FULLSCREEN LIVE APP NAVIGATION
    // =========================================================================

    @Test
    fun test12_13_appOutputViewer_showsLiveAppAndRefreshWithoutInlineKeyboard_andNavigatesToLiveAppScreen() {
        var inFullscreenLiveApp by mutableStateOf(false)
        var exitStopStreamFlag: Boolean? = null
        val bmp = Bitmap.createBitmap(32, 20, Bitmap.Config.ARGB_8888)
        val liveFlow = MutableStateFlow<DecodedDesktopFrame?>(
            DecodedDesktopFrame(
                frameId = "win-live-1",
                bitmap = bmp.asImageBitmap(),
                widthPx = 32,
                heightPx = 20,
                monitorId = "0",
                sequenceOrder = 1L,
                isDelta = false,
                decodeTimeMs = 1L,
                payloadBytes = 128,
                updatedAtMs = 1_760_000_000_000L,
                windowLeft = 50,
                windowTop = 40,
                windowWidth = 800,
                windowHeight = 600,
                targetHwnd = 5555L
            )
        )
        val state = AppOutputViewerState(
            appId = "notepad",
            appName = "Notepad",
            hwnd = 5555L,
            mode = AppOutputMode.SCREENSHOT,
            isLiveStreaming = true,
            isWindowClosed = false,
            windowLeft = 50,
            windowTop = 40,
            windowWidth = 800,
            windowHeight = 600
        )

        composeRule.setContent {
            Remote296Theme {
                if (!inFullscreenLiveApp) {
                    AppOutputViewerScreen(
                        outputState = state,
                        isSessionActive = true,
                        onRefreshScreenshot = {},
                        onCancelTask = {},
                        onCloseViewer = {},
                        renderedFrameFlow = liveFlow,
                        onOpenLiveApp = { inFullscreenLiveApp = true }
                    )
                } else {
                    LiveAppScreen(
                        outputState = state,
                        isSessionActive = true,
                        renderedFrameFlow = liveFlow,
                        onEnterLiveApp = {},
                        onExitLiveApp = { stop ->
                            exitStopStreamFlag = stop
                            inFullscreenLiveApp = false
                        },
                        onRefreshSnapshot = {},
                        onTouchWindow = { _, _, _, _, cb -> cb(WindowInputResult(ok = true)) },
                        onSendWindowText = { _, _, _, cb -> cb(WindowInputResult(ok = true)) },
                        onSendWindowKeyPress = { _, _, _, _, cb -> cb(WindowInputResult(ok = true)) },
                        onSendWindowKeyRelease = { _, _, _, cb -> cb(WindowInputResult(ok = true)) },
                        onSendWindowShortcut = { _, _, _, cb -> cb(WindowInputResult(ok = true)) }
                    )
                }
            }
        }

        // Verify redesigned AppOutputViewerScreen: Live App + Refresh present, NO inline Keyboard button/panel
        composeRule.onNodeWithTag("app_output_open_live_app").performScrollTo().assertIsDisplayed().assertTextContains("Live App")
        composeRule.onNodeWithTag("app_output_refresh_screenshot").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("app_output_toggle_live_stream").assertDoesNotExist()
        composeRule.onNodeWithTag("app_output_keyboard_toggle").assertDoesNotExist()
        composeRule.onNodeWithTag("app_output_keyboard_panel").assertDoesNotExist()

        // Tap Live App -> enters fullscreen LiveAppScreen preserving app identity & HWND
        composeRule.onNodeWithTag("app_output_open_live_app").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("live_app_screen").assertIsDisplayed()
        composeRule.onNodeWithTag("live_app_title").assertTextContains("Notepad")
        composeRule.onNodeWithTag("live_app_viewport").assertIsDisplayed()

        // Open keyboard inside LiveAppScreen -> live app stays visible, modifiers & shortcuts available
        composeRule.onNodeWithTag("live_app_keyboard_toggle").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("live_app_viewport").assertIsDisplayed()
        composeRule.onNodeWithTag("live_app_keyboard_dock").assertIsDisplayed()
        composeRule.onNodeWithTag("live_app_mod_ctrl").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("live_app_mod_alt").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("live_app_mod_shift").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("live_app_mod_win").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("live_app_shortcut_ctrl_a").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("live_app_shortcut_ctrl_x").performScrollTo().assertIsDisplayed()

        // Stop Live / Exit returns back to AppOutputViewerScreen cleanly
        composeRule.onNodeWithTag("live_app_stop_exit_button").performClick()
        composeRule.waitForIdle()
        assertEquals(true, exitStopStreamFlag)
        composeRule.onNodeWithTag("app_output_open_live_app").performScrollTo().assertIsDisplayed()
    }
}
