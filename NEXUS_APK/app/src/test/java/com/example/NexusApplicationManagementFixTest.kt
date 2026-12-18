package com.example

import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.getBoundsInRoot
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.crypto.AuthCryptoEngine
import com.example.crypto.DeviceIdentityManager
import com.example.crypto.DirectionalSessionKeys
import com.example.crypto.EncryptedEnvelopeData
import com.example.crypto.InMemorySecretVault
import com.example.crypto.SessionCryptoChannel
import com.example.data.AppCatalogValidation
import com.example.data.AppOutputMode
import com.example.data.AuthStatus
import com.example.data.Remote296Repository
import com.example.data.RemoteRegisteredApp
import com.example.data.RemoteWindowInfo
import com.example.data.SecuritySessionState
import com.example.data.SessionCryptoStatus
import com.example.data.db.DeviceEntity
import com.example.data.db.Remote296Database
import com.example.data.prefs.AppSettings
import com.example.network.RelayConnectionState
import com.example.network.RelayWebSocketClient
import com.example.protocol.ProtocolConfig
import com.example.ui.screens.ApplicationsScreen
import com.example.ui.theme.Remote296Theme
import com.example.viewmodel.Remote296UiState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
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
import java.nio.charset.StandardCharsets
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * NEXUS 296 — Application Management Fix Verification Suite.
 *
 * Covers all 11 required scenarios:
 *  1. Running-first sorting
 *  2. Stable alphabetical ordering within Running and Not Running groups
 *  3. Running and stopped status mapping from PC Agent (never inferred from PID / process existence alone)
 *  4. Legitimate minimized application handling (preserved as running when PC Agent reports running)
 *  5. Duplicate application prevention (repository & UI without Compose key crashes)
 *  6. Missing HWND (Output disabled even when running if no valid taskId)
 *  7. Zero or negative HWND (sanitized to null; Output disabled; fallback to primary_hwnd > 0)
 *  8. Missing or invalid task ID (Output disabled)
 *  9. Valid task ID (Output enabled even without HWND)
 * 10. Output enabled and disabled conditions in ApplicationsScreen Compose UI
 * 11. Refreshing application status without stale data (`app.list` -> `app.refresh` & `app.state_changed`)
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], qualifiers = "w411dp-h2400dp")
class NexusApplicationManagementFixTest {

    @get:Rule
    val composeRule = createComposeRule()

    private class AppHarness(context: Context) {
        val clock = AtomicLong(1_760_000_000_000L)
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

        val prefsHandle = createIsolatedTestPreferences("nexus_app_mgmt")
        val prefs = prefsHandle.prefs
        val pcEdSeed = ByteArray(32) { 0x4C }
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
                sessionHeartbeatIntervalMs = 60_000L,
                minAppRefreshIntervalMs = 0L
            )
        }

        suspend fun establishV2Session(sessionId: String = "sess-app-${System.nanoTime()}") {
            activeSessionId = sessionId
            relayClient.connectSuspending(
                ProtocolConfig.DEFAULT_RELAY_URL,
                repo.identity.value.deviceId,
                autoReconnect = false
            )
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
                """{"type":"auth_challenge","nonce":"nonce-app-296-valid-16","connection_id":"c-app","connection_expires_at":1760000300,"server_time":1760000000,"heartbeat_interval":20,"heartbeat_timeout":60}"""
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
            val srvNonce = "srv-app-${System.nanoTime()}"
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
                """{"type":"encrypted_message","sender_id":"pc-nexus-1","payload":{"relay_type":"auth.handshake.complete.response","request_id":"$compReqId","ok":true,"data":{"session_id":"$sessionId","session_token":"tok-app","device_id":"${repo.identity.value.deviceId}","expires_at":"2030-12-06T03:00:00+00:00","app_encryption_enabled":true,"outer_encryption_enabled":false},"error":null}}"""
            )
            withTimeout(3_000L) {
                repo.securityState.first { it.sessionStatus == SessionCryptoStatus.ESTABLISHED && it.sessionId == sessionId }
            }
            delay(80L)
            sentFrames.clear()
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
            timeoutMs: Long = 3_000L
        ): JSONObject = withTimeout(timeoutMs) {
            while (true) {
                val match = decryptAllOutgoingActions().lastOrNull { (_, json) ->
                    json.optString("action") == action
                }
                if (match != null) return@withTimeout match.second
                delay(15L)
            }
            @Suppress("UNREACHABLE_CODE")
            error("unreachable")
        }

        fun sendPcResponse(
            requestId: String,
            action: String,
            ok: Boolean,
            data: JSONObject = JSONObject()
        ) {
            val resp = JSONObject().apply {
                put("protocol", ProtocolConfig.PROTOCOL_NAME)
                put("version", ProtocolConfig.PROTOCOL_VERSION)
                put("request_id", requestId)
                put("session_id", activeSessionId)
                put("action", action)
                put("ok", ok)
                put("data", data)
                put("error", JSONObject.NULL)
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

    private fun activeUiState(
        apps: List<RemoteRegisteredApp>,
        windows: List<RemoteWindowInfo> = emptyList(),
        isSessionActive: Boolean = true
    ): Remote296UiState {
        return Remote296UiState(
            settings = AppSettings(selectedDeviceId = "pc-nexus-1"),
            relayState = if (isSessionActive) RelayConnectionState.CONNECTED else RelayConnectionState.DISCONNECTED,
            security = SecuritySessionState(
                isRegisteredWithRelay = isSessionActive,
                authStatus = if (isSessionActive) AuthStatus.AUTHENTICATED else AuthStatus.UNAUTHENTICATED,
                sessionStatus = if (isSessionActive) SessionCryptoStatus.ESTABLISHED else SessionCryptoStatus.NONE,
                sessionId = if (isSessionActive) "sess-ui-1" else null
            ),
            devices = listOf(
                DeviceEntity(
                    deviceId = "pc-nexus-1",
                    name = "NEXUS-WORKSTATION",
                    platform = "windows",
                    isOnline = true,
                    isPaired = true,
                    lastSeenMs = 1_760_000_000_000L,
                    remoteEnabled = true,
                    availabilityStatus = "available"
                )
            ),
            registeredApps = apps,
            remoteWindows = windows
        )
    }

    // =========================================================================
    // 1 & 2. RUNNING-FIRST SORTING + STABLE ALPHABETICAL ORDERING
    // =========================================================================

    @Test
    fun sortAppsForDisplay_placesRunningFirst_withStableCaseInsensitiveAlphabeticalOrder() {
        val unsorted = listOf(
            RemoteRegisteredApp(appId = "notepad", name = "Notepad", isRunning = false),
            RemoteRegisteredApp(appId = "vscode", name = "Visual Studio Code", isRunning = true, hwnd = 1001L),
            RemoteRegisteredApp(appId = "blender", name = "blender", isRunning = false),
            RemoteRegisteredApp(appId = "chrome", name = "Chrome", isRunning = true, hwnd = 1002L),
            RemoteRegisteredApp(appId = "antigravity", name = "Antigravity", isRunning = false),
            RemoteRegisteredApp(appId = "discord", name = "discord", isRunning = true, hwnd = 1003L),
            RemoteRegisteredApp(appId = "alpha_2", name = "Alpha", isRunning = true, hwnd = 1004L),
            RemoteRegisteredApp(appId = "alpha_1", name = "Alpha", isRunning = true, hwnd = 1005L)
        )

        val sorted = AppCatalogValidation.sortAppsForDisplay(unsorted)

        // Running first (alphabetical by name, tie-broken stably by appId)
        val runningGroup = sorted.take(5)
        assertTrue(runningGroup.all { it.isRunning })
        assertEquals(
            listOf("alpha_1", "alpha_2", "chrome", "discord", "vscode"),
            runningGroup.map { it.appId }
        )

        // Not running afterward (alphabetical case-insensitive)
        val stoppedGroup = sorted.drop(5)
        assertTrue(stoppedGroup.none { it.isRunning })
        assertEquals(
            listOf("antigravity", "blender", "notepad"),
            stoppedGroup.map { it.appId }
        )

        // Stability across repeated sorts
        assertEquals(sorted, AppCatalogValidation.sortAppsForDisplay(sorted))
        assertEquals(sorted, AppCatalogValidation.sortAppsForDisplay(unsorted.reversed()))
    }

    // =========================================================================
    // 3 & 4. RUNNING / STOPPED STATUS MAPPING & MINIMIZED APP HANDLING
    // =========================================================================

    @Test
    fun resolveRunningStatus_usesPcAgentStatus_preservesMinimized_neverUsesPidAlone() {
        // Explicit running = true
        assertTrue(
            AppCatalogValidation.resolveRunningStatus(
                payload = mapOf("running" to true, "pid" to 4200),
                firstValidWindowHwnd = null
            )
        )

        // Explicit running = false overrides even if PID or windows exist
        assertFalse(
            AppCatalogValidation.resolveRunningStatus(
                payload = mapOf("running" to false, "pid" to 4200),
                firstValidWindowHwnd = 9999L
            )
        )

        // Process existence (pid / primary_pid) alone WITHOUT running=true or valid window MUST be false
        assertFalse(
            AppCatalogValidation.resolveRunningStatus(
                payload = mapOf("pid" to 8888, "primary_pid" to 8888, "process_name" to "chrome.exe"),
                firstValidWindowHwnd = null
            )
        )

        // Legitimate minimized application: running=true with minimized=true stays running
        assertTrue(
            AppCatalogValidation.resolveRunningStatus(
                payload = mapOf("running" to true, "minimized" to true, "hwnd" to 5511L),
                firstValidWindowHwnd = 5511L
            )
        )

        // Legitimate minimized application via status="minimized" stays running
        assertTrue(
            AppCatalogValidation.resolveRunningStatus(
                payload = mapOf("status" to "minimized", "hwnd" to 5512L),
                firstValidWindowHwnd = 5512L
            )
        )

        // Explicit status="stopped" / "not_running" / "closed" -> false
        assertFalse(AppCatalogValidation.resolveRunningStatus(mapOf("status" to "stopped"), 5512L))
        assertFalse(AppCatalogValidation.resolveRunningStatus(mapOf("status" to "not_running"), 5512L))
        assertFalse(AppCatalogValidation.resolveRunningStatus(mapOf("state" to "closed"), 5512L))

        // No explicit running field + windows array with only zero/negative HWND -> false
        val invalidWinPayload = mapOf(
            "windows" to listOf(mapOf("hwnd" to 0L, "pid" to 1234), mapOf("hwnd" to -7L, "pid" to 1234))
        )
        val (firstInvalidHwnd, _) = AppCatalogValidation.extractFirstValidWindow(invalidWinPayload)
        assertNull(firstInvalidHwnd)
        assertFalse(AppCatalogValidation.resolveRunningStatus(invalidWinPayload, firstInvalidHwnd))

        // No explicit running field + windows array with valid HWND > 0 -> true
        val validWinPayload = mapOf(
            "windows" to listOf(mapOf("hwnd" to 0L), mapOf("hwnd" to 7744L, "pid" to 5500))
        )
        val (firstValidHwnd, firstValidPid) = AppCatalogValidation.extractFirstValidWindow(validWinPayload)
        assertEquals(7744L, firstValidHwnd)
        assertEquals(5500, firstValidPid)
        assertTrue(AppCatalogValidation.resolveRunningStatus(validWinPayload, firstValidHwnd))
    }

    // =========================================================================
    // 5. DUPLICATE APPLICATION PREVENTION
    // =========================================================================

    @Test
    fun deduplicateApps_mergesCaseInsensitiveDuplicates_andFiltersBlankIds() {
        val raw = listOf(
            RemoteRegisteredApp(appId = "  ", name = "Ghost"),
            RemoteRegisteredApp(appId = "vscode", name = "VS Code", isRunning = false, hwnd = null),
            RemoteRegisteredApp(appId = "VSCode", name = "Visual Studio Code", isRunning = true, hwnd = 3344L, pid = 9001),
            RemoteRegisteredApp(appId = "chrome", name = "Chrome", isRunning = false),
            RemoteRegisteredApp(appId = "CHROME", name = "Google Chrome", isRunning = false)
        )

        val deduped = AppCatalogValidation.deduplicateApps(raw)
        assertEquals(2, deduped.size)
        val vscode = deduped.first { it.appId.equals("vscode", ignoreCase = true) }
        assertTrue(vscode.isRunning)
        assertEquals(3344L, vscode.hwnd)
        assertEquals(9001, vscode.pid)
        assertEquals(1, deduped.count { it.appId.equals("chrome", ignoreCase = true) })

        // Single blank entry is also filtered out
        assertTrue(AppCatalogValidation.deduplicateApps(listOf(RemoteRegisteredApp(appId = "   ", name = ""))).isEmpty())
    }

    // =========================================================================
    // 6, 7, 8, 9. HWND & TASK ID OUTPUT SOURCE VALIDATION
    // =========================================================================

    @Test
    fun outputSourceValidation_enforcesStrictValidHwndOrValidTaskIdRules() {
        // 6. Missing HWND + missing taskId -> Output DISABLED even when isRunning == true
        val runningNoSource = RemoteRegisteredApp(
            appId = "bg_worker",
            name = "Background Worker",
            isRunning = true,
            hwnd = null,
            taskId = null
        )
        assertFalse(AppCatalogValidation.hasValidOutputSource(runningNoSource))

        // 7. Zero and negative HWND -> sanitized to null, Output DISABLED
        assertNull(AppCatalogValidation.sanitizeValidHwnd(null))
        assertNull(AppCatalogValidation.sanitizeValidHwnd(0L))
        assertNull(AppCatalogValidation.sanitizeValidHwnd(-1L))
        assertNull(AppCatalogValidation.sanitizeValidHwnd(-99999L))
        assertEquals(4096L, AppCatalogValidation.sanitizeValidHwnd(4096L))

        val zeroHwndApp = RemoteRegisteredApp(appId = "zero", name = "Zero", isRunning = true, hwnd = 0L, taskId = null)
        val negHwndApp = RemoteRegisteredApp(appId = "neg", name = "Neg", isRunning = true, hwnd = -42L, taskId = null)
        assertFalse(AppCatalogValidation.hasValidOutputSource(zeroHwndApp))
        assertFalse(AppCatalogValidation.hasValidOutputSource(negHwndApp))

        // Valid HWND > 0 -> Output ENABLED
        val validHwndApp = RemoteRegisteredApp(appId = "code", name = "VS Code", isRunning = true, hwnd = 65536L)
        assertTrue(AppCatalogValidation.hasValidOutputSource(validHwndApp))
        assertEquals(65536L, AppCatalogValidation.resolveEffectiveOutputHwnd(validHwndApp))

        // 8. Missing or invalid task IDs -> sanitized to null, Output DISABLED
        listOf(null, "", "   ", "null", "NULL", "none", "None", "task with spaces", "bad\nid").forEach { badTask ->
            assertNull("Expected invalid taskId '$badTask' to sanitize to null", AppCatalogValidation.sanitizeValidTaskId(badTask))
            val app = RemoteRegisteredApp(appId = "cli", name = "CLI", isRunning = true, hwnd = null, taskId = badTask)
            assertFalse("Expected Output disabled for invalid taskId '$badTask'", AppCatalogValidation.hasValidOutputSource(app))
        }

        // 9. Valid non-empty PC Agent task ID -> Output ENABLED even without HWND
        val validTaskRunning = RemoteRegisteredApp(
            appId = "build_cli",
            name = "Build Script",
            isRunning = true,
            hwnd = null,
            taskId = "task-build-42"
        )
        assertEquals("task-build-42", AppCatalogValidation.sanitizeValidTaskId("  task-build-42  "))
        assertTrue(AppCatalogValidation.hasValidOutputSource(validTaskRunning))

        // Completed/stopped task with valid PC Agent task_id still has a valid output source
        val validTaskStopped = validTaskRunning.copy(isRunning = false)
        assertTrue(AppCatalogValidation.hasValidOutputSource(validTaskStopped))

        // Stopped app MUST NOT inherit HWND from a stale matchedWindow
        val stoppedApp = RemoteRegisteredApp(appId = "notepad", name = "Notepad", isRunning = false, hwnd = null, taskId = null)
        val staleWindow = RemoteWindowInfo(id = "777", hwnd = 777L, title = "Notepad", appId = "notepad")
        assertNull(AppCatalogValidation.resolveEffectiveOutputHwnd(stoppedApp, staleWindow))
        assertFalse(AppCatalogValidation.hasValidOutputSource(stoppedApp, staleWindow))
    }

    // =========================================================================
    // 11. REPOSITORY END-TO-END: STATUS MAPPING, DEDUP, REFRESH WITHOUT STALE DATA
    // =========================================================================

    @Test
    fun repository_appListAndRefreshAndStateChanged_preventStaleDataDuplicatesAndInvalidHandles() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val harness = AppHarness(context)
        try {
            harness.establishV2Session()

            // Step 1: Initial app.list with duplicates, zero/negative HWNDs, PID-only stopped app,
            // minimized running app, and valid taskId CLI app
            val initialListDeferred = async { harness.repo.refreshRegisteredApps(forceRefresh = false) }
            val listReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.APP_LIST)
            harness.sendPcResponse(
                requestId = listReq.getString("request_id"),
                action = ProtocolConfig.InnerAction.APP_LIST,
                ok = true,
                data = JSONObject().put(
                    "apps",
                    JSONArray().apply {
                        // Stopped app that happens to report a lingering PID and zero HWND -> MUST stay isRunning=false, hwnd=null
                        put(JSONObject().apply {
                            put("app_id", "chrome")
                            put("name", "Google Chrome")
                            put("available", true)
                            put("running", false)
                            put("pid", 9912)
                            put("hwnd", 0)
                        })
                        // Duplicate chrome entry (case variant) -> MUST NOT produce duplicate row
                        put(JSONObject().apply {
                            put("app_id", "CHROME")
                            put("name", "Google Chrome")
                            put("available", true)
                            put("running", false)
                        })
                        // Running app with hwnd=0 at top level but valid primary_hwnd=88101 -> falls back to 88101
                        put(JSONObject().apply {
                            put("app_id", "vscode")
                            put("name", "VS Code")
                            put("available", true)
                            put("running", true)
                            put("hwnd", 0)
                            put("primary_hwnd", 88101)
                            put("primary_pid", 4120)
                        })
                        // Legitimate minimized app -> running=true preserved with valid HWND
                        put(JSONObject().apply {
                            put("app_id", "antigravity")
                            put("name", "Antigravity")
                            put("available", true)
                            put("status", "minimized")
                            put("hwnd", 55200)
                        })
                        // Running app with negative HWND and invalid "null" taskId -> hwnd=null, taskId=null
                        put(JSONObject().apply {
                            put("app_id", "headless_agent")
                            put("name", "Headless Agent")
                            put("available", true)
                            put("running", true)
                            put("hwnd", -5)
                            put("task_id", "null")
                        })
                        // CLI app with valid task_id and no HWND
                        put(JSONObject().apply {
                            put("app_id", "build_cli")
                            put("name", "Build CLI")
                            put("available", true)
                            put("running", true)
                            put("output_type", "text")
                            put("task_id", "task-cli-99")
                        })
                    }
                )
            )
            assertTrue(initialListDeferred.await().isSuccess)

            val initialApps = withTimeout(2_000L) {
                harness.repo.registeredApps.first { it.size == 5 }
            }
            assertEquals("Duplicate chrome entry must be removed", 5, initialApps.size)

            val chrome = initialApps.first { it.appId.equals("chrome", ignoreCase = true) }
            assertFalse("Stopped app with PID must not be marked running", chrome.isRunning)
            assertNull("Stopped app must have null HWND", chrome.hwnd)
            assertNull("Stopped app must have null PID", chrome.pid)
            assertFalse(AppCatalogValidation.hasValidOutputSource(chrome))

            val vscode = initialApps.first { it.appId == "vscode" }
            assertTrue(vscode.isRunning)
            assertEquals(88101L, vscode.hwnd)
            assertEquals(4120, vscode.pid)
            assertTrue(AppCatalogValidation.hasValidOutputSource(vscode))

            val minimized = initialApps.first { it.appId == "antigravity" }
            assertTrue("Minimized app must remain running", minimized.isRunning)
            assertEquals(55200L, minimized.hwnd)
            assertTrue(AppCatalogValidation.hasValidOutputSource(minimized))

            val headless = initialApps.first { it.appId == "headless_agent" }
            assertTrue(headless.isRunning)
            assertNull("Negative HWND must be sanitized to null", headless.hwnd)
            assertNull("Placeholder 'null' task_id must be sanitized to null", headless.taskId)
            assertFalse("Running app without valid HWND or taskId must not have Output enabled", AppCatalogValidation.hasValidOutputSource(headless))

            val buildCli = initialApps.first { it.appId == "build_cli" }
            assertTrue(buildCli.isRunning)
            assertNull(buildCli.hwnd)
            assertEquals("task-cli-99", buildCli.taskId)
            assertTrue("Valid task_id must enable Output even without HWND", AppCatalogValidation.hasValidOutputSource(buildCli))

            // Step 2: `app.state_changed` transitions build_cli to stopped -> stale hwnd/pid/taskId cleared
            harness.sendPcEvent(
                ProtocolConfig.EventType.APP_STATE_CHANGED,
                JSONObject().apply {
                    put("app_id", "build_cli")
                    put("running", false)
                }
            )
            withTimeout(2_000L) {
                harness.repo.registeredApps.first { list ->
                    val cli = list.firstOrNull { it.appId == "build_cli" }
                    cli != null && !cli.isRunning && cli.taskId == null && cli.hwnd == null
                }
            }

            // Step 3: `app.refresh` updates vscode to stopped and antigravity to stopped without leaking stale HWNDs
            harness.sentFrames.clear()
            val refreshDeferred = async { harness.repo.refreshRegisteredApps(forceRefresh = true) }
            val refreshReq = harness.awaitOutgoingAction(ProtocolConfig.InnerAction.APP_REFRESH)
            harness.sendPcResponse(
                requestId = refreshReq.getString("request_id"),
                action = ProtocolConfig.InnerAction.APP_REFRESH,
                ok = true,
                data = JSONObject().put(
                    "apps",
                    JSONArray().apply {
                        put(JSONObject().apply {
                            put("app_id", "vscode")
                            put("name", "VS Code")
                            put("available", true)
                            put("running", false)
                        })
                        put(JSONObject().apply {
                            put("app_id", "antigravity")
                            put("name", "Antigravity")
                            put("available", true)
                            put("running", false)
                        })
                        put(JSONObject().apply {
                            put("app_id", "chrome")
                            put("name", "Google Chrome")
                            put("available", true)
                            put("running", true)
                            put("hwnd", 90909)
                        })
                    }
                )
            )
            assertTrue(refreshDeferred.await().isSuccess)

            val refreshedApps = withTimeout(2_000L) {
                harness.repo.registeredApps.first { list ->
                    list.size == 3 && list.any { it.appId == "chrome" && it.isRunning }
                }
            }
            assertEquals(3, refreshedApps.size)
            val vscodeAfter = refreshedApps.first { it.appId == "vscode" }
            assertFalse("Refreshed stopped app must not keep stale running=true", vscodeAfter.isRunning)
            assertNull("Refreshed stopped app must not keep stale HWND", vscodeAfter.hwnd)
            assertNull("Refreshed stopped app must not keep stale PID", vscodeAfter.pid)
            assertFalse(AppCatalogValidation.hasValidOutputSource(vscodeAfter))

            val chromeAfter = refreshedApps.first { it.appId == "chrome" }
            assertTrue(chromeAfter.isRunning)
            assertEquals(90909L, chromeAfter.hwnd)
            assertTrue(AppCatalogValidation.hasValidOutputSource(chromeAfter))
        } finally {
            harness.close()
        }
    }

    // =========================================================================
    // 1, 2, 5, 6, 7, 8, 9, 10. COMPOSE UI VERIFICATION ON ApplicationsScreen
    // =========================================================================

    @Test
    fun applicationsScreen_displaysRunningFirstAlphabetically_preventsDuplicates_andValidatesOutputButton() {
        val openedApps = mutableListOf<String>()
        val apps = listOf(
            // Stopped apps placed first in raw input to prove UI sorts Running first + alphabetical
            RemoteRegisteredApp(appId = "z_stopped", name = "Zebra Editor", isRunning = false, hwnd = null, taskId = null),
            RemoteRegisteredApp(appId = "a_stopped", name = "Alpha Notes", isRunning = false, hwnd = null, taskId = null),
            // Duplicate app_id (different case) -> must render only once without LazyColumn key crash
            RemoteRegisteredApp(appId = "A_STOPPED", name = "Alpha Notes Duplicate", isRunning = false, hwnd = null, taskId = null),
            // Running with valid HWND -> Output ENABLED
            RemoteRegisteredApp(appId = "vscode", name = "Visual Studio Code", isRunning = true, hwnd = 44556L),
            // Running minimized with valid HWND -> Output ENABLED
            RemoteRegisteredApp(appId = "browser_min", name = "Browser Minimized", isRunning = true, hwnd = 77889L),
            // Running with NO HWND and NO taskId -> Output DISABLED (isRunning alone must never enable Output)
            RemoteRegisteredApp(appId = "daemon_no_hwnd", name = "Daemon No Handle", isRunning = true, hwnd = null, taskId = null),
            // Running with ZERO HWND and invalid taskId -> Output DISABLED
            RemoteRegisteredApp(appId = "zero_hwnd", name = "Zero Handle App", isRunning = true, hwnd = 0L, taskId = "null"),
            // Running with valid taskId and NO HWND -> Output ENABLED
            RemoteRegisteredApp(appId = "cli_task", name = "CLI Task", isRunning = true, hwnd = null, taskId = "task-valid-7", outputType = AppOutputMode.TEXT)
        )

        // Include a stale window whose title matches "Alpha Notes" (stopped) to confirm UI does NOT
        // falsely flip a_stopped to Running or enable its Output button.
        val staleWindows = listOf(
            RemoteWindowInfo(
                id = "win-stale-1",
                hwnd = 998877L,
                title = "Alpha Notes - Browser Tab",
                processName = "chrome.exe",
                appId = "a_stopped"
            )
        )

        composeRule.setContent {
            Remote296Theme {
                ApplicationsScreen(
                    uiState = activeUiState(apps = apps, windows = staleWindows, isSessionActive = true),
                    onRefreshWindows = {},
                    onFocusWindow = {},
                    onCloseWindow = {},
                    onLaunchApp = {},
                    onOpenAppOutput = { app, _ -> openedApps.add(app.appId) },
                    onOpenWindowOutput = {},
                    onNavigateToDevices = {}
                )
            }
        }
        composeRule.waitForIdle()

        // Running-first + alphabetical visual ordering check:
        // Running group: Browser Minimized < CLI Task < Daemon No Handle < Visual Studio Code < Zero Handle App
        // Not running group: Alpha Notes < Zebra Editor
        val browserTop = composeRule.onNodeWithTag("registered_app_row_browser_min").getBoundsInRoot().top
        val cliTop = composeRule.onNodeWithTag("registered_app_row_cli_task").getBoundsInRoot().top
        val daemonTop = composeRule.onNodeWithTag("registered_app_row_daemon_no_hwnd").getBoundsInRoot().top
        val vscodeTop = composeRule.onNodeWithTag("registered_app_row_vscode").getBoundsInRoot().top
        val zeroTop = composeRule.onNodeWithTag("registered_app_row_zero_hwnd").getBoundsInRoot().top
        val alphaStoppedTop = composeRule.onNodeWithTag("registered_app_row_a_stopped").getBoundsInRoot().top
        val zebraStoppedTop = composeRule.onNodeWithTag("registered_app_row_z_stopped").getBoundsInRoot().top

        assertTrue("Browser Minimized must appear above CLI Task", browserTop < cliTop)
        assertTrue("CLI Task must appear above Daemon No Handle", cliTop < daemonTop)
        assertTrue("Daemon No Handle must appear above Visual Studio Code", daemonTop < vscodeTop)
        assertTrue("Visual Studio Code must appear above Zero Handle App", vscodeTop < zeroTop)
        assertTrue("All running apps must appear above stopped Alpha Notes", zeroTop < alphaStoppedTop)
        assertTrue("Stopped Alpha Notes must appear alphabetically above Zebra Editor", alphaStoppedTop < zebraStoppedTop)

        // Output button states for running apps:
        // 1. Valid HWND (minimized running app) -> ENABLED
        composeRule.onNodeWithTag("registered_app_output_browser_min")
            .assertIsDisplayed()
            .assertIsEnabled()
            .performClick()
        assertEquals(listOf("browser_min"), openedApps)

        // 2. Valid taskId without HWND -> ENABLED
        composeRule.onNodeWithTag("registered_app_output_cli_task")
            .assertIsDisplayed()
            .assertIsEnabled()

        // 3. Running WITHOUT HWND or taskId -> DISABLED
        composeRule.onNodeWithTag("registered_app_output_daemon_no_hwnd")
            .assertIsDisplayed()
            .assertIsNotEnabled()

        // 4. Running with ZERO HWND and placeholder taskId -> DISABLED
        composeRule.onNodeWithTag("registered_app_output_zero_hwnd")
            .assertIsDisplayed()
            .assertIsNotEnabled()

        // Duplicate prevention + disabled Output on stopped app despite stale window match
        assertEquals(1, composeRule.onAllNodesWithTag("registered_app_row_a_stopped").fetchSemanticsNodes().size)
        composeRule.onNodeWithTag("registered_app_output_a_stopped").assertIsNotEnabled()
    }

    @Test
    fun applicationsScreen_disablesOutputForZeroNegativeHwndStoppedAppsAndDisconnectedSession() {
        val apps = listOf(
            RemoteRegisteredApp(appId = "zero_app", name = "Alpha Zero", isRunning = true, hwnd = 0L, taskId = ""),
            RemoteRegisteredApp(appId = "neg_app", name = "Beta Negative", isRunning = true, hwnd = -12L, taskId = "none"),
            RemoteRegisteredApp(appId = "stopped_app", name = "Gamma Stopped", isRunning = false, hwnd = null, taskId = null),
            RemoteRegisteredApp(appId = "stopped_task", name = "Delta Stopped With Task", isRunning = false, hwnd = null, taskId = "task-done-55")
        )

        composeRule.setContent {
            Remote296Theme {
                ApplicationsScreen(
                    uiState = activeUiState(apps = apps, isSessionActive = true),
                    onRefreshWindows = {},
                    onFocusWindow = {},
                    onCloseWindow = {},
                    onLaunchApp = {},
                    onOpenAppOutput = { _, _ -> },
                    onOpenWindowOutput = {},
                    onNavigateToDevices = {}
                )
            }
        }
        composeRule.waitForIdle()

        // Zero HWND + blank taskId -> DISABLED
        composeRule.onNodeWithTag("registered_app_output_zero_app").assertIsNotEnabled()
        // Negative HWND + placeholder taskId -> DISABLED
        composeRule.onNodeWithTag("registered_app_output_neg_app").assertIsNotEnabled()
        // Stopped WITH valid PC Agent task_id -> ENABLED (still viewable task log)
        composeRule.onNodeWithTag("registered_app_output_stopped_task").assertIsEnabled()
        // Stopped without valid output source -> DISABLED
        composeRule.onNodeWithTag("registered_app_output_stopped_app").assertIsNotEnabled()

        // Confirm Running apps appear above Stopped apps visually
        val zeroTop = composeRule.onNodeWithTag("registered_app_row_zero_app").getBoundsInRoot().top
        val negTop = composeRule.onNodeWithTag("registered_app_row_neg_app").getBoundsInRoot().top
        val stoppedTaskTop = composeRule.onNodeWithTag("registered_app_row_stopped_task").getBoundsInRoot().top
        val stoppedAppTop = composeRule.onNodeWithTag("registered_app_row_stopped_app").getBoundsInRoot().top
        assertTrue("Alpha Zero (running) must appear above Beta Negative (running)", zeroTop < negTop)
        assertTrue("Beta Negative (running) must appear above Delta Stopped (not running)", negTop < stoppedTaskTop)
        assertTrue("Delta Stopped must appear alphabetically above Gamma Stopped", stoppedTaskTop < stoppedAppTop)
    }

    @Test
    fun applicationsScreen_disablesOutputWhenSessionDisconnectedEvenWithValidHwnd() {
        val apps = listOf(
            RemoteRegisteredApp(appId = "vscode", name = "VS Code", isRunning = true, hwnd = 12345L)
        )

        composeRule.setContent {
            Remote296Theme {
                ApplicationsScreen(
                    uiState = activeUiState(apps = apps, isSessionActive = false),
                    onRefreshWindows = {},
                    onFocusWindow = {},
                    onCloseWindow = {},
                    onLaunchApp = {},
                    onOpenAppOutput = { _, _ -> },
                    onOpenWindowOutput = {},
                    onNavigateToDevices = {}
                )
            }
        }
        composeRule.waitForIdle()

        composeRule.onNodeWithTag("registered_app_output_vscode").assertIsNotEnabled()
    }
}
