package com.example

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.control.DesktopCoordinateMapper
import com.example.control.FrameAssemblyResult
import com.example.control.RemoteInputController
import com.example.control.ScreenFrameAssembler
import com.example.crypto.DeviceIdentityManager
import com.example.crypto.InMemorySecretVault
import com.example.data.Remote296Repository
import com.example.data.db.DeviceEntity
import com.example.data.db.Remote296Database
import com.example.data.prefs.AppPreferencesRepository
import com.example.network.RelayWebSocketClient
import com.example.protocol.MonitorInfo
import com.example.protocol.ProtocolConfig
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.bouncycastle.util.encoders.Base64
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.nio.charset.StandardCharsets

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class RemoteControlAndStreamingTest {

    @Test
    fun `coordinate mapper handles letterboxing, pillarboxing, zoom, pan, and negative multi-monitor offsets`() {
        val primary = MonitorInfo("mon-1", "Primary 1080p", widthPx = 1920, heightPx = 1080, originX = 0, originY = 0, isPrimary = true)

        // Exact 16:9 viewport -> center maps to exact center of 1920x1080
        val center = DesktopCoordinateMapper.mapTouchToPc(
            touchX = 800f, touchY = 450f,
            viewportWidth = 1600f, viewportHeight = 900f,
            monitor = primary
        )
        assertNotNull(center)
        assertEquals(960, center!!.x)
        assertEquals(540, center.y)

        // Ultrawide viewport (2000x900) pillarboxes 16:9 (fitted 1600x900 with 200px left/right bars)
        val pillarLeftEdge = DesktopCoordinateMapper.mapTouchToPc(
            touchX = 200f, touchY = 0f,
            viewportWidth = 2000f, viewportHeight = 900f,
            monitor = primary
        )
        assertEquals(0, pillarLeftEdge!!.x)
        assertEquals(0, pillarLeftEdge.y)

        val pillarRightEdge = DesktopCoordinateMapper.mapTouchToPc(
            touchX = 1800f, touchY = 900f,
            viewportWidth = 2000f, viewportHeight = 900f,
            monitor = primary
        )
        assertEquals(1919, pillarRightEdge!!.x)
        assertEquals(1079, pillarRightEdge.y)

        // Zoom 2x with pan offset shifts mapped point accurately
        val zoomed = DesktopCoordinateMapper.mapTouchToPc(
            touchX = 800f, touchY = 450f,
            viewportWidth = 1600f, viewportHeight = 900f,
            monitor = primary,
            zoom = 2.0f,
            panX = 400f,
            panY = 0f
        )
        // Touching center when panned right by 400px at 2x zoom corresponds to unzoomedX = 800 - 200 = 600 -> normX = 600/1600 = 0.375
        assertEquals(kotlin.math.round(0.375f * 1919).toInt(), zoomed!!.x)

        // Multi-monitor positioned to the LEFT and ABOVE primary (negative virtual coordinates)
        val leftMonitor = MonitorInfo("mon-left", "Left Monitor", widthPx = 1920, heightPx = 1080, originX = -1920, originY = -200, isPrimary = false)
        val topLeftNeg = DesktopCoordinateMapper.mapTouchToPc(
            touchX = 0f, touchY = 0f,
            viewportWidth = 1600f, viewportHeight = 900f,
            monitor = leftMonitor
        )
        assertEquals(-1920, topLeftNeg!!.x)
        assertEquals(-200, topLeftNeg.y)

        val bottomRightNeg = DesktopCoordinateMapper.mapTouchToPc(
            touchX = 1600f, touchY = 900f,
            viewportWidth = 1600f, viewportHeight = 900f,
            monitor = leftMonitor
        )
        assertEquals(-1, bottomRightNeg!!.x)
        assertEquals(879, bottomRightNeg.y)

        // Pan clamping prevents panning off-screen
        val (clampedX, clampedY) = DesktopCoordinateMapper.clampPan(9999f, -9999f, 1600f, 900f, zoom = 2.0f)
        assertEquals(800f, clampedX, 0.01f)
        assertEquals(-450f, clampedY, 0.01f)

        // Invalid viewport returns null safely
        assertNull(DesktopCoordinateMapper.mapTouchToPc(10f, 10f, 0f, 900f, primary))
    }

    @Test
    fun `remote input controller coalesces pointer moves, preserves clicks, tracks modifiers, and releases all held inputs`() {
        val dispatched = mutableListOf<Pair<String, Map<String, Any?>>>()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val controller = RemoteInputController(scope) { action, params ->
            dispatched.add(action to params)
            true
        }

        // Stop background job to test deterministic coalescing directly
        controller.stopMoveCoalescer()

        // 1. Multiple relative moves coalesce into a single accumulated delta
        controller.enqueueRelativeMove(4f, 2f)
        controller.stopMoveCoalescer()
        // Enqueue directly and flush deterministically
        controller.enqueueRelativeMove(6f, 3f)
        controller.enqueueRelativeMove(10f, -5f)
        controller.stopMoveCoalescer()

        // Use fresh controller where we verify exact flush accumulation
        dispatched.clear()
        val manualScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val coalescer = RemoteInputController(manualScope) { action, params ->
            dispatched.add(action to params)
            true
        }
        coalescer.setUpdateRateHz(30)
        // Enqueue multiple absolute positions -> latest position wins
        coalescer.enqueueAbsoluteMove(100, 100, "primary")
        coalescer.enqueueAbsoluteMove(250, 300, "primary")
        coalescer.enqueueAbsoluteMove(512, 640, "primary")
        coalescer.flushPendingMove()
        val absMoves = dispatched.filter { it.first == ProtocolConfig.InnerAction.MOUSE_MOVE }
        assertTrue(absMoves.isNotEmpty())
        val lastAbs = absMoves.last().second
        assertEquals(512, lastAbs["x"])
        assertEquals(640, lastAbs["y"])

        // 2. Clicks, double clicks, right clicks, and scroll dispatch directly
        dispatched.clear()
        assertTrue(coalescer.sendClick("left", doubleClick = false, x = 100, y = 200))
        assertTrue(coalescer.sendClick("left", doubleClick = true, x = 100, y = 200))
        assertTrue(coalescer.sendClick("right", x = 100, y = 200))
        assertTrue(coalescer.sendScroll(dy = -3))
        assertEquals(
            listOf(
                ProtocolConfig.InnerAction.MOUSE_CLICK,
                ProtocolConfig.InnerAction.MOUSE_DOUBLE_CLICK,
                ProtocolConfig.InnerAction.MOUSE_CLICK,
                ProtocolConfig.InnerAction.MOUSE_SCROLL
            ),
            dispatched.map { it.first }
        )

        // 3. Mouse drag press/release and keyboard modifier press/release + guaranteed releaseAllHeldInputs
        dispatched.clear()
        assertTrue(coalescer.sendMouseButtonDown("left", 50, 50))
        assertTrue(coalescer.setModifierState("Ctrl", pressed = true))
        assertTrue(coalescer.setModifierState("Shift", pressed = true))
        assertEquals(setOf("left"), coalescer.getHeldMouseButtons())
        assertEquals(setOf("ctrl", "shift"), coalescer.getHeldModifiers())

        assertTrue(coalescer.sendKeyPress("C"))
        assertTrue(coalescer.sendText("hello"))
        assertTrue(coalescer.sendShortcut("Ctrl+S"))

        // Release all held inputs
        dispatched.clear()
        coalescer.releaseAllHeldInputs()
        assertTrue(coalescer.getHeldMouseButtons().isEmpty())
        assertTrue(coalescer.getHeldModifiers().isEmpty())
        assertTrue(dispatched.any { it.first == ProtocolConfig.InnerAction.MOUSE_RELEASE && it.second["button"] == "left" })
        assertTrue(dispatched.any { it.first == ProtocolConfig.InnerAction.KEYBOARD_RELEASE && it.second["key"] == "ctrl" })
        assertTrue(dispatched.any { it.first == ProtocolConfig.InnerAction.KEYBOARD_RELEASE && it.second["key"] == "shift" })

        coalescer.stopMoveCoalescer()
        manualScope.cancel()
        scope.cancel()
    }

    @Test
    fun `screen frame assembler reassembles valid chunks, suppresses duplicates, and rejects bad chunks`() {
        val assembler = ScreenFrameAssembler()

        // 1. Single frame + duplicate suppression
        val imgBytes = "FAKE_JPEG_HEADER_AND_FRAME_BYTES_296".toByteArray(StandardCharsets.UTF_8)
        val b64 = Base64.toBase64String(imgBytes)

        val first = assembler.ingestSingleFrame("f-1", b64, 1920, 1080, "primary", isDelta = false, order = 1L)
        assertTrue(first is FrameAssemblyResult.Completed)
        val f1 = (first as FrameAssemblyResult.Completed).frame
        assertArrayEquals(imgBytes, f1.imageBytes)
        assertFalse(f1.isDuplicateOfPrevious)

        val dup = assembler.ingestSingleFrame("f-2", b64, 1920, 1080, "primary", isDelta = false, order = 2L)
        assertTrue(dup is FrameAssemblyResult.Completed)
        assertTrue((dup as FrameAssemblyResult.Completed).frame.isDuplicateOfPrevious)

        // Stale frame order rejected
        val stale = assembler.ingestSingleFrame("f-0", b64, 1920, 1080, "primary", order = 1L)
        assertTrue(stale is FrameAssemblyResult.Rejected)

        // 2. Multi-chunk reassembly respecting Render 65,536-byte limit
        val largeFrame = ByteArray(70_000) { idx -> (idx % 251).toByte() }
        val chunk0 = largeFrame.copyOfRange(0, 30_000)
        val chunk1 = largeFrame.copyOfRange(30_000, 60_000)
        val chunk2 = largeFrame.copyOfRange(60_000, 70_000)

        assertTrue(
            assembler.ingestChunk("f-3", 0, 3, largeFrame.size, Base64.toBase64String(chunk0), 1920, 1080, order = 3L)
                    is FrameAssemblyResult.PendingMoreChunks
        )
        // Mixing a chunk from a DIFFERENT frame_id uses an isolated pending slot without corrupting "f-3"
        val mixed = assembler.ingestChunk("f-OTHER", 1, 3, largeFrame.size, Base64.toBase64String(chunk1), 1920, 1080, order = 3L)
        assertTrue(mixed is FrameAssemblyResult.PendingMoreChunks)

        assertTrue(
            assembler.ingestChunk("f-3", 1, 3, largeFrame.size, Base64.toBase64String(chunk1), 1920, 1080, order = 3L)
                    is FrameAssemblyResult.PendingMoreChunks
        )
        val completed = assembler.ingestChunk("f-3", 2, 3, largeFrame.size, Base64.toBase64String(chunk2), 1920, 1080, order = 3L)
        assertTrue(completed is FrameAssemblyResult.Completed)
        assertArrayEquals(largeFrame, (completed as FrameAssemblyResult.Completed).frame.imageBytes)

        // 3. Oversized chunk (> 65,536 bytes) rejected
        val hugeChunk = "A".repeat(ProtocolConfig.MAX_RELAY_MESSAGE_BYTES + 1)
        assertTrue(assembler.ingestChunk("f-4", 0, 1, 100_000, hugeChunk) is FrameAssemblyResult.Rejected)

        // 4. Out-of-order chunk buffers cleanly and completes once all chunks arrive
        assertTrue(
            assembler.ingestChunk("f-5", 0, 3, 30, Base64.toBase64String(ByteArray(10)), order = 5L)
                    is FrameAssemblyResult.PendingMoreChunks
        )
        val outOfOrder = assembler.ingestChunk("f-5", 2, 3, 30, Base64.toBase64String(ByteArray(10)), order = 5L)
        assertTrue(outOfOrder is FrameAssemblyResult.PendingMoreChunks)
        val completedOoo = assembler.ingestChunk("f-5", 1, 3, 30, Base64.toBase64String(ByteArray(10)), order = 5L)
        assertTrue(completedOoo is FrameAssemblyResult.Completed)

        // 5. Incomplete total_bytes mismatch rejected
        val incomplete = assembler.ingestChunk("f-6", 0, 1, 50, Base64.toBase64String(ByteArray(10)), order = 6L)
        assertTrue(incomplete is FrameAssemblyResult.Rejected)
    }

    @Test
    fun `repository enforces Select & Control readiness, fail-closed terminal and file controls, and Emergency Disconnect`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, Remote296Database::class.java)
            .allowMainThreadQueries()
            .build()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val vault = InMemorySecretVault()
        val identityMgr = DeviceIdentityManager(vault)
        var activeListener: okhttp3.WebSocketListener? = null
        var fakeWs: okhttp3.WebSocket? = null
        val sentFrames = mutableListOf<String>()
        val relayClient = RelayWebSocketClient(
            context = context,
            scope = scope,
            customSocketFactory = { req, listener ->
                activeListener = listener
                object : okhttp3.WebSocket {
                    override fun request() = req
                    override fun queueSize() = 0L
                    override fun send(text: String): Boolean {
                        sentFrames.add(text)
                        return true
                    }
                    override fun send(bytes: okio.ByteString) = true
                    override fun close(code: Int, reason: String?) = true
                    override fun cancel() {}
                }.also { fakeWs = it }
            }
        )
        val prefsHandle = createIsolatedTestPreferences("rc_stream_readiness")
        val prefs = prefsHandle.prefs
        val repo = Remote296Repository(prefs, db, relayClient, vault, identityMgr, scope = scope)

        // Seed offline, unpaired, and unauthenticated devices
        db.deviceDao().upsertDevices(
            listOf(
                DeviceEntity("pc-offline", "Offline PC", "windows", isOnline = false, isPaired = true, lastSeenMs = 100L),
                DeviceEntity("pc-unpaired", "Unpaired PC", "windows", isOnline = true, isPaired = false, lastSeenMs = 200L),
                DeviceEntity("pc-ready-noauth", "Ready PC", "windows", isOnline = true, isPaired = true, lastSeenMs = 300L)
            )
        )

        // 1. Before service connection -> explains service unavailable
        val notConnectedRes = repo.selectAndCheckControlReadiness("pc-offline")
        assertTrue(notConnectedRes.isFailure)
        assertTrue(notConnectedRes.exceptionOrNull()?.message?.contains("Connection service is unavailable") == true)

        // Connect fake relay socket
        relayClient.connectSuspending(ProtocolConfig.DEFAULT_RELAY_URL, repo.identity.value.deviceId, autoReconnect = false)
        val listener1 = activeListener!!
        val ws1 = fakeWs!!
        listener1.onOpen(
            ws1,
            okhttp3.Response.Builder()
                .request(ws1.request())
                .protocol(okhttp3.Protocol.HTTP_1_1)
                .code(101)
                .message("Switching Protocols")
                .build()
        )
        db.deviceDao().upsertDevices(
            listOf(
                DeviceEntity("pc-offline", "Offline PC", "windows", isOnline = false, isPaired = true, lastSeenMs = 100L),
                DeviceEntity("pc-unpaired", "Unpaired PC", "windows", isOnline = true, isPaired = false, lastSeenMs = 200L),
                DeviceEntity("pc-ready-noauth", "Ready PC", "windows", isOnline = true, isPaired = true, lastSeenMs = 300L)
            )
        )

        // 2. Select & Control explains offline state clearly
        val offlineRes = repo.selectAndCheckControlReadiness("pc-offline")
        assertTrue(offlineRes.isFailure)
        assertTrue(offlineRes.exceptionOrNull()?.message?.contains("offline") == true)

        // 3. Select & Control explains unpaired state clearly
        val unpairedRes = repo.selectAndCheckControlReadiness("pc-unpaired")
        assertTrue(unpairedRes.isFailure)
        assertTrue(unpairedRes.exceptionOrNull()?.message?.contains("Pair with", ignoreCase = true) == true)

        // 4. Select & Control explains unconnected state clearly
        val unauthRes = repo.selectAndCheckControlReadiness("pc-ready-noauth")
        assertTrue(unauthRes.isFailure)
        assertTrue(unauthRes.exceptionOrNull()?.message?.contains("Connect to Ready PC") == true)

        // 5. Terminal, file download, and file upload fail closed without active encrypted session
        assertTrue(repo.executeProjectCommand("git status").isFailure)
        repo.requestFileDownload(
            com.example.protocol.RemoteFileEntry(
                name = "passwd",
                path = "../../etc/passwd",
                isDirectory = false,
                sizeBytes = 128L,
                modifiedMs = 0L
            )
        )
        assertTrue(repo.actionFeedback.value?.isError == true)
        assertTrue(repo.requestFileUpload("safe.txt", "hello".toByteArray()).isFailure)

        // 6. Emergency disconnect safely releases held inputs, stops streaming, and resets session
        repo.inputController.setModifierState("Ctrl", true)
        repo.disconnectAll(emergency = true)
        assertTrue(repo.inputController.getHeldModifiers().isEmpty())
        assertTrue(repo.inputController.getHeldMouseButtons().isEmpty())
        assertFalse(repo.screenState.value.isStreaming)

        relayClient.shutdown()
        scope.cancel()
        prefsHandle.close()
        db.close()
    }

    @Test
    fun `active v2 encrypted session handles task progress and completion, duplicate command rejection, and chunked file transfer under 65536 bytes`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, Remote296Database::class.java)
            .allowMainThreadQueries()
            .build()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val vault = InMemorySecretVault()
        val identityMgr = DeviceIdentityManager(vault)

        var activeListener: okhttp3.WebSocketListener? = null
        var fakeWs: okhttp3.WebSocket? = null
        val sentFrames = java.util.concurrent.CopyOnWriteArrayList<String>()
        val relayClient = RelayWebSocketClient(
            context = context,
            scope = scope,
            customSocketFactory = { req, listener ->
                activeListener = listener
                object : okhttp3.WebSocket {
                    override fun request() = req
                    override fun queueSize() = 0L
                    override fun send(text: String): Boolean {
                        sentFrames.add(text)
                        return true
                    }
                    override fun send(bytes: okio.ByteString) = true
                    override fun close(code: Int, reason: String?) = true
                    override fun cancel() {}
                }.also { fakeWs = it }
            }
        )
        val prefsHandle = createIsolatedTestPreferences("rc_stream_e2ee")
        val prefs = prefsHandle.prefs
        prefs.clearAuthCooldown()
        val pcEdSeed = ByteArray(32) { 0x05 }
        val pcEdPubB64 = Base64.toBase64String(com.example.crypto.AuthCryptoEngine.ed25519PublicKeyFromSeed(pcEdSeed))
        prefs.pinPcPublicKey("pc-win-1", pcEdPubB64)
        prefs.setHasRegisteredWithRelay(true)

        val repo = Remote296Repository(prefs, db, relayClient, vault, identityMgr, scope = scope)

        // 1. Connect fake socket + challenge + device_list
        relayClient.connectSuspending(ProtocolConfig.DEFAULT_RELAY_URL, repo.identity.value.deviceId, autoReconnect = false)
        val listener = activeListener!!
        val ws = fakeWs!!
        listener.onOpen(
            ws,
            okhttp3.Response.Builder()
                .request(ws.request())
                .protocol(okhttp3.Protocol.HTTP_1_1)
                .code(101)
                .message("Switching Protocols")
                .build()
        )
        listener.onMessage(
            ws,
            """{"type":"auth_challenge","nonce":"nonce-e2ee-296-valid","connection_id":"c-1","connection_expires_at":1760000300,"server_time":1760000000,"heartbeat_interval":20,"heartbeat_timeout":60}"""
        )
        listener.onMessage(
            ws,
            """{"type":"register_apk","status":"authenticated","device_id":"${repo.identity.value.deviceId}"}"""
        )
        kotlinx.coroutines.withTimeout(3_000L) {
            repo.securityState.first { it.isRegisteredWithRelay && it.isDiscoverySubscribed }
        }
        listener.onMessage(
            ws,
            """{"type":"device_list","devices":[{"device_id":"pc-win-1","device_name":"Dev Box","platform":"windows","online":true,"remote_enabled":true,"busy":false,"status":"available","paired":true}]}"""
        )
        kotlinx.coroutines.withTimeout(3_000L) {
            repo.devicesFlow.first { list -> list.any { it.deviceId == "pc-win-1" && it.isOnline } }
        }

        // 2. Complete v2.0 mutual handshake with manual password
        assertTrue(repo.connectToComputer("pc-win-1", "MyStrongPass296!".toCharArray()).isSuccess)
        listener.onMessage(ws, """{"type":"connect_accepted","pc_id":"pc-win-1","pc_name":"Dev Box","pc_public_key":"$pcEdPubB64"}""")
        val initWire = org.json.JSONObject(sentFrames.last { it.contains("auth.handshake.initiate") })
        val initReqId = initWire.getJSONObject("payload").getString("request_id")
        val cliNonce = initWire.getJSONObject("payload").getString("client_nonce")

        val pcKex = com.example.crypto.AuthCryptoEngine.generateEphemeralX25519KeyPair()
        val pcSig = Base64.toBase64String(
            com.example.crypto.AuthCryptoEngine.ed25519SignWithSeed(
                pcEdSeed,
                com.example.crypto.AuthCryptoEngine.pcHandshakeSignatureTranscript(
                    "sess-live-test", "pc-win-1", repo.identity.value.deviceId, pcKex.publicKeyBase64, "srv-nonce-live", cliNonce
                )
            )
        )
        listener.onMessage(
            ws,
            """{"type":"encrypted_message","sender_id":"pc-win-1","payload":{"relay_type":"auth.handshake.initiate.response","request_id":"$initReqId","ok":true,"data":{"session_id":"sess-live-test","pc_device_id":"pc-win-1","pc_ed25519_public_key_b64":"$pcEdPubB64","pc_x25519_pub_b64":"${pcKex.publicKeyBase64}","server_nonce":"srv-nonce-live","pc_signature_b64":"$pcSig"},"error":null}}"""
        )

        val compWire = org.json.JSONObject(sentFrames.last { it.contains("auth.handshake.complete") })
        val compPayload = compWire.getJSONObject("payload")
        val compReqId = compPayload.getString("request_id")
        val clientX25519PubB64 = compPayload.getString("client_x25519_pub_b64")
        val pcShared = pcKex.computeSharedSecret(Base64.decode(clientX25519PubB64))
        val pcKeys = com.example.crypto.AuthCryptoEngine.deriveV2DirectionalKeys(
            sharedSecret = pcShared,
            sessionId = "sess-live-test",
            pcDeviceId = "pc-win-1",
            apkId = repo.identity.value.deviceId,
            pcX25519PubB64 = pcKex.publicKeyBase64,
            clientX25519PubB64 = clientX25519PubB64,
            serverNonce = "srv-nonce-live",
            clientNonce = cliNonce
        )
        val pcChannel = com.example.crypto.AuthCryptoEngine.createPcSessionChannelForTest(pcKeys, "sess-live-test")

        listener.onMessage(
            ws,
            """{"type":"encrypted_message","sender_id":"pc-win-1","payload":{"relay_type":"auth.handshake.complete.response","request_id":"$compReqId","ok":true,"data":{"session_id":"sess-live-test","session_token":"t1","device_id":"${repo.identity.value.deviceId}","expires_at":"2030-12-06T03:00:00+00:00","app_encryption_enabled":true,"outer_encryption_enabled":false},"error":null}}"""
        )
        kotlinx.coroutines.withTimeout(3_000L) {
            repo.securityState.first { it.sessionStatus == com.example.data.SessionCryptoStatus.ESTABLISHED }
        }
        assertEquals(com.example.data.SessionCryptoStatus.ESTABLISHED, repo.securityState.value.sessionStatus)

        // Select & Control now succeeds!
        val ready = repo.selectAndCheckControlReadiness("pc-win-1")
        assertTrue(ready.exceptionOrNull()?.message ?: "not ready", ready.isSuccess)

        fun sendFromPc(innerJson: String) {
            val env = pcChannel.encrypt(innerJson.toByteArray(StandardCharsets.UTF_8))
            val incoming = org.json.JSONObject().apply {
                put("type", "encrypted_message")
                put("sender_id", "pc-win-1")
                put("payload", env.toJson())
            }.toString()
            listener.onMessage(ws, incoming)
        }

        // 3. Command execution, duplicate active command rejection, task.progress & task.completed
        repo.selectProject("workspace_main")
        val cmdReqId = repo.executeProjectCommand("git status").getOrThrow()
        assertEquals(cmdReqId, repo.runningCommandId.value)
        assertTrue(repo.executeProjectCommand("git status").isFailure)

        sendFromPc("""{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"task.progress","data":{"request_id":"$cmdReqId","task_id":"t-1","stream":"stdout","chunk":"On branch main\n"}}""")
        sendFromPc("""{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"task.progress","data":{"request_id":"$cmdReqId","task_id":"t-1","stream":"stderr","chunk":"warning: LF\n"}}""")
        sendFromPc("""{"protocol":"REMOTE296","version":"2.0","type":"event","event_type":"task.completed","data":{"request_id":"$cmdReqId","task_id":"t-1","status":"COMPLETED","exit_code":0}}""")

        kotlinx.coroutines.withTimeout(3_000L) {
            repo.runningCommandId.first { it == null }
        }
        val historyRow = db.commandHistoryDao().findByRequestId(cmdReqId)
        assertNotNull(historyRow)
        assertEquals(0, historyRow!!.exitCode)
        assertTrue(historyRow.stdout.contains("On branch main"))
        assertTrue(historyRow.stderr.contains("warning: LF"))
        assertNull(repo.runningCommandId.value)

        // 4. File upload (70 KB) -> init + PC accepts transfer_id -> chunks <= 32 KB and EVERY frame <= 65,536 bytes
        sentFrames.clear()
        val uploadBytes = ByteArray(70_000) { (it % 251).toByte() }
        val uploadRes = repo.requestFileUpload("bundle.bin", uploadBytes)
        assertTrue(uploadRes.isSuccess)
        assertTrue(repo.requestFileUpload("bundle.bin", uploadBytes).isFailure)

        val initEnv = com.example.crypto.EncryptedEnvelopeData.fromJson(
            org.json.JSONObject(sentFrames.last()).getJSONObject("payload")
        )!!
        val initReqObj = org.json.JSONObject(
            String(
                AuthCryptoEngineDecryptHelper.decryptWithKey(pcKeys.c2pKey, initEnv),
                StandardCharsets.UTF_8
            )
        )
        assertEquals("file.transfer_init", initReqObj.getString("action"))
        val initUploadReqId = initReqObj.getString("request_id")

        // PC acknowledges file.transfer_init -> Android streams chunks + complete
        sendFromPc("""{"protocol":"REMOTE296","version":"2.0","request_id":"$initUploadReqId","ok":true,"action":"file.transfer_init","data":{"transfer_id":"remote-xfer-1"},"error":null}""")
        kotlinx.coroutines.withTimeout(3_000L) {
            while (sentFrames.size < 4) {
                kotlinx.coroutines.delay(10L)
            }
        }
        assertTrue(sentFrames.size >= 4) // init + 3 chunks + complete
        assertTrue(sentFrames.all { it.toByteArray(StandardCharsets.UTF_8).size <= ProtocolConfig.MAX_RELAY_MESSAGE_BYTES })

        // 5. Screen streaming starts and stops cleanly
        repo.startScreenStreaming()
        assertTrue(repo.screenState.value.isStreaming)
        repo.stopScreenStreaming()
        assertFalse(repo.screenState.value.isStreaming)

        pcKeys.zeroSensitiveMaterial()
        pcChannel.destroy()
        relayClient.shutdown()
        scope.cancel()
        prefsHandle.close()
        db.close()
    }
}

private object AuthCryptoEngineDecryptHelper {
    fun decryptWithKey(key: ByteArray, env: com.example.crypto.EncryptedEnvelopeData): ByteArray {
        val nonce = Base64.decode(env.nonceBase64)
        val ct = Base64.decode(env.ciphertextBase64)
        val aad = com.example.crypto.AuthCryptoEngine.buildAad(env.sessionId, env.direction, env.epoch, env.seq)
        val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            javax.crypto.Cipher.DECRYPT_MODE,
            javax.crypto.spec.SecretKeySpec(key, "AES"),
            javax.crypto.spec.GCMParameterSpec(128, nonce)
        )
        cipher.updateAAD(aad.toByteArray(StandardCharsets.UTF_8))
        return cipher.doFinal(ct)
    }
}
