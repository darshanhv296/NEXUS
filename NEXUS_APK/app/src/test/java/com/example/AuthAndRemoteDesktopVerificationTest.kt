package com.example

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.control.FrameAssemblyResult
import com.example.control.RemoteInputController
import com.example.control.ScreenFrameAssembler
import com.example.crypto.AuthCryptoEngine
import com.example.crypto.DeviceIdentityManager
import com.example.crypto.InMemorySecretVault
import com.example.crypto.PasswordFileManager
import com.example.crypto.PasswordFileMatchStatus
import com.example.data.AuthStatus
import com.example.data.Remote296Repository
import com.example.data.SessionCryptoStatus
import com.example.data.db.DeviceEntity
import com.example.data.db.Remote296Database
import com.example.data.prefs.AppPreferencesRepository
import com.example.network.RelayWebSocketClient
import com.example.protocol.ProtocolConfig
import com.example.viewmodel.Remote296UiState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import org.bouncycastle.util.encoders.Base64
import org.json.JSONObject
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
class AuthAndRemoteDesktopVerificationTest {

    @Test
    fun `initial UI state contains no fake monitor resolution or fabricated passfile metadata`() {
        val state = Remote296UiState()
        assertTrue(state.monitors.isEmpty())
        assertNull(state.activeMonitor)
        assertEquals(0, state.screenState.widthPx)
        assertEquals(0, state.screenState.heightPx)
        assertNull(state.screenState.monitorId)
        assertNull(state.screenState.imageBytes)

        assertFalse(state.passwordFile.isLoaded)
        assertNull(state.passwordFile.formatVersion)
        assertNull(state.passwordFile.rotationVersion)
        assertNull(state.passwordFile.rotationIndex)
        assertNull(state.passwordFile.lastValidatedMs)
        assertEquals(PasswordFileMatchStatus.NOT_SELECTED, state.passwordFile.matchStatus)
        assertEquals("Not configured", state.passwordFile.matchStatus.label)
    }

    @Test
    fun `screen frame assembler supports screen_id chunks without total_bytes and rejects corrupt or out-of-order frames`() {
        val assembler = ScreenFrameAssembler()
        val payload = ByteArray(15_000) { ((it * 13) % 251).toByte() }
        val c0 = payload.copyOfRange(0, 5_000)
        val c1 = payload.copyOfRange(5_000, 10_000)
        val c2 = payload.copyOfRange(10_000, 15_000)

        // Chunked assembly with optional totalBytes = -1 (as sent by screen.frame_chunk)
        assertTrue(
            assembler.ingestChunk(
                frameId = "screen-frame-100",
                chunkIndex = 0,
                totalChunks = 3,
                totalBytes = -1,
                chunkBase64 = Base64.toBase64String(c0),
                widthPx = 2560,
                heightPx = 1440,
                monitorId = "screen-1",
                order = 10L
            ) is FrameAssemblyResult.PendingMoreChunks
        )
        assertTrue(
            assembler.ingestChunk(
                frameId = "screen-frame-100",
                chunkIndex = 1,
                totalChunks = 3,
                totalBytes = -1,
                chunkBase64 = Base64.toBase64String(c1),
                widthPx = 2560,
                heightPx = 1440,
                monitorId = "screen-1",
                order = 10L
            ) is FrameAssemblyResult.PendingMoreChunks
        )
        val done = assembler.ingestChunk(
            frameId = "screen-frame-100",
            chunkIndex = 2,
            totalChunks = 3,
            totalBytes = -1,
            chunkBase64 = Base64.toBase64String(c2),
            widthPx = 2560,
            heightPx = 1440,
            monitorId = "screen-1",
            order = 10L
        ) as FrameAssemblyResult.Completed
        assertArrayEquals(payload, done.frame.imageBytes)
        assertEquals(2560, done.frame.widthPx)
        assertEquals(1440, done.frame.heightPx)
        assertEquals("screen-1", done.frame.monitorId)

        // Corrupt base64 chunk is strictly rejected
        val corrupt = assembler.ingestChunk(
            frameId = "screen-frame-101",
            chunkIndex = 0,
            totalChunks = 1,
            totalBytes = -1,
            chunkBase64 = "!!!NOT_BASE64!!!",
            order = 11L
        )
        assertTrue(corrupt is FrameAssemblyResult.Rejected)

        // Out-of-order chunks for the same frame reassemble cleanly (0 -> 2 -> 1)
        val c0Partial = assembler.ingestChunk(
            frameId = "screen-frame-102",
            chunkIndex = 0,
            totalChunks = 3,
            totalBytes = 30,
            chunkBase64 = Base64.toBase64String(ByteArray(10) { 1 }),
            order = 12L
        )
        assertTrue(c0Partial is FrameAssemblyResult.PendingMoreChunks)
        val c2OutOfOrder = assembler.ingestChunk(
            frameId = "screen-frame-102",
            chunkIndex = 2,
            totalChunks = 3,
            totalBytes = 30,
            chunkBase64 = Base64.toBase64String(ByteArray(10) { 3 }),
            order = 12L
        )
        assertTrue(c2OutOfOrder is FrameAssemblyResult.PendingMoreChunks)
        val c1Completed = assembler.ingestChunk(
            frameId = "screen-frame-102",
            chunkIndex = 1,
            totalChunks = 3,
            totalBytes = 30,
            chunkBase64 = Base64.toBase64String(ByteArray(10) { 2 }),
            order = 12L
        )
        assertTrue(c1Completed is FrameAssemblyResult.Completed)

        // Older out-of-order frame sequence is still strictly rejected
        val staleOrderFrame = assembler.ingestChunk(
            frameId = "screen-frame-stale",
            chunkIndex = 0,
            totalChunks = 1,
            totalBytes = 10,
            chunkBase64 = Base64.toBase64String(ByteArray(10)),
            order = 5L
        )
        assertTrue(staleOrderFrame is FrameAssemblyResult.Rejected)
    }

    @Test
    fun `encrypted session round-trip carries screen frame chunks and mouse keyboard events safely`() {
        val androidEphemeral = AuthCryptoEngine.generateEphemeralX25519KeyPair()
        val pcEphemeral = AuthCryptoEngine.generateEphemeralX25519KeyPair()
        val sharedAndroid = androidEphemeral.computeSharedSecret(Base64.decode(pcEphemeral.publicKeyBase64))
        val sharedPc = pcEphemeral.computeSharedSecret(Base64.decode(androidEphemeral.publicKeyBase64))
        assertArrayEquals(sharedAndroid, sharedPc)

        val keys = AuthCryptoEngine.deriveV2DirectionalKeys(
            sharedSecret = sharedAndroid,
            sessionId = "sess-live-296",
            pcDeviceId = "pc-win-1",
            apkId = "and-client-1",
            pcX25519PubB64 = pcEphemeral.publicKeyBase64,
            clientX25519PubB64 = androidEphemeral.publicKeyBase64,
            serverNonce = "srv-nonce-1",
            clientNonce = "cli-nonce-1"
        )
        val androidChannel = AuthCryptoEngine.createClientSessionChannel(keys, "sess-live-296", ttlMs = 300_000L)
        val pcChannel = AuthCryptoEngine.createPcSessionChannelForTest(keys, "sess-live-296", ttlMs = 300_000L)

        // 1. Encrypt a screen.frame_chunk EventMessage from PC (p2c) and decrypt on Android via AES-256-GCM
        val framePayload = JSONObject().apply {
            put("protocol", ProtocolConfig.PROTOCOL_NAME)
            put("version", ProtocolConfig.PROTOCOL_VERSION)
            put("type", "event")
            put("event_type", ProtocolConfig.EventType.SCREEN_FRAME_CHUNK)
            put("data", JSONObject().apply {
                put("screen_id", 0)
                put("frame_id", "f-999")
                put("chunk_index", 0)
                put("total_chunks", 1)
                put("width", 1600)
                put("height", 900)
                put("chunk_b64", Base64.toBase64String(byteArrayOf(1, 2, 3, 4, 5)))
            })
        }
        val encryptedFrame = pcChannel.encrypt(framePayload.toString().toByteArray(StandardCharsets.UTF_8))
        val decryptedAtAndroid = JSONObject(String(androidChannel.decrypt(encryptedFrame), StandardCharsets.UTF_8))
        assertEquals(ProtocolConfig.EventType.SCREEN_FRAME_CHUNK, decryptedAtAndroid.getString("event_type"))
        assertEquals(1600, decryptedAtAndroid.getJSONObject("data").getInt("width"))

        // 2. Android sends mouse press + modifier press, then releaseAllHeldInputs guarantees release events
        val sentActions = mutableListOf<Pair<String, Map<String, Any?>>>()
        val inputScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val inputController = RemoteInputController(inputScope) { action, params ->
            sentActions.add(action to params)
            true
        }
        inputController.sendMouseButtonDown("left", 400, 300)
        inputController.setModifierState("Ctrl", true)
        inputController.sendKeyPress("Enter")
        inputController.releaseAllHeldInputs()

        assertTrue(sentActions.any { it.first == ProtocolConfig.InnerAction.MOUSE_PRESS })
        assertTrue(sentActions.any { it.first == ProtocolConfig.InnerAction.MOUSE_RELEASE })
        assertTrue(sentActions.any { it.first == ProtocolConfig.InnerAction.KEYBOARD_PRESS })
        assertTrue(sentActions.any { it.first == ProtocolConfig.InnerAction.KEYBOARD_RELEASE })
        assertTrue(inputController.getHeldModifiers().isEmpty())

        androidChannel.destroy()
        pcChannel.destroy()
        keys.zeroSensitiveMaterial()
        assertFalse(androidChannel.isValid())
        inputScope.cancel()
    }

    @Test
    fun `repository rejects auth when disconnected or PC offline and clears state on disconnect`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, Remote296Database::class.java)
            .allowMainThreadQueries()
            .build()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val vault = InMemorySecretVault()
        val identityMgr = DeviceIdentityManager(vault)
        val relayClient = RelayWebSocketClient(context, scope)
        val prefsHandle = createIsolatedTestPreferences("auth_rdp_verify")
        val prefs = prefsHandle.prefs
        val repo = Remote296Repository(prefs, db, relayClient, vault, identityMgr, scope = scope)

        // 1. Connect blocked cleanly when connection service is unavailable
        val manualDisconnected = repo.connectToComputer("pc-offline-1", "MyPassword123".toCharArray())
        assertTrue(manualDisconnected.isFailure)
        assertTrue(manualDisconnected.exceptionOrNull()?.message?.contains("unavailable", ignoreCase = true) == true)

        // 2. Pairing blocked cleanly when not connected
        val pairingBlocked = repo.requestPairDevice("pc-offline-1")
        assertTrue(pairingBlocked.isFailure)

        // 3. Offline PC recorded in DB cannot pass control readiness
        db.deviceDao().upsertDevice(
            DeviceEntity(
                deviceId = "pc-offline-1",
                name = "Workstation",
                platform = "Windows",
                isOnline = false,
                isPaired = true,
                lastSeenMs = 1_700_000_000_000L
            )
        )
        val readiness = repo.selectAndCheckControlReadiness("pc-offline-1")
        assertTrue(readiness.isFailure)

        // 4. Local pass.txt load sets localFormatValid=true and leaves lastValidatedMs=null until PC confirms
        val pfManager = PasswordFileManager()
        val loadedMeta = pfManager.loadFromBytes("Entry-Alpha-1\nEntry-Bravo-2\n".toByteArray(), "pass.txt").getOrThrow()
        assertTrue(loadedMeta.isLoaded)
        assertTrue(loadedMeta.localFormatValid)
        assertEquals(PasswordFileMatchStatus.LOADED_UNVERIFIED, loadedMeta.matchStatus)
        assertNull(loadedMeta.lastValidatedMs)
        assertEquals(ProtocolConfig.PASSFILE_FORMAT_VERSION, loadedMeta.formatVersion)
        assertEquals(ProtocolConfig.PASSFILE_ROTATION_VERSION, loadedMeta.rotationVersion)

        // 5. Disconnect cleanly resets session, monitors, and auth state
        repo.disconnectAll(emergency = false)
        assertEquals(AuthStatus.UNAUTHENTICATED, repo.securityState.value.authStatus)
        assertEquals(SessionCryptoStatus.NONE, repo.securityState.value.sessionStatus)
        assertTrue(repo.monitors.value.isEmpty())
        assertNotNull(repo.screenState.value)

        relayClient.shutdown()
        scope.cancel()
        db.close()
    }
}
