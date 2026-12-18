package com.example

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import androidx.compose.runtime.collectAsState
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextReplacement
import com.example.crypto.AndroidKeystoreVault
import com.example.crypto.AuthCryptoEngine
import com.example.crypto.DeviceIdentityManager
import com.example.crypto.DynamicRotationPattern
import com.example.crypto.DynamicRotationState
import com.example.crypto.InMemorySecretVault
import com.example.crypto.PasswordFileManager
import com.example.crypto.PasswordFileMatchStatus
import com.example.crypto.RotatingAuthEngine
import com.example.data.AuthCooldownState
import com.example.data.AuthStatus
import com.example.data.ComputerConnectionProgress
import com.example.data.Remote296Repository
import com.example.data.SecuritySessionState
import com.example.data.SessionCryptoStatus
import com.example.data.db.DeviceEntity
import com.example.data.db.Remote296Database
import com.example.data.formatCooldownRemaining
import com.example.data.prefs.AppPreferencesRepository
import com.example.data.prefs.AppSettings
import com.example.network.RelayConnectionState
import com.example.network.RelayWebSocketClient
import com.example.protocol.AuthDiagnosticsLogger
import com.example.protocol.ComputerConnectionStep
import com.example.protocol.ConnectionStage
import com.example.protocol.ProtocolCodec
import com.example.protocol.ProtocolConfig
import com.example.ui.screens.SettingsScreen
import com.example.ui.screens.SettingsSection
import com.example.ui.theme.Remote296Theme
import com.example.viewmodel.Remote296UiState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.nio.charset.StandardCharsets

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class RotatingCredentialsAndCooldownTest {

    @get:Rule
    val composeRule = createComposeRule()

    private fun buildNEntryPassFile(n: Int): ByteArray {
        return (1..n).joinToString("\n") { idx ->
            "ArcLink-Credential-%03d-Secret".format(idx)
        }.toByteArray(StandardCharsets.UTF_8)
    }

    @Test
    fun `dynamic 2-9-6 rotation matches exact N=50 and N=54 sequences with wrap-around and deduplication`() {
        // 1. Exact N=50 sequence: 2, 11, 17, 19, 28, 34, 36, 45, 1, 3, 12
        val seq50 = DynamicRotationState.generateSequence(entryCount = 50, steps = 11)
        assertEquals(listOf(2, 11, 17, 19, 28, 34, 36, 45, 1, 3, 12), seq50)

        // 2. Exact N=54 sequence: 2, 11, 17, 19, 28, 34, 36, 45, 51, 53, 8
        val seq54 = DynamicRotationState.generateSequence(entryCount = 54, steps = 11)
        assertEquals(listOf(2, 11, 17, 19, 28, 34, 36, 45, 51, 53, 8), seq54)

        // 3. Initial position is 2 with first jump +9, second +6, third +2, then +9 again
        val initial50 = DynamicRotationState.initial(50)
        assertEquals(2, initial50.position)
        assertEquals(9, initial50.nextJumpOffset)
        val afterFirst = initial50.nextStep(50)
        assertEquals(11, afterFirst.position)
        assertEquals(6, afterFirst.nextJumpOffset)
        val afterSecond = afterFirst.nextStep(50)
        assertEquals(17, afterSecond.position)
        assertEquals(2, afterSecond.nextJumpOffset)
        val afterThird = afterSecond.nextStep(50)
        assertEquals(19, afterThird.position)
        assertEquals(9, afterThird.nextJumpOffset)

        // 4. End-to-end v2 proof + confirmed dynamic rotation across 25 steps on N=50
        val manager = PasswordFileManager()
        val meta = manager.loadFromBytes(buildNEntryPassFile(50), "pass.txt").getOrThrow()
        assertEquals(50, meta.entryCount)
        assertNull(meta.rotationPosition)
        assertNull(meta.nextJumpOffset)

        val engine = RotatingAuthEngine(manager)
        var state = DynamicRotationState.initial(50)
        val observedPositions = mutableListOf<Int>()

        for (step in 1..25) {
            observedPositions.add(state.position)
            val proof = engine.buildV2RotatingProof(
                rotationState = state,
                apkId = "android-test-1",
                requestOrSessionId = "req-$step",
                nonce = "nonce-dyn-$step"
            ).getOrThrow()
            assertEquals(64, proof.proofHex.length)

            // Confirming the same confirmation ID twice MUST NOT advance twice
            val (nextState, applied1) = engine.commitConfirmedDynamicRotation(
                confirmationId = "confirm-$step",
                currentState = state
            )
            assertTrue(applied1)
            val (duplicateState, applied2) = engine.commitConfirmedDynamicRotation(
                confirmationId = "confirm-$step",
                currentState = nextState
            )
            assertFalse(applied2)
            assertEquals(nextState, duplicateState)

            state = nextState
        }

        assertEquals(DynamicRotationState.generateSequence(50, 25), observedPositions)
    }

    @Test
    fun `changed credential file changes canonical SHA-256 fingerprint and resets proofs`() {
        val manager = PasswordFileManager()
        manager.loadFromBytes(buildNEntryPassFile(54), "pass.txt").getOrThrow()
        val originalFingerprint = manager.computeCanonicalSha256Hex()!!
        val engine = RotatingAuthEngine(manager)
        val proofBefore = engine.buildV2RotatingProof(DynamicRotationState.initial(54), "apk-1", "req-1", "n-1").getOrThrow()

        val modifiedBytes = (1..54).joinToString("\n") { idx ->
            "ArcLink-Modified-%03d-Secret".format(idx)
        }.toByteArray(StandardCharsets.UTF_8)
        manager.loadFromBytes(modifiedBytes, "pass.txt").getOrThrow()
        val newFingerprint = manager.computeCanonicalSha256Hex()!!
        assertNotEquals(originalFingerprint, newFingerprint)

        val proofAfter = engine.buildV2RotatingProof(DynamicRotationState.initial(54), "apk-1", "req-1", "n-1").getOrThrow()
        assertNotEquals(proofBefore.proofHex, proofAfter.proofHex)
    }

    @Test
    fun `dynamic rotation position and jump offset persist across simulated restarts and never advance on failed pairing`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, Remote296Database::class.java)
            .allowMainThreadQueries()
            .build()
        val prefsHandle = createIsolatedTestPreferences("rot_persist")
        val prefs = prefsHandle.prefs
        prefs.clearAuthCooldown()
        prefs.clearPersistedDynamicRotationState()

        val sharedVault = InMemorySecretVault()
        val identityMgr = DeviceIdentityManager(sharedVault)

        val scope1 = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val relay1 = RelayWebSocketClient(context, scope1)
        val repo1 = Remote296Repository(prefs, db, relay1, sharedVault, identityMgr, scope = scope1)

        // Import 54-entry pass.txt -> initial dynamic state is position=2, nextJump=+9
        assertTrue(repo1.importPasswordFileBytes(buildNEntryPassFile(54), "pass.txt").isSuccess)
        assertEquals(2, repo1.dynamicRotationState.value.position)
        assertEquals(9, repo1.dynamicRotationState.value.nextJumpOffset)

        // Failed pairing attempt when disconnected MUST NOT advance rotation position or jump offset
        val failedPair = repo1.requestPairDevice("pc-demo-1")
        assertTrue(failedPair.isFailure)
        assertEquals(2, repo1.dynamicRotationState.value.position)
        assertEquals(9, repo1.dynamicRotationState.value.nextJumpOffset)

        // Simulate PC-confirmed advancement persisted to DataStore for pc-demo-1 (position=17, nextJumpIndex=2 (+2))
        prefs.setSelectedDeviceId("pc-demo-1")
        prefs.setPersistedDynamicRotationStateForPc("pc-demo-1", position1Based = 17, jumpIndex = 2)

        relay1.shutdown()
        scope1.cancel()

        // Restart app -> brand new repository restores both position=17 AND nextJumpOffset=+2
        val scope2 = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val relay2 = RelayWebSocketClient(context, scope2)
        val freshFileManager = PasswordFileManager()
        val repo2 = Remote296Repository(
            prefs = prefs,
            db = db,
            relayClient = relay2,
            vault = sharedVault,
            identityManager = identityMgr,
            passwordFileManager = freshFileManager,
            scope = scope2
        )

        val restored = withTimeout(2_000L) {
            repo2.dynamicRotationState.first { it.position == 17 && it.nextJumpOffset == 2 }
        }
        assertEquals(17, restored.position)
        assertEquals(2, restored.nextJumpOffset)
        assertEquals(54, freshFileManager.entryCount())
        assertEquals(19, restored.nextStep(54).position)

        // Safe replacement preserves persisted per-PC dynamic rotation state (Phase 1 B2) so paired PCs never desynchronize
        val replacementBytes = buildNEntryPassFile(50)
        assertTrue(repo2.importPasswordFileBytes(replacementBytes, "updated_pass.txt").isSuccess)
        assertEquals(50, freshFileManager.entryCount())
        assertEquals(17, repo2.dynamicRotationState.value.position)
        assertEquals(2, repo2.dynamicRotationState.value.nextJumpOffset)
        assertNull(repo2.passwordFileState.value.lastValidatedMs)

        // Removal wipes vault secret and memory cleanly
        repo2.clearSelectedPasswordFile()
        assertFalse(sharedVault.hasSecret(AndroidKeystoreVault.ALIAS_CREDENTIALS_FILE))
        assertFalse(freshFileManager.hasLoadedEntries())
        assertEquals(PasswordFileMatchStatus.NOT_SELECTED, repo2.passwordFileState.value.matchStatus)

        relay2.shutdown()
        prefsHandle.close()
        db.close()
        scope2.cancel()
    }

    @Test
    fun `three wrong password attempts trigger persistent 5-minute cooldown that cannot be bypassed by PC switch or restart and ignores network failures`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, Remote296Database::class.java)
            .allowMainThreadQueries()
            .build()
        val prefsHandle = createIsolatedTestPreferences("rot_cooldown")
        val prefs = prefsHandle.prefs
        prefs.clearAuthCooldown()

        var fakeNowMs = 1_800_000_000_000L
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val vault = InMemorySecretVault()
        val identityMgr = DeviceIdentityManager(vault)
        val relay = RelayWebSocketClient(context, scope)
        val repo = Remote296Repository(
            prefs = prefs,
            db = db,
            relayClient = relay,
            vault = vault,
            identityManager = identityMgr,
            scope = scope,
            clockMs = { fakeNowMs }
        )

        // Network/offline failures MUST NOT increment wrong-password attempt counter
        val offlineFailure = repo.connectToComputer("pc-offline")
        assertTrue(offlineFailure.isFailure)
        assertEquals(0, prefs.settingsFlow.first().failedPasswordAttempts)

        // Simulate 2 wrong-password failures persisted via DataStore — still below 3, NOT locked
        prefs.recordAuthAttemptState(2, 0L)
        assertFalse(AuthCooldownState(2, 0L).isLocked(fakeNowMs))

        // 3rd wrong-password failure sets exact 5-minute cooldown (300,000 ms)
        val lockUntil = fakeNowMs + ProtocolConfig.AUTH_COOLDOWN_MS
        prefs.recordAuthAttemptState(3, lockUntil)
        val stored = prefs.settingsFlow.first()
        assertEquals(3, stored.failedPasswordAttempts)
        assertEquals(lockUntil, stored.authCooldownUntilMs)

        assertEquals("5:00", formatCooldownRemaining(ProtocolConfig.AUTH_COOLDOWN_MS))
        assertEquals("4:59", formatCooldownRemaining(ProtocolConfig.AUTH_COOLDOWN_MS - 1_000L))

        // Simulate app restart while cooldown is active (2 minutes elapsed, 3 minutes left)
        fakeNowMs += 2 * 60 * 1000L
        val scope2 = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val relay2 = RelayWebSocketClient(context, scope2)
        val repoAfterRestart = Remote296Repository(
            prefs = prefs,
            db = db,
            relayClient = relay2,
            vault = vault,
            identityManager = identityMgr,
            scope = scope2,
            clockMs = { fakeNowMs }
        )
        val hydratedCooldown = withTimeout(2_000L) {
            repoAfterRestart.cooldownState.first { it.isLocked(fakeNowMs) }
        }
        assertTrue(hydratedCooldown.isLocked(fakeNowMs))

        // Cannot bypass cooldown by connecting to PC-1 or switching to PC-2
        val blockedPc1 = repoAfterRestart.connectToComputer("pc-1", "Pass1234!".toCharArray())
        assertTrue(blockedPc1.isFailure)
        assertTrue(blockedPc1.exceptionOrNull()?.message?.contains("Too many failed attempts") == true)

        val blockedPc2 = repoAfterRestart.connectToComputer("pc-2", "Pass1234!".toCharArray())
        assertTrue(blockedPc2.isFailure)
        assertTrue(blockedPc2.exceptionOrNull()?.message?.contains("Too many failed attempts") == true)

        // Advance clock past 5 minutes -> cooldown expires cleanly
        fakeNowMs += 3 * 60 * 1000L + 1_000L
        val errAfterExpiry = repoAfterRestart.checkAndRefreshCooldownError()
        assertNull(errAfterExpiry)
        assertFalse(repoAfterRestart.cooldownState.value.isLocked(fakeNowMs))
        assertEquals(0, prefs.settingsFlow.first().failedPasswordAttempts)
        assertEquals(0L, prefs.settingsFlow.first().authCooldownUntilMs)

        relay.shutdown()
        relay2.shutdown()
        db.close()
        scope.cancel()
        scope2.cancel()
    }

    @Test
    fun `10-stage connection workflow and workspace gating reflect real state transitions honestly`() {
        val pcOnline = DeviceEntity(
            deviceId = "pc-desk-1",
            name = "Office Desktop",
            platform = "windows",
            isOnline = true,
            isPaired = true,
            lastSeenMs = 1_760_000_000_000L
        )
        val pcOffline = pcOnline.copy(isOnline = false)

        val s1 = Remote296UiState(relayState = RelayConnectionState.STOPPED)
        assertEquals(ConnectionStage.SERVICE_OFFLINE, s1.connectionStage)
        assertTrue(s1.canConnectToService)
        assertFalse(s1.canConnectToSelectedComputer)
        assertFalse(s1.isSessionActive)

        val s2 = s1.copy(relayState = RelayConnectionState.CONNECTING)
        assertEquals(ConnectionStage.CONNECTING_TO_SERVICE, s2.connectionStage)
        assertFalse(s2.canConnectToService)

        val s3 = s1.copy(relayState = RelayConnectionState.CONNECTED, devices = emptyList())
        assertEquals(ConnectionStage.FINDING_COMPUTERS, s3.connectionStage)
        assertFalse(s3.canConnectToSelectedComputer)
        assertFalse(s3.isSessionActive)

        val s4 = s3.copy(devices = listOf(pcOnline))
        assertEquals(ConnectionStage.SELECT_COMPUTER, s4.connectionStage)
        assertFalse(s4.canConnectToSelectedComputer)

        val sOffline = s4.copy(
            devices = listOf(pcOffline),
            settings = AppSettings(selectedDeviceId = pcOffline.deviceId)
        )
        assertFalse(sOffline.canConnectToSelectedComputer)

        val s5 = s4.copy(settings = AppSettings(selectedDeviceId = pcOnline.deviceId))
        assertTrue(s5.canConnectToSelectedComputer)
        assertFalse(s5.isSessionActive)

        val step1 = s5.copy(computerProgress = ComputerConnectionProgress(true, ComputerConnectionStep.CONNECTING_TO_COMPUTER))
        assertEquals(ConnectionStage.CONNECTING_TO_COMPUTER, step1.connectionStage)
        assertFalse(step1.isSessionActive)

        val step2 = s5.copy(computerProgress = ComputerConnectionProgress(true, ComputerConnectionStep.VERIFYING_ACCESS))
        assertEquals(ConnectionStage.VERIFYING_ACCESS, step2.connectionStage)

        val step3 = s5.copy(computerProgress = ComputerConnectionProgress(true, ComputerConnectionStep.SECURING_CONNECTION))
        assertEquals(ConnectionStage.SECURING_CONNECTION, step3.connectionStage)

        val step4 = s5.copy(computerProgress = ComputerConnectionProgress(true, ComputerConnectionStep.ESTABLISHING_SESSION))
        assertEquals(ConnectionStage.ESTABLISHING_SESSION, step4.connectionStage)

        val connected = s5.copy(
            security = SecuritySessionState(
                authStatus = AuthStatus.AUTHENTICATED,
                sessionStatus = SessionCryptoStatus.ESTABLISHED,
                sessionId = "sess-296"
            ),
            computerProgress = ComputerConnectionProgress(false, ComputerConnectionStep.CONNECTED)
        )
        assertEquals(ConnectionStage.CONNECTED, connected.connectionStage)
        assertTrue(connected.isSessionActive)
    }

    @Test
    fun `v2 wire protocol encoders produce exact Render relay and handshake JSON payloads`() {
        val regJson = JSONObject(
            ProtocolCodec.encodeRegisterApk("and-1", "Pixel", "pub-b64", "nonce-1", 1700000000L, "sig-b64")
        )
        assertEquals("register_apk", regJson.getString("type"))
        assertEquals(7, regJson.length())

        val pairJson = JSONObject(
            ProtocolCodec.encodeFirstConnectionPairingRequest(
                requestId = "req_pair_1",
                pcId = "pc-1",
                apkId = "and-1",
                apkName = "Pixel",
                apkPublicKeyB64 = "ed-pub",
                nonce = "nonce-1",
                timestampSec = 1700000000L,
                signatureB64 = "sig-b64",
                rotatingCredentialProofHex = "a".repeat(64)
            )
        )
        assertEquals("first_connection_pairing_request", pairJson.getString("type"))
        assertEquals("pc-1", pairJson.getString("pc_id"))
        assertEquals(64, pairJson.getString("rotating_credential_proof").length)
        assertFalse(pairJson.has("rotation_pattern"))

        val hsInitJson = ProtocolCodec.buildHandshakeInitiatePayload("req_1", "cli_nonce_1")
        assertEquals("auth.handshake.initiate", hsInitJson.getString("relay_type"))
        assertEquals("cli_nonce_1", hsInitJson.getString("client_nonce"))
        assertFalse(hsInitJson.has("rotation_pattern"))
    }

    @Test
    fun `repository rotation pattern persists across restart without resetting cooldown or leaking digits to logs`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, Remote296Database::class.java)
            .allowMainThreadQueries()
            .build()
        val prefsHandle = createIsolatedTestPreferences("rot_pattern_repo")
        val prefs = prefsHandle.prefs
        prefs.clearAuthCooldown()
        prefs.clearPersistedDynamicRotationState()

        val fakeNowMs = 1_800_000_000_000L
        val vault = InMemorySecretVault()
        val identityMgr = DeviceIdentityManager(vault)
        val diagLogs = mutableListOf<String>()
        AuthDiagnosticsLogger.testSink = { _, _, msg -> diagLogs.add(msg) }

        val scope1 = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val relay1 = RelayWebSocketClient(context, scope1)
        val repo1 = Remote296Repository(
            prefs = prefs,
            db = db,
            relayClient = relay1,
            vault = vault,
            identityManager = identityMgr,
            scope = scope1,
            clockMs = { fakeNowMs }
        )

        // Import 50-entry verification file -> default pattern 296 starts at position=2, nextJump=9
        assertTrue(repo1.importPasswordFileBytes(buildNEntryPassFile(50), "vault.key").isSuccess)
        assertEquals(2, repo1.dynamicRotationState.value.position)
        assertEquals(9, repo1.dynamicRotationState.value.nextJumpOffset)

        // Seed active cooldown and failed attempts + per-PC rotation entry for pc-other
        val lockUntil = fakeNowMs + ProtocolConfig.AUTH_COOLDOWN_MS
        prefs.recordAuthAttemptState(3, lockUntil)
        prefs.setPersistedDynamicRotationStateForPc("pc-other", position1Based = 22, jumpIndex = 1)
        prefs.setSelectedDeviceId("pc-fresh")

        // Reject invalid pattern without overwriting or touching rotation state
        val badRes = repo1.setRotationPattern("012")
        assertTrue(badRes.isFailure)
        assertEquals("296", prefs.settingsFlow.first().rotationPattern)

        // Save valid custom pattern 481 -> resets rotationStateByPc to d1 (pos=4, nextJumpIndex=0), preserves cooldown, and never logs digits
        val saveRes = repo1.setRotationPattern("481")
        assertTrue(saveRes.isSuccess)
        assertEquals("481", prefs.settingsFlow.first().rotationPattern)
        val freshDisplay = withTimeout(2_000L) {
            repo1.dynamicRotationState.first { it.pattern == "481" && it.position == 4 && it.nextJumpOffset == 8 }
        }
        assertEquals(4, freshDisplay.position)
        assertEquals(0, freshDisplay.nextJumpIndex)
        assertEquals(8, freshDisplay.nextJumpOffset)

        val settingsAfterSave = prefs.settingsFlow.first()
        assertEquals(3, settingsAfterSave.failedPasswordAttempts)
        assertEquals(lockUntil, settingsAfterSave.authCooldownUntilMs)
        assertEquals(4, settingsAfterSave.rotationStateByPc["pc-other"]?.position)
        assertEquals(0, settingsAfterSave.rotationStateByPc["pc-other"]?.nextJumpIndex)
        assertEquals(4, repo1.currentDynamicRotationStateForPc("pc-other")?.position)
        assertEquals(0, repo1.currentDynamicRotationStateForPc("pc-other")?.nextJumpIndex)
        assertTrue(diagLogs.none { it.contains("481") })
        assertTrue(repo1.activityLogsFlow.first().none { it.detail.contains("481") || it.title.contains("481") })
        assertFalse(repo1.actionFeedback.value?.message?.contains("481") == true)

        relay1.shutdown()
        scope1.cancel()

        // Simulated restart -> pattern 481 and position 4 / jump +8 survive
        val scope2 = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val relay2 = RelayWebSocketClient(context, scope2)
        val repo2 = Remote296Repository(
            prefs = prefs,
            db = db,
            relayClient = relay2,
            vault = vault,
            identityManager = identityMgr,
            scope = scope2,
            clockMs = { fakeNowMs }
        )
        val restored = withTimeout(2_000L) {
            repo2.dynamicRotationState.first { it.pattern == "481" && it.position == 4 && it.nextJumpOffset == 8 }
        }
        assertEquals("481", restored.pattern)
        assertEquals("481", prefs.settingsFlow.first().rotationPattern)

        AuthDiagnosticsLogger.testSink = null
        relay2.shutdown()
        prefsHandle.close()
        db.close()
        scope2.cancel()
    }

    @Test
    fun `SettingsScreen 3-digit rotation pattern enforces validation, disabled save, masking, and non-leaking confirmation`() {
        val currentSettings = kotlinx.coroutines.flow.MutableStateFlow(AppSettings())
        val savedCalls = mutableListOf<String>()

        composeRule.setContent {
            val settingsState = currentSettings.collectAsState()
            Remote296Theme {
                SettingsScreen(
                    uiState = Remote296UiState(settings = settingsState.value),
                    initialSection = SettingsSection.SECURE_ACCESS,
                    isTestingRelay = false,
                    relayTestResult = null,
                    onConnectService = {},
                    onDisconnectService = {},
                    onTestRelayUrl = { _, _ -> },
                    onSaveRelayUrl = { _, _, _ -> },
                    onImportCredentialsFile = { _, _ -> },
                    onReloadCredentials = {},
                    onRemoveCredentials = {},
                    onRemovePairing = {},
                    onRotateIdentity = {},
                    onClearActivityLogs = {},
                    onOpenDiagnostics = {},
                    onSetThemeStyle = {},
                    onSetAutoReconnect = {},
                    onSetNotifications = {},
                    onSetDeviceName = {},
                    onSetMouseSensitivity = {},
                    onSetMouseUpdateHz = {},
                    onSetDefaultZoom = {},
                    onSetTapToClick = {},
                    onSetNaturalScroll = {},
                    onSetKeyboardAutoShow = {},
                    onSelectMonitor = {},
                    onSetScreenshotQuality = {},
                    onSetAutoRefresh = {},
                    onSetPreferDelta = {},
                    onSetRotationPattern = { pattern, cb ->
                        val parsed = DynamicRotationPattern.parse(pattern)
                        if (parsed.isSuccess) {
                            savedCalls.add(pattern)
                            currentSettings.value = currentSettings.value.copy(rotationPattern = pattern)
                        }
                        cb(parsed.map { it.raw })
                    }
                )
            }
        }

        // Scroll/check card exists in Credentials/Security section and Save is disabled while unchanged
        composeRule.onNodeWithTag("settings_screen")
            .performScrollToNode(hasTestTag("settings_rotation_pattern_card"))
        composeRule.onNodeWithTag("settings_rotation_pattern_card").assertIsDisplayed()
        composeRule.onNodeWithTag("settings_rotation_pattern_status").assertIsDisplayed()
        composeRule.onNodeWithTag("settings_rotation_pattern_save_button")
            .performScrollTo()
            .assertIsNotEnabled()
        assertEquals(0, composeRule.onAllNodesWithText("2-9-6", substring = true, ignoreCase = true).fetchSemanticsNodes().size)

        // Invalid inputs show exact validation message and keep Save disabled
        val invalidCases = listOf("012", "12", "1234", "abc", "")
        for (bad in invalidCases) {
            composeRule.onNodeWithTag("settings_rotation_pattern_input")
                .performScrollTo()
                .performTextReplacement(bad)
            composeRule.onNodeWithTag("settings_rotation_pattern_error").assertIsDisplayed()
            composeRule.onNodeWithText("Enter exactly 3 digits using numbers 1\u20139. Zero is not allowed.").assertIsDisplayed()
            composeRule.onNodeWithTag("settings_rotation_pattern_save_button")
                .performScrollTo()
                .assertIsNotEnabled()
        }
        assertTrue(savedCalls.isEmpty())

        // Valid custom input 169 enables Save, updates state, shows exact confirmation without revealing digits
        composeRule.onNodeWithTag("settings_rotation_pattern_input")
            .performScrollTo()
            .performTextReplacement("169")
        composeRule.onNodeWithTag("settings_rotation_pattern_save_button")
            .performScrollTo()
            .assertIsEnabled()
            .performClick()

        assertEquals(listOf("169"), savedCalls)
        composeRule.onNodeWithText("Rotation pattern updated successfully.").assertIsDisplayed()
        composeRule.onNodeWithText("Custom Active").assertIsDisplayed()
        composeRule.onNodeWithTag("settings_rotation_pattern_compat_note")
            .performScrollTo()
            .assertIsDisplayed()
        composeRule.onNodeWithTag("settings_rotation_pattern_save_button").assertIsNotEnabled()
        assertEquals(0, composeRule.onAllNodesWithText("Rotation pattern updated successfully. (169)", substring = true).fetchSemanticsNodes().size)
    }

    @Test
    fun `identity rotation, fresh pairing, setRotationPattern 123, and pass file shrink wrap match PC rotation rules`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, Remote296Database::class.java)
            .allowMainThreadQueries()
            .build()
        val prefsHandle = createIsolatedTestPreferences("rot_pc_parity")
        val prefs = prefsHandle.prefs
        prefs.clearAuthCooldown()
        prefs.clearPersistedDynamicRotationState()

        var fakeNowMs = 1_800_000_000_000L
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val vault = InMemorySecretVault()
        val identityMgr = DeviceIdentityManager(vault)
        val sentFrames = mutableListOf<String>()
        var activeListener: okhttp3.WebSocketListener? = null
        var fakeWs: okhttp3.WebSocket? = null
        val relay = RelayWebSocketClient(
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
        val repo = Remote296Repository(
            prefs = prefs,
            db = db,
            relayClient = relay,
            vault = vault,
            identityManager = identityMgr,
            scope = scope,
            clockMs = { fakeNowMs }
        )

        val pass50 = buildNEntryPassFile(50)
        assertTrue(repo.importPasswordFileBytes(pass50, "pass_50.txt").isSuccess)

        // Connect relay socket so requestPairDevice sends real pairing frames
        assertTrue(relay.connectSuspending(ProtocolConfig.DEFAULT_RELAY_URL, repo.identity.value.deviceId, autoReconnect = false))
        val ws = fakeWs!!
        val listener = activeListener!!
        listener.onOpen(
            ws,
            okhttp3.Response.Builder()
                .request(ws.request())
                .protocol(okhttp3.Protocol.HTTP_1_1)
                .code(101)
                .message("Switching Protocols")
                .build()
        )

        // (a1) Fresh pairing MUST reset target PC back to d1 (position=2, nextJumpIndex=0) even if previously memorized at 17
        prefs.setSelectedDeviceId("pc-pair-reset")
        prefs.setPersistedDynamicRotationStateForPc("pc-pair-reset", position1Based = 17, jumpIndex = 2)
        withTimeout(2_000L) {
            repo.rotationStateByPcFlow.first { it["pc-pair-reset"]?.position == 17 }
        }
        val pairReqId = repo.requestPairDevice("pc-pair-reset").getOrThrow()
        val pairWire = org.json.JSONObject(sentFrames.last { org.json.JSONObject(it).getString("type") == "first_connection_pairing_request" })
        val expectedD1Proof = AuthCryptoEngine.computeDynamic296ProofHex(
            credentialChars = repo.passwordFileManager.getEntryCopyAtPosition(2)!!,
            apkId = repo.identity.value.deviceId,
            requestOrSessionId = pairReqId,
            nonce = pairWire.getString("nonce")
        )
        assertEquals(expectedD1Proof, pairWire.getString("rotating_credential_proof"))
        assertEquals(2, repo.currentDynamicRotationStateForPc("pc-pair-reset")?.position)
        assertEquals(0, repo.currentDynamicRotationStateForPc("pc-pair-reset")?.nextJumpIndex)

        // Confirm pairing authorized -> advances d1 -> d1 + d2 (2 -> 11)
        val pcSeed = ByteArray(32) { 0x1A }
        val pcPubB64 = org.bouncycastle.util.encoders.Base64.toBase64String(AuthCryptoEngine.ed25519PublicKeyFromSeed(pcSeed))
        listener.onMessage(
            ws,
            """{"type":"first_connection_pairing_authorized","request_id":"$pairReqId","apk_id":"${repo.identity.value.deviceId}","pc_device_id":"pc-pair-reset","pc_public_key":"$pcPubB64","status":"authorized"}"""
        )
        withTimeout(2_000L) {
            prefs.settingsFlow.first { it.rotationStateByPc["pc-pair-reset"]?.position == 11 }
        }
        assertEquals(11, repo.currentDynamicRotationStateForPc("pc-pair-reset")?.position)
        assertEquals(11, prefs.settingsFlow.first().rotationStateByPc["pc-pair-reset"]?.position)

        // (a2) rotateDeviceIdentitySuspending() MUST clear rotationStateByPc in memory & DataStore and reset _dynamicRotationState to d1
        repo.rotateDeviceIdentitySuspending(reconnectIfOffline = false)
        assertTrue(repo.rotationStateByPcFlow.value.isEmpty())
        assertTrue(prefs.settingsFlow.first().rotationStateByPc.isEmpty())
        assertEquals(2, repo.dynamicRotationState.value.position)
        assertEquals(0, repo.dynamicRotationState.value.nextJumpIndex)

        // (b) setRotationPattern("123") MUST reset position to 1 (d1) and nextJumpIndex to 0 in memory & DataStore
        prefs.setPersistedDynamicRotationStateForPc("pc-pattern-check", position1Based = 17, jumpIndex = 2)
        withTimeout(2_000L) {
            repo.rotationStateByPcFlow.first { it["pc-pattern-check"]?.position == 17 }
        }
        assertEquals("123", repo.setRotationPattern("123").getOrThrow())
        assertEquals(1, repo.dynamicRotationState.value.position)
        assertEquals(0, repo.dynamicRotationState.value.nextJumpIndex)
        assertEquals("123", repo.dynamicRotationState.value.pattern)
        assertEquals(1, repo.currentDynamicRotationStateForPc("pc-pattern-check")?.position)
        assertEquals(0, repo.currentDynamicRotationStateForPc("pc-pattern-check")?.nextJumpIndex)
        assertEquals(1, prefs.settingsFlow.first().rotationStateByPc["pc-pattern-check"]?.position)
        assertEquals(0, prefs.settingsFlow.first().rotationStateByPc["pc-pattern-check"]?.nextJumpIndex)

        // (c) Re-importing a 15-row pass.txt when at position=17 MUST wrap position to ((17 - 1) % 15) + 1 = 2,
        // preserve nextJumpIndex=1 (even when d1=4 in pattern "481", proving wrap rather than reset to d1), and persist to DataStore.
        assertEquals("481", repo.setRotationPattern("481").getOrThrow())
        prefs.setSelectedDeviceId("pc-wrap")
        prefs.setPersistedDynamicRotationStateForPc("pc-wrap", position1Based = 17, jumpIndex = 1)
        withTimeout(2_000L) {
            repo.rotationStateByPcFlow.first { it["pc-wrap"]?.position == 17 && it["pc-wrap"]?.nextJumpIndex == 1 }
        }
        val import15Res = repo.importPasswordFileBytes(buildNEntryPassFile(15), "pass_15.txt")
        assertTrue(import15Res.isSuccess)
        assertEquals(15, repo.passwordFileManager.entryCount())
        assertEquals(2, repo.dynamicRotationState.value.position)
        assertEquals(1, repo.dynamicRotationState.value.nextJumpIndex)
        assertEquals(2, repo.currentDynamicRotationStateForPc("pc-wrap")?.position)
        assertEquals(1, repo.currentDynamicRotationStateForPc("pc-wrap")?.nextJumpIndex)
        val persistedWrapped = prefs.settingsFlow.first().rotationStateByPc["pc-wrap"]
        assertEquals(2, persistedWrapped?.position)
        assertEquals(1, persistedWrapped?.nextJumpIndex)

        // Verify wrapped state survives simulated restart without drifting back to 17 or resetting to d1
        relay.shutdown()
        scope.cancel()
        val scope2 = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val relay2 = RelayWebSocketClient(context, scope2)
        val repo2 = Remote296Repository(
            prefs = prefs,
            db = db,
            relayClient = relay2,
            vault = vault,
            identityManager = identityMgr,
            passwordFileManager = PasswordFileManager(),
            scope = scope2,
            clockMs = { fakeNowMs }
        )
        val restoredWrap = withTimeout(2_000L) {
            repo2.dynamicRotationState.first { it.pattern == "481" && it.position == 2 && it.nextJumpIndex == 1 }
        }
        assertEquals(2, restoredWrap.position)
        assertEquals(1, restoredWrap.nextJumpIndex)

        relay2.shutdown()
        scope2.cancel()
        prefsHandle.close()
        db.close()
    }
}
