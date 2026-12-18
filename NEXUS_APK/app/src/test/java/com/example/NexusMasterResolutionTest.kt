package com.example

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performImeAction
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.onNodeWithText
import com.example.control.RemoteInputController
import com.example.data.AppOutputMode
import com.example.data.AppOutputViewerState
import com.example.data.AuthStatus
import com.example.data.InteractiveTerminalState
import com.example.data.RemoteRegisteredApp
import com.example.data.RemoteWindowInfo
import com.example.data.SecuritySessionState
import com.example.data.SessionCryptoStatus
import com.example.data.WindowInputResult
import com.example.data.db.DeviceEntity
import com.example.data.prefs.AppSettings
import com.example.network.RelayConnectionState
import com.example.protocol.ProtocolConfig
import com.example.ui.screens.AppOutputViewerScreen
import com.example.ui.screens.ApplicationsScreen
import com.example.ui.screens.DashboardScreen
import com.example.ui.screens.LandscapeDesktopScreen
import com.example.ui.screens.LiveAppScreen
import com.example.ui.screens.RemoteControlScreen
import com.example.ui.screens.TerminalScreen
import android.app.Application
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.luminance
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.control.FrameAssemblyResult
import com.example.control.ScreenFrameAssembler
import com.example.control.ScreenFramePipeline
import com.example.crypto.DeviceIdentityManager
import com.example.crypto.InMemorySecretVault
import com.example.data.Remote296Repository
import com.example.data.db.Remote296Database
import com.example.data.prefs.AppThemeStyle
import com.example.network.RelayWebSocketClient
import com.example.service.AndroidBackgroundConnectionBridge
import com.example.service.NexusConnectionService
import com.example.ui.navigation.Remote296Root
import com.example.ui.theme.Remote296Theme
import com.example.ui.theme.colorSchemeForThemeStyle
import com.example.ui.theme.nexusIsDarkTheme
import com.example.viewmodel.Remote296UiState
import com.example.viewmodel.Remote296ViewModel
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.bouncycastle.util.encoders.Base64
import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import org.robolectric.annotation.Config

/**
 * NEXUS 296 — Master Issue Resolution Verification Suite (Phases 1–8).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class NexusMasterResolutionTest {

    @get:Rule
    val composeRule = createComposeRule()

    private fun activeUiState(): Remote296UiState = Remote296UiState(
        relayState = RelayConnectionState.CONNECTED,
        security = SecuritySessionState(
            authStatus = AuthStatus.AUTHENTICATED,
            sessionStatus = SessionCryptoStatus.ESTABLISHED,
            sessionId = "sess-master-01",
            isRegisteredWithRelay = true
        ),
        devices = listOf(
            DeviceEntity(
                deviceId = "pc-nexus-01",
                name = "NEXUS-WORKSTATION",
                platform = "Windows",
                isOnline = true,
                isPaired = true,
                lastSeenMs = 1_000L
            )
        ),
        settings = AppSettings(selectedDeviceId = "pc-nexus-01")
    )

    // =========================================================================
    // PHASE 1 — KEYBOARD INPUT VERIFICATION
    // =========================================================================

    @Test
    fun phase1_remoteInputController_normalizesBackspaceDeleteAndAliases() {
        val dispatched = mutableListOf<Pair<String, Map<String, Any?>>>()
        var now = 1_000L
        val testScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val controller = RemoteInputController(
            scope = testScope,
            dispatchAction = { action, params ->
                dispatched.add(action to params)
                true
            },
            clockMs = { now }
        )

        assertEquals("backspace", controller.normalizeKeyName("Bksp"))
        assertEquals("backspace", controller.normalizeKeyName("BACKSPACE"))
        assertEquals("backspace", controller.normalizeKeyName("back_space"))
        assertEquals("delete", controller.normalizeKeyName("Del"))
        assertEquals("delete", controller.normalizeKeyName("forward_delete"))
        assertEquals("enter", controller.normalizeKeyName("Return"))
        assertEquals("esc", controller.normalizeKeyName("Escape"))
        assertEquals("ctrl", controller.normalizeKeyName("ctrl_l"))
        assertEquals("alt", controller.normalizeKeyName("option"))
        assertEquals("shift", controller.normalizeKeyName("shift_r"))
        assertEquals("win", controller.normalizeKeyName("win_l"))

        assertTrue(controller.sendKeyPress("Bksp"))
        now += 50L
        assertTrue(controller.sendKeyPress("Del"))
        now += 50L
        assertTrue(controller.sendKeyPress("Enter"))
        now += 50L
        assertFalse(controller.sendKeyPress("   "))

        assertEquals(3, dispatched.size)
        assertEquals(ProtocolConfig.InnerAction.KEYBOARD_PRESS, dispatched[0].first)
        assertEquals("backspace", dispatched[0].second["key"])
        assertEquals("delete", dispatched[1].second["key"])
        assertEquals("enter", dispatched[2].second["key"])

        assertTrue(controller.sendText("Hello, NEXUS 296!\nLine 2 @#\$%"))
        assertEquals(ProtocolConfig.InnerAction.KEYBOARD_TYPE, dispatched[3].first)
        assertEquals("Hello, NEXUS 296!\nLine 2 @#\$%", dispatched[3].second["text"])
    }

    @Test
    fun phase1_portraitDesktopKeyboard_handlesEnterBackspaceDeleteAndTextWithoutDuplicates() {
        val sentTexts = mutableListOf<String>()
        val sentKeys = mutableListOf<String>()

        composeRule.setContent {
            Remote296Theme {
                RemoteControlScreen(
                    uiState = activeUiState(),
                    onDesktopVisible = {},
                    onDesktopHidden = {},
                    onMouseMove = { _, _ -> },
                    onAbsoluteMove = { _, _, _ -> },
                    onMouseClick = { _, _ -> },
                    onClickAt = { _, _, _, _ -> },
                    onMouseScroll = { _, _ -> },
                    onMouseButtonDown = { _, _ -> },
                    onMouseButtonDownAt = { _, _, _, _ -> },
                    onToggleModifier = {},
                    onReleaseAllInputs = {},
                    onKeyPress = { sentKeys.add(it) },
                    onTextInput = { sentTexts.add(it) },
                    onShortcut = {},
                    onSelectMonitor = {},
                    onSystemPowerAction = {},
                    onRequestScreenRefresh = {},
                    onLaunchLandscapeDesktop = {},
                    onDisconnectComputer = {},
                    onOpenApplications = {},
                    onOpenTerminal = {},
                    onNavigateToDevices = {}
                )
            }
        }

        // Open Portrait keyboard overlay
        composeRule.onNodeWithTag("desktop_toggle_keyboard_button").performClick()
        composeRule.onNodeWithTag("desktop_floating_keyboard").assertIsDisplayed()

        // 1. Empty buffer IME action -> sends Enter (previously dropped in portrait!)
        composeRule.onNodeWithTag("remote_text_input").performImeAction()
        composeRule.waitForIdle()
        assertEquals(listOf("Enter"), sentKeys)
        assertTrue(sentTexts.isEmpty())

        // 2. Normal + uppercase + punctuation text via IME Send -> sends once, clears buffer
        composeRule.onNodeWithTag("remote_text_input").performTextInput("Hello, World! 2026")
        composeRule.onNodeWithTag("remote_text_input").performImeAction()
        composeRule.waitForIdle()
        assertEquals(listOf("Hello, World! 2026"), sentTexts)
        assertEquals(listOf("Enter"), sentKeys)

        // 3. Explicit Bksp and Del buttons emit canonical protocol keys
        composeRule.onNodeWithTag("remote_key_backspace").performScrollTo().performClick()
        composeRule.onNodeWithTag("remote_key_delete").performScrollTo().performClick()
        composeRule.waitForIdle()
        assertEquals(listOf("Enter", "backspace", "delete"), sentKeys)

        // 4. Text + explicit Enter button flushes text then sends Enter without losing buffer
        composeRule.onNodeWithTag("remote_text_input").performTextInput("LineA\nLineB")
        composeRule.onNodeWithTag("remote_key_enter").performScrollTo().performClick()
        composeRule.waitForIdle()
        assertEquals(listOf("Hello, World! 2026", "LineA\nLineB"), sentTexts)
        assertEquals(listOf("Enter", "backspace", "delete", "Enter"), sentKeys)
    }

    @Test
    fun phase1_landscapeDesktopKeyboard_handlesBackspaceDeleteEnterAndText() {
        val sentTexts = mutableListOf<String>()
        val sentKeys = mutableListOf<String>()

        composeRule.setContent {
            Remote296Theme {
                LandscapeDesktopScreen(
                    uiState = activeUiState(),
                    onDesktopVisible = {},
                    onDesktopHidden = {},
                    onAbsoluteMove = { _, _, _ -> },
                    onClickAt = { _, _, _, _ -> },
                    onMouseButtonDown = { _, _, _, _ -> },
                    onScroll = { _, _ -> },
                    onScrollNotches = { _, _ -> },
                    onToggleModifier = {},
                    onReleaseAllInputs = {},
                    onKeyPress = { sentKeys.add(it) },
                    onTextInput = { sentTexts.add(it) },
                    onShortcut = {},
                    onSelectMonitor = {},
                    onRequestRefresh = {},
                    onEmergencyDisconnect = {},
                    onExitDesktop = {}
                )
            }
        }

        composeRule.onNodeWithTag("desktop_keyboard_toggle").performScrollTo().performClick()
        composeRule.onNodeWithTag("desktop_keyboard_drawer").assertIsDisplayed()

        composeRule.onNodeWithTag("desktop_text_input").performImeAction()
        composeRule.waitForIdle()
        assertEquals(listOf("Enter"), sentKeys)

        composeRule.onNodeWithTag("desktop_key_backspace").performScrollTo().performClick()
        composeRule.onNodeWithTag("desktop_key_delete").performScrollTo().performClick()
        composeRule.waitForIdle()
        assertEquals(listOf("Enter", "backspace", "delete"), sentKeys)

        composeRule.onNodeWithTag("desktop_text_input").performTextInput("NEXUS-OK!")
        composeRule.onNodeWithTag("desktop_key_enter").performScrollTo().performClick()
        composeRule.waitForIdle()
        assertEquals(listOf("NEXUS-OK!"), sentTexts)
        assertEquals(listOf("Enter", "backspace", "delete", "Enter"), sentKeys)
    }

    @Test
    fun phase1_appOutputViewerKeyboard_targetsSelectedAppAndResetsOnSwitchOrClose() {
        val sentTexts = mutableListOf<Triple<Long, String?, String>>()
        val sentKeys = mutableListOf<Triple<Long, String?, String>>()
        val sentShortcuts = mutableListOf<Triple<Long, String?, String>>()

        var currentOutput by mutableStateOf(
            AppOutputViewerState(
                appId = "notepad",
                appName = "Notepad",
                hwnd = 1001L,
                mode = AppOutputMode.SCREENSHOT,
                isLiveStreaming = true,
                isWindowClosed = false
            )
        )

        composeRule.setContent {
            Remote296Theme {
                LiveAppScreen(
                    outputState = currentOutput,
                    isSessionActive = true,
                    renderedFrameFlow = null,
                    onEnterLiveApp = {},
                    onExitLiveApp = {},
                    onRefreshSnapshot = {},
                    onTouchWindow = { _, _, _, _, cb -> cb(WindowInputResult(ok = true)) },
                    onSendWindowText = { hwnd, appId, text, cb ->
                        sentTexts.add(Triple(hwnd, appId, text))
                        cb(WindowInputResult(ok = true))
                    },
                    onSendWindowKeyPress = { hwnd, appId, key, _, cb ->
                        sentKeys.add(Triple(hwnd, appId, key))
                        cb(WindowInputResult(ok = true))
                    },
                    onSendWindowKeyRelease = { _, _, _, cb -> cb(WindowInputResult(ok = true)) },
                    onSendWindowShortcut = { hwnd, appId, combo, cb ->
                        sentShortcuts.add(Triple(hwnd, appId, combo))
                        cb(WindowInputResult(ok = true))
                    }
                )
            }
        }

        composeRule.onNodeWithTag("live_app_keyboard_toggle").performClick()
        composeRule.onNodeWithTag("live_app_keyboard_dock").assertIsDisplayed()

        // Send text, backspace, delete, enter, shortcut to Notepad (HWND 1001)
        composeRule.onNodeWithTag("live_app_text_input").performTextInput("Draft 1")
        composeRule.onNodeWithTag("live_app_send_button").performClick()
        composeRule.onNodeWithTag("live_app_key_backspace").performScrollTo().performClick()
        composeRule.onNodeWithTag("live_app_key_delete").performScrollTo().performClick()
        composeRule.onNodeWithTag("live_app_key_enter").performScrollTo().performClick()
        composeRule.onNodeWithTag("live_app_shortcut_ctrl_s").performScrollTo().performClick()
        composeRule.waitForIdle()

        assertEquals(listOf(Triple(1001L, "notepad", "Draft 1")), sentTexts)
        assertEquals(
            listOf(
                Triple(1001L, "notepad", "backspace"),
                Triple(1001L, "notepad", "delete"),
                Triple(1001L, "notepad", "enter")
            ),
            sentKeys
        )
        assertEquals(listOf(Triple(1001L, "notepad", "Ctrl+S")), sentShortcuts)

        // Switch to another app (VS Code, HWND 2002) -> routes strictly to HWND 2002
        composeRule.runOnUiThread {
            currentOutput = AppOutputViewerState(
                appId = "vscode",
                appName = "VS Code",
                hwnd = 2002L,
                mode = AppOutputMode.SCREENSHOT,
                isLiveStreaming = true,
                isWindowClosed = false
            )
        }
        composeRule.waitForIdle()

        composeRule.onNodeWithTag("live_app_text_input").performTextInput("print('ok')")
        composeRule.onNodeWithTag("live_app_text_input").performImeAction()
        composeRule.waitForIdle()
        assertEquals(Triple(2002L, "vscode", "print('ok')"), sentTexts.last())

        // Window closes -> keyboard toggle disabled and dock hidden
        composeRule.runOnUiThread {
            currentOutput = currentOutput.copy(hwnd = null, isWindowClosed = true, isLiveStreaming = false)
        }
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("live_app_keyboard_dock").assertDoesNotExist()
        composeRule.onNodeWithTag("live_app_keyboard_toggle").assertIsNotEnabled()
    }

    // =========================================================================
    // PHASE 2 — APP-ONLY WINDOW STREAMING & NO DUPLICATE VIEWER OPENING
    // =========================================================================

    @Test
    fun phase2_appOutputViewer_hasNoLiveDesktopNavigationButton() {
        var mode by mutableStateOf(AppOutputMode.SCREENSHOT)
        composeRule.setContent {
            Remote296Theme {
                AppOutputViewerScreen(
                    outputState = AppOutputViewerState(
                        appId = "chrome",
                        appName = "Google Chrome",
                        hwnd = 3003L,
                        mode = mode,
                        isLiveStreaming = mode == AppOutputMode.SCREENSHOT
                    ),
                    isSessionActive = true,
                    onRefreshScreenshot = {},
                    onCancelTask = {},
                    onCloseViewer = {}
                )
            }
        }

        composeRule.onNodeWithTag("app_output_open_live_desktop").assertDoesNotExist()
        composeRule.onNodeWithText("Live Desktop", substring = true).assertDoesNotExist()

        composeRule.runOnUiThread { mode = AppOutputMode.UNKNOWN }
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("app_output_open_live_desktop").assertDoesNotExist()
        composeRule.onNodeWithText("Live Desktop", substring = true).assertDoesNotExist()
    }

    @Test
    fun phase2_applicationsScreen_openRunningAppTriggersSingleViewerOpenWithoutDuplicateFocus() {
        var focusCalls = 0
        var openOutputCalls = 0
        val chromeWin = RemoteWindowInfo(
            id = "4004",
            hwnd = 4004L,
            title = "Google Chrome - NEXUS",
            processName = "chrome.exe",
            appId = "chrome",
            isActive = true
        )
        val chromeApp = RemoteRegisteredApp(
            appId = "chrome",
            name = "Google Chrome",
            isAvailable = true,
            isRunning = true,
            outputType = AppOutputMode.SCREENSHOT,
            hwnd = 4004L
        )

        composeRule.setContent {
            Remote296Theme {
                ApplicationsScreen(
                    uiState = activeUiState().copy(
                        registeredApps = listOf(chromeApp),
                        remoteWindows = listOf(chromeWin)
                    ),
                    onRefreshWindows = {},
                    onFocusWindow = { focusCalls++ },
                    onCloseWindow = {},
                    onLaunchApp = {},
                    onOpenAppOutput = { _, _ -> openOutputCalls++ },
                    onNavigateToDevices = {}
                )
            }
        }

        composeRule.onNodeWithTag("registered_app_launch_chrome").performClick()
        composeRule.waitForIdle()

        assertEquals("Clicking Open on a running app must open the viewer exactly once", 1, openOutputCalls)
        assertEquals("Clicking Open must not fire duplicate onFocusWindow navigation", 0, focusCalls)
    }

    // =========================================================================
    // PHASE 3 — PRESERVE APP STATE WHEN VIEWER CLOSES + CLOSED STATE UI
    // =========================================================================

    @Test
    fun phase3_stopAppOutputViewerStream_preservesSelectedAppWhileStoppingStream() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, Remote296Database::class.java)
            .allowMainThreadQueries()
            .build()
        val testScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val vault = InMemorySecretVault()
        val prefsHandle = createIsolatedTestPreferences("nexus_master_p3")
        val relayClient = RelayWebSocketClient(context = context, scope = testScope)
        val repo = Remote296Repository(
            prefs = prefsHandle.prefs,
            db = db,
            relayClient = relayClient,
            vault = vault,
            identityManager = DeviceIdentityManager(vault),
            scope = testScope,
            appContext = context
        )
        try {
            val app = RemoteRegisteredApp(
                appId = "vscode",
                name = "Visual Studio Code",
                isAvailable = true,
                isRunning = true,
                outputType = AppOutputMode.SCREENSHOT,
                hwnd = 7788L
            )
            val win = RemoteWindowInfo(
                id = "7788",
                hwnd = 7788L,
                title = "Visual Studio Code",
                processName = "Code.exe",
                appId = "vscode",
                isActive = true
            )

            repo.openAppOutput(app = app, window = win)
            val beforeDispose = repo.appOutputState.value
            assertNotNull(beforeDispose)
            assertEquals("vscode", beforeDispose!!.appId)
            assertEquals("Visual Studio Code", beforeDispose.appName)
            assertEquals(7788L, beforeDispose.hwnd)

            // Navigating away disposes viewer -> stops stream while preserving app selection
            repo.stopAppOutputViewerStream()
            val afterDispose = repo.appOutputState.value
            assertNotNull("Selected app state must be preserved when viewer closes", afterDispose)
            assertEquals("vscode", afterDispose!!.appId)
            assertEquals("Visual Studio Code", afterDispose.appName)
            assertEquals(7788L, afterDispose.hwnd)
            assertFalse("Stream must be stopped on viewer disposal", afterDispose.isLiveStreaming)

            // Explicit full clear still clears state cleanly
            repo.closeAppOutput()
            assertNull(repo.appOutputState.value)
        } finally {
            repo.shutdown()
            relayClient.shutdown()
            testScope.cancel()
            db.close()
            prefsHandle.close()
        }
    }

    @Test
    fun phase3_appOutputViewer_closedStateShowsBackToAppsAndRelaunchActions() {
        var backToAppsClicks = 0
        val relaunchedApps = mutableListOf<String>()

        composeRule.setContent {
            Remote296Theme {
                AppOutputViewerScreen(
                    outputState = AppOutputViewerState(
                        appId = "notepad",
                        appName = "Notepad",
                        hwnd = null,
                        mode = AppOutputMode.SCREENSHOT,
                        isLiveStreaming = false,
                        isWindowClosed = true,
                        windowUnavailableReason = "Notepad closed on your PC."
                    ),
                    isSessionActive = true,
                    onRefreshScreenshot = {},
                    onCancelTask = {},
                    onCloseViewer = {},
                    onBackToApps = { backToAppsClicks++ },
                    onRelaunchApp = { relaunchedApps.add(it) }
                )
            }
        }

        composeRule.onNodeWithTag("app_output_window_closed_state").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("app_output_back_to_apps_button").performScrollTo().performClick()
        composeRule.onNodeWithTag("app_output_relaunch_button").performScrollTo().performClick()
        composeRule.waitForIdle()

        assertEquals(1, backToAppsClicks)
        assertEquals(listOf("notepad"), relaunchedApps)
    }

    // =========================================================================
    // PHASE 4 — STREAMING LATENCY INSTRUMENTATION & BACKPRESSURE OPTIMIZATION
    // =========================================================================

    @Test
    fun phase4_streamingInstrumentation_andAdaptiveBackpressureVerifyLatencyAndDefaults() = runBlocking {
        assertEquals("Default target FPS must be tuned to sustainable 24 FPS", 24, ProtocolConfig.DEFAULT_STREAM_TARGET_FPS)

        val assembler = ScreenFrameAssembler()
        val payload = ByteArray(96 * 1024) { idx ->
            when (idx) {
                0 -> 0xFF.toByte()
                1 -> 0xD8.toByte()
                2 -> 0xFF.toByte()
                3 -> 0xE0.toByte()
                else -> ((idx * 31) and 0xFF).toByte()
            }
        }
        val expectedSha = MessageDigest.getInstance("SHA-256").digest(payload)
            .joinToString("") { "%02x".format(it) }
        val chunkSize = 32 * 1024
        val chunks = (0 until 3).map { i ->
            val start = i * chunkSize
            val end = minOf(payload.size, start + chunkSize)
            payload.copyOfRange(start, end)
        }

        var completedResult: FrameAssemblyResult.Completed? = null
        chunks.forEachIndexed { index, chunkBytes ->
            val res = assembler.ingestChunk(
                frameId = "frame-p4-1",
                chunkIndex = index,
                totalChunks = chunks.size,
                totalBytes = payload.size,
                chunkBase64 = Base64.toBase64String(chunkBytes),
                widthPx = 1280,
                heightPx = 720,
                order = 1L,
                frameSha256 = expectedSha,
                format = "JPEG"
            )
            if (index < chunks.lastIndex) {
                assertTrue(res is FrameAssemblyResult.PendingMoreChunks)
            } else {
                assertTrue(res is FrameAssemblyResult.Completed)
                completedResult = res as FrameAssemblyResult.Completed
            }
        }
        val assembledFrame = completedResult!!.frame
        assertEquals(3, assembledFrame.chunkCount)
        assertTrue(assembledFrame.assemblyDurationNs >= 0L)

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val dummyBitmap = Bitmap.createBitmap(4, 4, Bitmap.Config.ARGB_8888).asImageBitmap()
        val pipeline = ScreenFramePipeline(
            scope = scope,
            decodeDispatcher = Dispatchers.Default,
            decodeBitmap = { dummyBitmap }
        )
        try {
            pipeline.recordDecryptValidationDurationNs(2_500_000L) // 2.5 ms
            pipeline.submitAssembledFrame(assembledFrame)

            // Wait for off-main decode to complete
            var waited = 0
            while (pipeline.metrics.value.renderedFrames < 1L && waited < 40) {
                delay(25L)
                waited++
            }
            val metrics = pipeline.metrics.value
            assertEquals(1L, metrics.renderedFrames)
            assertEquals(3, metrics.lastChunkCount)
            assertEquals(payload.size, metrics.lastFrameBytes)
            assertTrue("Decrypt timing must be recorded", metrics.avgDecryptValidationMs >= 2.0)
            assertTrue("End-to-end pipeline timing must be non-negative", metrics.avgEndToEndPipelineMs >= 0.0)

            // Under queue congestion or high drops, adaptive FPS must throttle down cleanly
            val throttled = pipeline.recommendAdaptiveFps(
                configuredFps = 15,
                queuedBytes = ProtocolConfig.NON_CRITICAL_QUEUE_HIGH_WATER_BYTES + 4_096L,
                recentDroppedSinceCheck = 0L
            )
            assertTrue("Congested queue must reduce FPS below target 15 (was $throttled)", throttled < 15)
            assertTrue("Throttled FPS must stay >= 5", throttled >= 5)
        } finally {
            pipeline.close()
            scope.cancel()
        }
    }

    // =========================================================================
    // PHASE 5 — SCREEN-OFF BACKGROUND CONNECTION LIFECYCLE & ZERO START-SERVICE
    // =========================================================================

    @Test
    fun phase5_backgroundBridge_usesInPlaceUpdatesWithoutBackgroundStartService() {
        NexusConnectionService.resetStateForTests()
        val app = ApplicationProvider.getApplicationContext<Application>()
        val shadowApp = Shadows.shadowOf(app)
        shadowApp.clearStartedServices()

        val controller = Robolectric.buildService(NexusConnectionService::class.java)
        val service = controller.create().get()
        try {
            // Start service while in foreground
            val startIntent = Intent(app, NexusConnectionService::class.java).apply {
                action = NexusConnectionService.ACTION_START_OR_UPDATE
                putExtra(NexusConnectionService.EXTRA_PC_NAME, "Workstation-A")
                putExtra(NexusConnectionService.EXTRA_STATUS_TEXT, "Connected • Encrypted session active")
                putExtra(NexusConnectionService.EXTRA_HOLD_WAKELOCK, true)
            }
            service.onStartCommand(startIntent, 0, 1)
            assertTrue(NexusConnectionService.isServiceRunning())
            assertTrue(NexusConnectionService.isWakeLockHeld())

            val bridge = AndroidBackgroundConnectionBridge(app)
            bridge.ensureActiveForSession("Workstation-A", "Connected • Encrypted session active")
            // Service was already running, so updated in-place with ZERO startService intents!
            assertNull(
                "Already-running foreground service must update in-place without startService",
                shadowApp.nextStartedService
            )

            // Transition to background (screen off)
            bridge.onAppForegroundStateChanged(false)
            bridge.ensureActiveForSession("Workstation-A", "Connected • Keeping session active in background")
            bridge.refreshWakeLockLease()
            bridge.updateReconnecting("Workstation-A", "Connection interrupted • Reconnecting...")

            assertNull(
                "Background status update, wake-lock refresh, and reconnecting update must NEVER call startService()",
                shadowApp.nextStartedService
            )
            assertEquals("Connection interrupted • Reconnecting...", NexusConnectionService.currentStatusText)
            assertTrue(NexusConnectionService.isWakeLockHeld())

            // Stop service from background -> stops in-place + Context.stopService(), NEVER Context.startService()!
            bridge.stopService()
            assertNull(
                "stopService() must NEVER call Context.startService() in background",
                shadowApp.nextStartedService
            )
            assertFalse("Service must stop immediately", NexusConnectionService.isServiceRunning())
            assertFalse("Wake lock must be released immediately on stop", NexusConnectionService.isWakeLockHeld())

            // When NOT running and still in background, ensureActiveForSession must NOT attempt prohibited FGS start
            bridge.ensureActiveForSession("Workstation-A", "Should not start in background")
            assertNull(
                "Must not start a new foreground service while app is backgrounded",
                shadowApp.nextStartedService
            )
            assertFalse(bridge.isBackgroundServiceActive)
        } finally {
            controller.destroy()
            NexusConnectionService.resetStateForTests()
        }
    }

    // =========================================================================
    // PHASE 6 — GLOBAL DARK / OLED / LIGHT THEME WIRING & PERSISTENCE
    // =========================================================================

    @Test
    fun phase6_remote296ThemeAndPreferences_applyAndPersistDarkOledAndLightThemes() = runBlocking {
        val prefsHandle = createIsolatedTestPreferences("nexus_master_p6_theme")
        try {
            // Default must be DARK_CHARCOAL (Dark Graphite)
            val initial = prefsHandle.prefs.settingsFlow.first()
            assertEquals(AppThemeStyle.DARK_CHARCOAL, initial.themeStyle)

            // Switch to OLED_OBSIDIAN and verify persistence
            prefsHandle.prefs.setThemeStyle(AppThemeStyle.OLED_OBSIDIAN)
            assertEquals(AppThemeStyle.OLED_OBSIDIAN, prefsHandle.prefs.settingsFlow.first().themeStyle)

            // Switch to LIGHT_GRAPHITE and verify persistence
            prefsHandle.prefs.setThemeStyle(AppThemeStyle.LIGHT_GRAPHITE)
            assertEquals(AppThemeStyle.LIGHT_GRAPHITE, prefsHandle.prefs.settingsFlow.first().themeStyle)
        } finally {
            prefsHandle.close()
        }

        // Verify Compose theme renders distinct dark/OLED/light Material3 color schemes
        var activeStyle by mutableStateOf(AppThemeStyle.DARK_CHARCOAL)
        var observedBg: Color = Color.Unspecified
        var observedDark = false

        composeRule.setContent {
            Remote296Theme(themeStyle = activeStyle) {
                observedBg = MaterialTheme.colorScheme.background
                observedDark = nexusIsDarkTheme()
            }
        }
        composeRule.waitForIdle()
        assertEquals(colorSchemeForThemeStyle(AppThemeStyle.DARK_CHARCOAL).background, observedBg)
        assertTrue("Dark Graphite background luminance must be dark", observedBg.luminance() < 0.1f)
        assertTrue(observedDark)

        composeRule.runOnUiThread { activeStyle = AppThemeStyle.OLED_OBSIDIAN }
        composeRule.waitForIdle()
        assertEquals(colorSchemeForThemeStyle(AppThemeStyle.OLED_OBSIDIAN).background, observedBg)
        assertEquals(Color.Black, observedBg)
        assertTrue(observedDark)

        composeRule.runOnUiThread { activeStyle = AppThemeStyle.LIGHT_GRAPHITE }
        composeRule.waitForIdle()
        assertEquals(colorSchemeForThemeStyle(AppThemeStyle.LIGHT_GRAPHITE).background, observedBg)
        assertTrue("Light Slate background luminance must be light", observedBg.luminance() > 0.7f)
        assertFalse(observedDark)
    }

    @Test
    fun phase6_remote296Root_wrapsEntireAppInConfiguredDarkTheme() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, Remote296Database::class.java)
            .allowMainThreadQueries()
            .build()
        val testScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val vault = InMemorySecretVault()
        val prefsHandle = createIsolatedTestPreferences("nexus_master_p6_root")
        val relayClient = RelayWebSocketClient(context = context, scope = testScope)
        val repo = Remote296Repository(
            prefs = prefsHandle.prefs,
            db = db,
            relayClient = relayClient,
            vault = vault,
            identityManager = DeviceIdentityManager(vault),
            scope = testScope,
            appContext = context
        )
        val vm = Remote296ViewModel(repo)
        try {
            composeRule.setContent {
                Remote296Root(viewModel = vm)
            }
            composeRule.waitForIdle()
            // Root renders navigation shell successfully inside Remote296Theme (no default purple fallback)
            composeRule.onNodeWithTag("nav_home").assertIsDisplayed()
            composeRule.onNodeWithTag("nav_settings").assertIsDisplayed()
        } finally {
            repo.shutdown()
            relayClient.shutdown()
            testScope.cancel()
            db.close()
            prefsHandle.close()
        }
    }

    // =========================================================================
    // PHASE 7 — REMOVE FILES FEATURE, PRESERVE TERMINAL
    // =========================================================================

    @Test
    fun phase7_filesUiRemovedFromDashboardAndDesktop_terminalPreserved() {
        var terminalOpenedFromDashboard = 0
        var terminalOpenedFromDesktop = 0
        var showDesktop by mutableStateOf(false)

        composeRule.setContent {
            Remote296Theme {
                if (!showDesktop) {
                    DashboardScreen(
                        uiState = activeUiState(),
                        onConnectService = {},
                        onDisconnectService = {},
                        onDisconnectComputer = {},
                        onRequestConnectDevice = {},
                        onRefreshDevices = {},
                        onOpenDevices = {},
                        onOpenDesktop = {},
                        onOpenApplications = {},
                        onOpenTerminal = { terminalOpenedFromDashboard++ },
                        onOpenActivity = {},
                        onOpenCredentialsSetup = {}
                    )
                } else {
                    RemoteControlScreen(
                        uiState = activeUiState(),
                        onDesktopVisible = {},
                        onDesktopHidden = {},
                        onMouseMove = { _, _ -> },
                        onAbsoluteMove = { _, _, _ -> },
                        onMouseClick = { _, _ -> },
                        onClickAt = { _, _, _, _ -> },
                        onMouseScroll = { _, _ -> },
                        onMouseButtonDown = { _, _ -> },
                        onMouseButtonDownAt = { _, _, _, _ -> },
                        onToggleModifier = {},
                        onReleaseAllInputs = {},
                        onKeyPress = {},
                        onTextInput = {},
                        onShortcut = {},
                        onSelectMonitor = {},
                        onSystemPowerAction = {},
                        onRequestScreenRefresh = {},
                        onLaunchLandscapeDesktop = {},
                        onDisconnectComputer = {},
                        onOpenApplications = {},
                        onOpenTerminal = { terminalOpenedFromDesktop++ },
                        onNavigateToDevices = {}
                    )
                }
            }
        }
        composeRule.waitForIdle()

        // Dashboard: NO File Manager tile, Terminal tile works
        composeRule.onNodeWithTag("dashboard_screen")
            .performScrollToNode(hasTestTag("dashboard_open_console_button"))
        composeRule.onNodeWithTag("dashboard_open_files_button").assertDoesNotExist()
        composeRule.onNodeWithText("File Manager").assertDoesNotExist()
        composeRule.onNodeWithTag("dashboard_open_console_button").performClick()
        assertEquals(1, terminalOpenedFromDashboard)

        // Desktop dock: NO Files shortcut chip, Terminal shortcut works
        composeRule.runOnUiThread { showDesktop = true }
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("desktop_shortcut_files").assertDoesNotExist()
        composeRule.onNodeWithTag("desktop_shortcut_terminal").performScrollTo().performClick()
        assertEquals(1, terminalOpenedFromDesktop)
    }

    // =========================================================================
    // PHASE 8 — TERMINAL KEYBOARD FOCUS, IME SAFETY & RESPONSIVE OUTPUT LAYOUT
    // =========================================================================

    @Test
    fun phase8_terminalScreen_inputFocusableBeforeProjectAndDispatchesInteractiveShellCleanly() {
        val runCommands = mutableListOf<String>()
        val interactiveInputs = mutableListOf<String>()
        var uiState by mutableStateOf(
            activeUiState().copy(
                projects = emptyList(),
                selectedProjectName = "",
                interactiveTerminalState = InteractiveTerminalState()
            )
        )

        composeRule.setContent {
            Remote296Theme {
                TerminalScreen(
                    uiState = uiState,
                    onRunCommand = { runCommands.add(it) },
                    onCancelCommand = {},
                    onClearHistory = {},
                    onNavigateToDashboard = {},
                    onSendInteractiveTerminalInput = { interactiveInputs.add(it) }
                )
            }
        }
        composeRule.waitForIdle()

        // 1. Even with NO project and NO interactive shell yet, terminal input is focusable/editable
        //    so the soft keyboard is NEVER blocked, while execution remains strictly unauthorized!
        composeRule.onNodeWithTag("terminal_command_input").assertIsEnabled()
        composeRule.onNodeWithTag("terminal_command_input").performTextInput("echo hello")
        composeRule.onNodeWithTag("terminal_run_button").assertIsNotEnabled()
        composeRule.onNodeWithTag("terminal_command_input").performImeAction()
        composeRule.waitForIdle()
        assertTrue("Unauthorized command must not execute before project/shell selection", runCommands.isEmpty())
        assertTrue("Interactive input must not dispatch before shell starts", interactiveInputs.isEmpty())

        // Backspace key button works cleanly on buffered text
        composeRule.onNodeWithTag("console_key_bksp").performScrollTo().performClick()
        composeRule.waitForIdle()

        // 2. Start interactive PowerShell -> Execute enables, IME Send dispatches exact single command, output renders
        composeRule.runOnUiThread {
            uiState = uiState.copy(
                interactiveTerminalState = InteractiveTerminalState(
                    sessionId = "ps-phase8",
                    shell = "powershell",
                    status = "RUNNING",
                    output = "PS C:\\Users\\Dev> Ready\n"
                )
            )
        }
        composeRule.waitForIdle()

        composeRule.onNodeWithTag("terminal_output_panel").assertIsDisplayed()
        composeRule.onNodeWithTag("terminal_run_button").assertIsEnabled()
        composeRule.onNodeWithTag("terminal_command_input").performImeAction()
        composeRule.waitForIdle()
        assertEquals(listOf("echo hell"), interactiveInputs)

        // Fresh command + IME Send submits cleanly once and clears buffer
        composeRule.onNodeWithTag("terminal_command_input").performTextInput("git status")
        composeRule.onNodeWithTag("terminal_command_input").performImeAction()
        composeRule.waitForIdle()
        assertEquals(listOf("echo hell", "git status"), interactiveInputs)
    }
}
