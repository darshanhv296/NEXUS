package com.example

import android.content.Context
import android.graphics.Bitmap
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.unit.dp
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.control.DecodedDesktopFrame
import com.example.control.FrameAssemblyResult
import com.example.control.ScreenFrameAssembler
import com.example.crypto.AuthCryptoEngine
import com.example.crypto.DeviceIdentityManager
import com.example.crypto.InMemorySecretVault
import com.example.crypto.PasswordFileManager
import com.example.crypto.PasswordFileMatchStatus
import com.example.crypto.PasswordFileMetadata
import com.example.crypto.toLowerHex
import com.example.data.AppOutputMode
import com.example.data.AppOutputViewerState
import com.example.data.AuthStatus
import com.example.data.InteractiveTerminalState
import com.example.data.Remote296Repository
import com.example.data.SecuritySessionState
import com.example.data.SessionCryptoStatus
import com.example.data.WindowInputResult
import com.example.data.db.DeviceEntity
import com.example.data.db.Remote296Database
import com.example.data.prefs.AppSettings
import com.example.network.RelayConnectionState
import com.example.network.RelayWebSocketClient
import com.example.protocol.RemoteProjectInfo
import com.example.ui.screens.DashboardScreen
import com.example.ui.screens.FloatingTerminalCommandPalette
import com.example.ui.screens.LiveAppScreen
import com.example.ui.screens.SettingsScreen
import com.example.ui.screens.SettingsSection
import com.example.ui.screens.TerminalScreen
import com.example.ui.theme.NexusIcons
import com.example.ui.theme.Remote296Theme
import com.example.viewmodel.Remote296UiState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.bouncycastle.util.encoders.Base64
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.nio.charset.StandardCharsets

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], qualifiers = "w411dp-h1600dp")
class NexusAddendumPolishAndSecurityTest {

    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun `BUG-01 ScreenFrameAssembler handles out-of-order chunks, bounded slots, preemption, timeout eviction, and isolated rejection`() {
        var nowNs = 1_000_000_000L
        val assembler = ScreenFrameAssembler(
            clockNs = { nowNs },
            maxPendingFrames = 4,
            pendingTimeoutNs = 5_000_000_000L
        )

        val fullFrame = ByteArray(1200) { ((it * 7) % 251).toByte() }
        val c0 = fullFrame.copyOfRange(0, 400)
        val c1 = fullFrame.copyOfRange(400, 800)
        val c2 = fullFrame.copyOfRange(800, 1200)
        val fullSha = AuthCryptoEngine.sha256(fullFrame).toLowerHex()

        // 1. Out-of-order chunk arrival (2 -> 0 -> 1)
        assertTrue(
            assembler.ingestChunk(
                frameId = "ooo-1",
                chunkIndex = 2,
                totalChunks = 3,
                totalBytes = fullFrame.size,
                chunkBase64 = Base64.toBase64String(c2),
                widthPx = 1920,
                heightPx = 1080,
                order = 10L,
                chunkSha256 = AuthCryptoEngine.sha256(c2).toLowerHex(),
                frameSha256 = fullSha,
                targetHwnd = 404L
            ) is FrameAssemblyResult.PendingMoreChunks
        )
        assertTrue(
            assembler.ingestChunk(
                frameId = "ooo-1",
                chunkIndex = 0,
                totalChunks = 3,
                totalBytes = fullFrame.size,
                chunkBase64 = Base64.toBase64String(c0),
                widthPx = 1920,
                heightPx = 1080,
                order = 10L,
                chunkSha256 = AuthCryptoEngine.sha256(c0).toLowerHex(),
                frameSha256 = fullSha,
                targetHwnd = 404L
            ) is FrameAssemblyResult.PendingMoreChunks
        )

        // Bad chunk for an unrelated frame rejects ONLY that frame without touching "ooo-1"
        val badOther = assembler.ingestChunk(
            frameId = "bad-frame",
            chunkIndex = 0,
            totalChunks = 2,
            totalBytes = 800,
            chunkBase64 = Base64.toBase64String(c0),
            order = 11L,
            chunkSha256 = "00".repeat(32)
        )
        assertTrue(badOther is FrameAssemblyResult.Rejected)
        assertEquals("bad-frame", (badOther as FrameAssemblyResult.Rejected).frameId)

        val completed = assembler.ingestChunk(
            frameId = "ooo-1",
            chunkIndex = 1,
            totalChunks = 3,
            totalBytes = fullFrame.size,
            chunkBase64 = Base64.toBase64String(c1),
            widthPx = 1920,
            heightPx = 1080,
            order = 10L,
            chunkSha256 = AuthCryptoEngine.sha256(c1).toLowerHex(),
            frameSha256 = fullSha,
            targetHwnd = 404L
        )
        assertTrue(completed is FrameAssemblyResult.Completed)
        val frame = (completed as FrameAssemblyResult.Completed).frame
        assertArrayEquals(fullFrame, frame.imageBytes)
        assertEquals(404L, frame.targetHwnd)

        // 2. Bounded capacity + timeout eviction + newest-frame preemption
        for (i in 1..5) {
            assembler.ingestChunk(
                frameId = "slot-$i",
                chunkIndex = 0,
                totalChunks = 2,
                totalBytes = 800,
                chunkBase64 = Base64.toBase64String(c0),
                order = 10L + i
            )
        }
        assertTrue(assembler.pendingFrameCount() <= 4)

        nowNs += 6_000_000_000L
        val newer = assembler.ingestSingleFrame(
            frameId = "fresh-single",
            imageBase64 = Base64.toBase64String(c0),
            widthPx = 1280,
            heightPx = 720,
            order = 20L
        )
        assertTrue(newer is FrameAssemblyResult.Completed)
        assertEquals(0, assembler.pendingFrameCount())
    }

    @Test
    fun `BUG-04 terminal overlap deduplication prevents duplicate lines on reattach`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, Remote296Database::class.java)
            .allowMainThreadQueries()
            .build()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val prefsHandle = createIsolatedTestPreferences("addendum_bug04")
        val repo = Remote296Repository(
            prefs = prefsHandle.prefs,
            db = db,
            relayClient = RelayWebSocketClient(context = context, scope = scope),
            vault = InMemorySecretVault(),
            identityManager = DeviceIdentityManager(InMemorySecretVault()),
            scope = scope
        )

        try {
            val existing = "PS C:\\Users\\Darshan H V> dir\nfileA_alpha.txt\nfileB_overlapping.txt\n"
            val snapshot = "PS C:\\Users\\Darshan H V> dir\nfileA_alpha.txt\nfileB_overlapping.txt\nfileC_added.txt\n"
            val mergedSnapshot = repo.mergeTerminalOutputSnapshotOrDelta(
                existing = existing,
                incoming = snapshot,
                isSnapshot = true,
                allowTailDedup = true
            )
            assertEquals(snapshot, mergedSnapshot)

            val deltaWithOverlap = "fileB_overlapping.txt\nfileD_final.txt\n"
            val mergedDelta = repo.mergeTerminalOutputSnapshotOrDelta(
                existing = existing,
                incoming = deltaWithOverlap,
                isSnapshot = false,
                allowTailDedup = true
            )
            assertEquals(
                "PS C:\\Users\\Darshan H V> dir\nfileA_alpha.txt\nfileB_overlapping.txt\nfileD_final.txt\n",
                mergedDelta
            )
        } finally {
            scope.cancel()
            db.close()
        }
    }

    @Test
    fun `BUG-07 DeviceDao prunes only stale or excess unpaired offline devices while preserving paired, online, and selected devices`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, Remote296Database::class.java)
            .allowMainThreadQueries()
            .build()
        val dao = db.deviceDao()
        val now = 1_000_000_000L

        val devices = listOf(
            DeviceEntity("pc-paired-old", "Paired Old", "windows", isOnline = false, isPaired = true, lastSeenMs = now - 30L * 86_400_000L),
            DeviceEntity("pc-online-unpaired", "Online Unpaired", "windows", isOnline = true, isPaired = false, lastSeenMs = now - 30L * 86_400_000L),
            DeviceEntity("pc-selected-old", "Selected Old", "windows", isOnline = false, isPaired = false, lastSeenMs = now - 30L * 86_400_000L),
            DeviceEntity("pc-stale-1", "Stale 1", "windows", isOnline = false, isPaired = false, lastSeenMs = now - 10L * 86_400_000L),
            DeviceEntity("pc-recent-1", "Recent 1", "windows", isOnline = false, isPaired = false, lastSeenMs = now - 1_000L),
            DeviceEntity("pc-recent-2", "Recent 2", "windows", isOnline = false, isPaired = false, lastSeenMs = now - 2_000L),
            DeviceEntity("pc-recent-3", "Recent 3", "windows", isOnline = false, isPaired = false, lastSeenMs = now - 3_000L)
        )
        dao.upsertDevices(devices)

        dao.pruneStaleUnpairedOfflineDevices(staleBeforeMs = now - 7L * 86_400_000L, preserveDeviceId = "pc-selected-old")
        dao.pruneExcessUnpairedOfflineDevices(keepLimit = 2, preserveDeviceId = "pc-selected-old")

        val remainingIds = dao.observeDevices().first().map { it.deviceId }.toSet()
        assertTrue(remainingIds.contains("pc-paired-old"))
        assertTrue(remainingIds.contains("pc-online-unpaired"))
        assertTrue(remainingIds.contains("pc-selected-old"))
        assertFalse(remainingIds.contains("pc-stale-1"))
        assertTrue(remainingIds.contains("pc-recent-1"))
        assertTrue(remainingIds.contains("pc-recent-2"))
        assertFalse(remainingIds.contains("pc-recent-3"))

        db.close()
    }

    @Test
    fun `Phase 24 arbitrary credential file extensions load cleanly without renaming`() {
        val manager = PasswordFileManager()
        val raw = "First-Secret-1111\nSecond-Secret-2222\nThird-Secret-3333".toByteArray(StandardCharsets.UTF_8)

        val keyFile = manager.loadFromBytes(raw, "my_office_vault.key").getOrThrow()
        assertEquals("my_office_vault.key", keyFile.fileName)
        assertTrue(keyFile.isLoaded)
        assertEquals("First-Secret-1111", String(manager.getEntryCopyAtPosition(1)!!))

        val noExtFile = manager.loadFromBytes(raw, "desktop_secret_list").getOrThrow()
        assertEquals("desktop_secret_list", noExtFile.fileName)
        assertTrue(noExtFile.isLoaded)

        val cfgFile = manager.loadFromBytes(raw, "nexus.cfg").getOrThrow()
        assertEquals("nexus.cfg", cfgFile.fileName)

        // Binary payload is still rejected
        val binary = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0xFF.toByte())
        assertTrue(manager.loadFromBytes(binary, "image.key").isFailure)
    }

    @Test
    fun `Phase 25 privacy scrub hides pass txt and Dynamic 2-9-6 and rotation internals across Settings`() {
        val activeDevice = DeviceEntity("pc-1", "Workstation", "windows", isOnline = true, isPaired = true, lastSeenMs = 1000L)
        val baseState = Remote296UiState(
            relayState = RelayConnectionState.CONNECTED,
            devices = listOf(
                activeDevice,
                DeviceEntity("pc-2", "Lab PC", "windows", isOnline = true, isPaired = false, lastSeenMs = 1000L)
            ),
            passwordFile = PasswordFileMetadata(
                fileName = "my_office.key",
                isLoaded = true,
                localFormatValid = true,
                entryCount = 54,
                rotationIndex = 16,
                rotationPosition = 17,
                nextJumpOffset = 2,
                matchStatus = PasswordFileMatchStatus.MATCHED,
                statusDetail = "Verified with computer."
            )
        )

        composeRule.setContent {
            Remote296Theme {
                SettingsScreen(
                    uiState = baseState,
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
                    onSetStreamTargetFps = {},
                    onSetStreamResolution = {},
                    onSetScreenOffBehavior = {}
                )
            }
        }

        composeRule.onNodeWithText("Security Verification File").assertIsDisplayed()
        composeRule.onNodeWithText("my_office.key").assertIsDisplayed()
        composeRule.onNodeWithText("Replace Security File").assertIsDisplayed()
        assertEquals(0, composeRule.onAllNodesWithText("pass.txt", substring = true, ignoreCase = true).fetchSemanticsNodes().size)
        assertEquals(0, composeRule.onAllNodesWithText("2-9-6", substring = true, ignoreCase = true).fetchSemanticsNodes().size)
        assertEquals(0, composeRule.onAllNodesWithText("54 entries", substring = true, ignoreCase = true).fetchSemanticsNodes().size)
    }

    @Test
    fun `Phase 25 Dashboard never exposes pass txt or rotation formulas`() {
        val unpairedOnline = DeviceEntity("pc-new", "Desk PC", "windows", isOnline = true, isPaired = false, lastSeenMs = 1000L)
        val unloadedState = Remote296UiState(
            relayState = RelayConnectionState.CONNECTED,
            devices = listOf(unpairedOnline),
            passwordFile = PasswordFileMetadata(isLoaded = false)
        )

        composeRule.setContent {
            Remote296Theme {
                DashboardScreen(
                    uiState = unloadedState,
                    onConnectService = {},
                    onDisconnectService = {},
                    onDisconnectComputer = {},
                    onRequestConnectDevice = {},
                    onRefreshDevices = {},
                    onOpenDevices = {},
                    onOpenDesktop = {},
                    onOpenApplications = {},
                    onOpenTerminal = {},
                    onOpenActivity = {},
                    onOpenCredentialsSetup = {}
                )
            }
        }

        composeRule.onNodeWithText("Import Security File for Pairing").assertIsDisplayed()
        assertEquals(0, composeRule.onAllNodesWithText("pass.txt", substring = true, ignoreCase = true).fetchSemanticsNodes().size)
        assertEquals(0, composeRule.onAllNodesWithText("rotating", substring = true, ignoreCase = true).fetchSemanticsNodes().size)
    }

    @Test
    fun `Phase 23 FloatingTerminalCommandPalette filters commands, requires args inline, and executes valid commands`() {
        var executedCommand: String? = null
        var executedRequiresApproval: Boolean? = null

        composeRule.setContent {
            Remote296Theme {
                Box(modifier = Modifier.fillMaxSize()) {
                    FloatingTerminalCommandPalette(
                        isSessionActive = true,
                        isInteractiveShellRunning = false,
                        hasValidProject = true,
                        extraCommandTypes = emptyList(),
                        containerWidth = 400.dp,
                        containerHeight = 700.dp,
                        onDismiss = {},
                        onExecuteCommand = { commandText, requiresApproval ->
                            executedCommand = commandText
                            executedRequiresApproval = requiresApproval
                        },
                        onInsertCommand = {},
                        onStartPowerShell = {}
                    )
                }
            }
        }

        composeRule.onNodeWithTag("terminal_command_palette").assertIsDisplayed()
        composeRule.onNodeWithTag("terminal_palette_search").performTextInput("python_module")
        composeRule.onNodeWithTag("terminal_palette_item_py_module").assertIsDisplayed()
        composeRule.onNodeWithTag("terminal_palette_run_py_module").performClick()

        // Should open inline argument prompt instead of firing a failing bare command
        composeRule.onNodeWithTag("terminal_palette_arg_prompt").assertIsDisplayed()
        composeRule.onNodeWithTag("terminal_palette_arg_input").performTextInput("pytest -q")
        composeRule.onNodeWithTag("terminal_palette_arg_run").performClick()

        assertEquals("python_module pytest -q", executedCommand)
        assertEquals(false, executedRequiresApproval)
    }

    @Test
    fun `Phase 23 TerminalScreen exposes Commands palette launcher and collapsible resizable output panel`() {
        var dispatchedTaskCount = 0
        val uiState = Remote296UiState(
            settings = AppSettings(selectedDeviceId = "pc-1"),
            relayState = RelayConnectionState.CONNECTED,
            devices = listOf(
                DeviceEntity("pc-1", "Workstation", "windows", isOnline = true, isPaired = true, lastSeenMs = 1000L)
            ),
            security = SecuritySessionState(
                authStatus = AuthStatus.AUTHENTICATED,
                sessionStatus = SessionCryptoStatus.ESTABLISHED
            ),
            projects = listOf(RemoteProjectInfo(name = "nexus", path = "C:\\Users\\Darshan H V")),
            selectedProjectName = "nexus",
            interactiveTerminalState = InteractiveTerminalState(
                sessionId = "ps-1",
                shell = "powershell",
                cwd = "C:\\Users\\Darshan H V",
                status = "RUNNING",
                output = "PS C:\\Users\\Darshan H V> dir\nfileA.txt"
            )
        )

        composeRule.setContent {
            Remote296Theme {
                TerminalScreen(
                    uiState = uiState,
                    onRunCommand = { dispatchedTaskCount++ },
                    onCancelCommand = {},
                    onClearHistory = {},
                    onNavigateToDashboard = {},
                    onRefreshCommandTypes = {},
                    onListTasks = {},
                    onStartInteractiveTerminal = {},
                    onSendInteractiveTerminalInput = {},
                    onCloseInteractiveTerminal = {}
                )
            }
        }

        composeRule.onNodeWithTag("console_command_palette_button").assertIsDisplayed()
        composeRule.onNodeWithTag("terminal_output_collapse_toggle").assertIsDisplayed()
        composeRule.onNodeWithTag("terminal_output_resize_handle").assertIsDisplayed()
        composeRule.onNodeWithTag("terminal_output_collapse_toggle").performClick()
        composeRule.onNodeWithTag("terminal_output_collapse_toggle").performClick()
        assertEquals(0, dispatchedTaskCount)
    }

    @Test
    fun `BUG-02 LiveAppScreen ignores mismatched HWND frame and renders without crashing`() {
        val outputState = AppOutputViewerState(
            appId = "notepad",
            appName = "Notepad",
            mode = AppOutputMode.SCREENSHOT,
            hwnd = 200L
        )
        val frameFlow = MutableStateFlow<DecodedDesktopFrame?>(
            DecodedDesktopFrame(
                frameId = "wrong-hwnd",
                bitmap = Bitmap.createBitmap(64, 64, Bitmap.Config.ARGB_8888).asImageBitmap(),
                widthPx = 800,
                heightPx = 600,
                monitorId = "window:999",
                sequenceOrder = 1L,
                isDelta = false,
                decodeTimeMs = 1L,
                payloadBytes = 100,
                updatedAtMs = 1000L,
                targetHwnd = 999L
            )
        )

        composeRule.setContent {
            Remote296Theme {
                LiveAppScreen(
                    outputState = outputState,
                    isSessionActive = true,
                    renderedFrameFlow = frameFlow,
                    onEnterLiveApp = {},
                    onExitLiveApp = {},
                    onRefreshSnapshot = {},
                    onTouchWindow = { _, _, _, _, cb -> cb(WindowInputResult(ok = true)) },
                    onSendWindowText = { _, _, _, cb -> cb(WindowInputResult(ok = true)) },
                    onSendWindowKeyPress = { _, _, _, _, cb -> cb(WindowInputResult(ok = true)) },
                    onSendWindowKeyRelease = { _, _, _, cb -> cb(WindowInputResult(ok = true)) },
                    onSendWindowShortcut = { _, _, _, cb -> cb(WindowInputResult(ok = true)) }
                )
            }
        }

        composeRule.onNodeWithTag("live_app_screen").assertIsDisplayed()
    }

    @Test
    fun `Phase 26 NexusIcons builds every custom vector cleanly`() {
        val vectors = listOf(
            NexusIcons.Apps,
            NexusIcons.ArrowDownward,
            NexusIcons.Cloud,
            NexusIcons.CloudOff,
            NexusIcons.Code,
            NexusIcons.Computer,
            NexusIcons.ContentCopy,
            NexusIcons.DeleteOutline,
            NexusIcons.DeleteSweep,
            NexusIcons.Description,
            NexusIcons.DesktopWindows,
            NexusIcons.Devices,
            NexusIcons.ErrorOutline,
            NexusIcons.ExpandLess,
            NexusIcons.ExpandMore,
            NexusIcons.FileOpen,
            NexusIcons.FitScreen,
            NexusIcons.Folder,
            NexusIcons.FolderOpen,
            NexusIcons.Fullscreen,
            NexusIcons.History,
            NexusIcons.Image,
            NexusIcons.Key,
            NexusIcons.Keyboard,
            NexusIcons.KeyboardHide,
            NexusIcons.Language,
            NexusIcons.Link,
            NexusIcons.LinkOff,
            NexusIcons.ListAlt,
            NexusIcons.Mouse,
            NexusIcons.OpenInNew,
            NexusIcons.PanTool,
            NexusIcons.PowerSettingsNew,
            NexusIcons.Remove,
            NexusIcons.Replay,
            NexusIcons.RestartAlt,
            NexusIcons.Schedule,
            NexusIcons.ScreenRotation,
            NexusIcons.Security,
            NexusIcons.StayCurrentLandscape,
            NexusIcons.StayCurrentPortrait,
            NexusIcons.Stop,
            NexusIcons.SwapVert,
            NexusIcons.Terminal,
            NexusIcons.TouchApp,
            NexusIcons.Tune,
            NexusIcons.UnfoldMore,
            NexusIcons.VerifiedUser,
            NexusIcons.Visibility,
            NexusIcons.VisibilityOff,
            NexusIcons.WebAsset,
            NexusIcons.ZoomIn,
            NexusIcons.ZoomOut
        )
        assertEquals(53, vectors.size)
        vectors.forEach { vec ->
            assertNotNull(vec)
            assertTrue(vec.root.size > 0)
        }
    }
}
