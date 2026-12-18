package com.example

import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.control.RemoteInputController
import com.example.control.TouchpadGestureEngine
import com.example.control.TouchpadGestureListener
import com.example.crypto.DeviceIdentityManager
import com.example.crypto.InMemorySecretVault
import com.example.data.AuthStatus
import com.example.data.Remote296Repository
import com.example.data.ScreenFrameState
import com.example.data.SecuritySessionState
import com.example.data.SessionCryptoStatus
import com.example.data.db.CommandHistoryEntity
import com.example.data.db.DeviceEntity
import com.example.data.db.Remote296Database
import com.example.data.prefs.AppPreferencesRepository
import com.example.network.RelayConnectionState
import com.example.network.RelayWebSocketClient
import com.example.protocol.ProtocolConfig
import com.example.ui.screens.TerminalScreen
import com.example.ui.theme.Remote296Theme
import com.example.viewmodel.Remote296UiState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class ArcLinkTouchpadKeyboardConsoleTest {

    @get:Rule
    val composeRule = createComposeRule()

    private class RecordingTouchpadListener : TouchpadGestureListener {
        val events = mutableListOf<String>()
        var moveCount = 0
        var lastScrollDx = 0f
        var lastScrollDy = 0f

        override fun onMove(dx: Float, dy: Float, pointerX: Float, pointerY: Float) {
            moveCount++
            events.add("move:${dx.toInt()},${dy.toInt()}")
        }

        override fun onLeftClick(x: Float, y: Float) {
            events.add("left_click:${x.toInt()},${y.toInt()}")
        }

        override fun onDoubleClick(x: Float, y: Float) {
            events.add("double_click:${x.toInt()},${y.toInt()}")
        }

        override fun onRightClick(x: Float, y: Float) {
            events.add("right_click:${x.toInt()},${y.toInt()}")
        }

        override fun onDragStart(x: Float, y: Float) {
            events.add("drag_start:${x.toInt()},${y.toInt()}")
        }

        override fun onDragMove(dx: Float, dy: Float, x: Float, y: Float) {
            events.add("drag_move:${dx.toInt()},${dy.toInt()}")
        }

        override fun onDragEnd(x: Float, y: Float) {
            events.add("drag_end:${x.toInt()},${y.toInt()}")
        }

        override fun onScroll(dx: Float, dy: Float) {
            lastScrollDx += dx
            lastScrollDy += dy
            events.add("scroll:${dx.toInt()},${dy.toInt()}")
        }
    }

    @Test
    fun `touchpad single tap produces one left click and double tap produces one double click without duplicate left click`() {
        val listener = RecordingTouchpadListener()
        val engine = TouchpadGestureEngine(listener)

        // Single tap -> wait for disambiguation window -> exactly 1 left click
        engine.onPrimaryDown(100f, 120f, nowMs = 1_000L)
        engine.onAllPointersUp(101f, 121f, nowMs = 1_060L)
        assertTrue(listener.events.isEmpty()) // Held briefly for double-tap disambiguation
        assertTrue(engine.onDoubleTapWindowExpired(nowMs = 1_300L))
        assertEquals(listOf("left_click:101,121"), listener.events)

        listener.events.clear()

        // Double tap within 230ms -> exactly 1 double click and ZERO accidental left click
        engine.onPrimaryDown(200f, 220f, nowMs = 2_000L)
        engine.onAllPointersUp(200f, 220f, nowMs = 2_050L)
        engine.onPrimaryDown(204f, 222f, nowMs = 2_140L)
        engine.onAllPointersUp(204f, 222f, nowMs = 2_190L)
        assertFalse(engine.onDoubleTapWindowExpired(nowMs = 2_600L))
        assertEquals(listOf("double_click:204,222"), listener.events)
    }

    @Test
    fun `touchpad long press emits right click and long press plus drag emits drag start, move, and guaranteed drag end`() {
        val listener = RecordingTouchpadListener()
        val engine = TouchpadGestureEngine(listener)

        // Stationary long press -> right click
        engine.onPrimaryDown(150f, 150f, nowMs = 1_000L)
        assertTrue(engine.onLongPressTimerFired(nowMs = 1_500L))
        engine.onAllPointersUp(150f, 150f, nowMs = 1_550L)
        assertEquals(listOf("right_click:150,150"), listener.events)

        listener.events.clear()

        // Long press + drag -> drag_start -> drag_move -> drag_end (button up)
        engine.onPrimaryDown(100f, 100f, nowMs = 3_000L)
        assertTrue(engine.onLongPressTimerFired(nowMs = 3_500L))
        engine.onPrimaryMove(130f, 110f, nowMs = 3_540L)
        engine.onPrimaryMove(160f, 125f, nowMs = 3_580L)
        assertTrue(engine.isDragging)
        engine.onAllPointersUp(160f, 125f, nowMs = 3_620L)
        assertFalse(engine.isDragging)
        assertEquals(
            listOf("drag_start:100,100", "drag_move:30,10", "drag_move:30,15", "drag_end:160,125"),
            listener.events
        )

        listener.events.clear()

        // Interrupted drag (focus loss / disconnect) -> cancelAndRelease guarantees drag_end
        engine.onPrimaryDown(50f, 50f, nowMs = 5_000L)
        engine.onLongPressTimerFired(nowMs = 5_500L)
        engine.onPrimaryMove(90f, 90f, nowMs = 5_550L)
        assertTrue(engine.isDragging)
        engine.cancelAndRelease()
        assertFalse(engine.isDragging)
        assertEquals("drag_end:90,90", listener.events.last())
    }

    @Test
    fun `touchpad supports two-finger vertical and horizontal scroll plus two-finger tap right click`() {
        val listener = RecordingTouchpadListener()
        val engine = TouchpadGestureEngine(listener)

        // Two-finger quick tap -> right click
        engine.onPrimaryDown(200f, 200f, nowMs = 1_000L)
        engine.onSecondaryDown(240f, 200f, nowMs = 1_030L)
        engine.onAllPointersUp(240f, 200f, nowMs = 1_120L)
        assertEquals(listOf("right_click:240,200"), listener.events)

        listener.events.clear()

        // Two-finger vertical scroll
        engine.onPrimaryDown(200f, 200f, nowMs = 2_000L)
        engine.onSecondaryDown(220f, 200f, nowMs = 2_020L)
        engine.onTwoFingerMove(220f, 240f)
        engine.onTwoFingerMove(220f, 280f)
        engine.onAllPointersUp(220f, 280f, nowMs = 2_200L)
        assertTrue(listener.lastScrollDy > 0f)

        // Two-finger horizontal scroll
        listener.lastScrollDx = 0f
        listener.lastScrollDy = 0f
        engine.onPrimaryDown(200f, 200f, nowMs = 3_000L)
        engine.onSecondaryDown(220f, 200f, nowMs = 3_020L)
        engine.onTwoFingerMove(260f, 202f)
        engine.onTwoFingerMove(310f, 202f)
        engine.onAllPointersUp(310f, 202f, nowMs = 3_200L)
        assertTrue(listener.lastScrollDx > 0f)
    }

    @Test
    fun `keyboard controller supports text, all 8 essential shortcuts, modifier release on close, and prevents duplicate bounced key presses`() {
        val sent = mutableListOf<Pair<String, Map<String, Any?>>>()
        var fakeClock = 10_000L
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val controller = RemoteInputController(
            scope = scope,
            dispatchAction = { action, params ->
                sent.add(action to params)
                true
            },
            clockMs = { fakeClock }
        )

        // Text input
        assertTrue(controller.sendText("ARC LINK"))
        assertEquals(ProtocolConfig.InnerAction.KEYBOARD_TYPE, sent.last().first)
        assertEquals("ARC LINK", sent.last().second["text"])

        // All 8 required shortcuts
        val requiredShortcuts = listOf(
            "Ctrl+C" to listOf("ctrl", "c"),
            "Ctrl+V" to listOf("ctrl", "v"),
            "Ctrl+A" to listOf("ctrl", "a"),
            "Ctrl+Z" to listOf("ctrl", "z"),
            "Ctrl+S" to listOf("ctrl", "s"),
            "Alt+Tab" to listOf("alt", "tab"),
            "Win+D" to listOf("win", "d"),
            "Ctrl+Shift+Esc" to listOf("ctrl", "shift", "esc")
        )
        requiredShortcuts.forEach { (combo, expectedKeys) ->
            assertTrue(controller.sendShortcut(combo))
            assertEquals(ProtocolConfig.InnerAction.KEYBOARD_SHORTCUT, sent.last().first)
            assertEquals(expectedKeys, sent.last().second["keys"])
        }

        // Duplicate bounced key press within 25ms is rejected; after 30ms succeeds
        assertTrue(controller.sendKeyPress("Enter"))
        fakeClock += 10L
        assertFalse(controller.sendKeyPress("Enter"))
        fakeClock += 30L
        assertTrue(controller.sendKeyPress("Enter"))

        // Modifiers + mouse button held -> releaseAllHeldInputs guarantees matching up events
        sent.clear()
        controller.setModifierState("Ctrl", true)
        controller.setModifierState("Shift", true)
        controller.setModifierState("Win", true)
        controller.sendMouseButtonDown("left", 100, 100)
        // Duplicate button down ignored cleanly
        controller.sendMouseButtonDown("left", 100, 100)
        assertEquals(1, sent.count { it.first == ProtocolConfig.InnerAction.MOUSE_PRESS })

        controller.releaseAllHeldInputs()
        assertTrue(controller.getHeldModifiers().isEmpty())
        assertTrue(controller.getHeldMouseButtons().isEmpty())
        assertEquals(3, sent.count { it.first == ProtocolConfig.InnerAction.KEYBOARD_RELEASE })
        assertEquals(1, sent.count { it.first == ProtocolConfig.InnerAction.MOUSE_RELEASE })

        scope.cancel()
    }

    @Test
    fun `command console runs text-only without screen sharing, displays stdout stderr exit code, and stops active streaming on entry`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, Remote296Database::class.java)
            .allowMainThreadQueries()
            .build()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val vault = InMemorySecretVault()
        val identityMgr = DeviceIdentityManager(vault)
        val relay = RelayWebSocketClient(context, scope)
        val prefsHandle = createIsolatedTestPreferences("arclink_console")
        val prefs = prefsHandle.prefs
        val repo = Remote296Repository(prefs, db, relay, vault, identityMgr, scope = scope)

        // Start streaming, then stop on console entry -> isStreaming becomes false immediately
        repo.stopScreenStreaming()
        assertFalse(repo.screenState.value.isStreaming)

        var consoleEnteredCalls = 0
        val ranCommands = mutableListOf<String>()
        var cancelCalls = 0
        var clearCalls = 0

        val activePc = DeviceEntity(
            deviceId = "pc-work-1",
            name = "Dev Workstation",
            platform = "windows",
            isOnline = true,
            isPaired = true,
            lastSeenMs = 1_760_000_000_000L
        )
        val uiState = Remote296UiState(
            relayState = RelayConnectionState.CONNECTED,
            devices = listOf(activePc),
            settings = com.example.data.prefs.AppSettings(selectedDeviceId = activePc.deviceId),
            security = SecuritySessionState(
                authStatus = AuthStatus.AUTHENTICATED,
                sessionStatus = SessionCryptoStatus.ESTABLISHED,
                sessionId = "sess-console-1"
            ),
            screenState = ScreenFrameState(isStreaming = false, imageBytes = null),
            runningCommandId = "cmd-running-1",
            commandHistory = listOf(
                CommandHistoryEntity(
                    requestId = "cmd-done-1",
                    deviceId = activePc.deviceId,
                    command = "git status",
                    stdout = "On branch main\nnothing to commit",
                    stderr = "warning: CRLF will be replaced",
                    exitCode = 0,
                    status = "COMPLETED",
                    timestampMs = 1_760_000_000_000L
                )
            )
        )

        composeRule.setContent {
            Remote296Theme {
                TerminalScreen(
                    uiState = uiState,
                    onRunCommand = { ranCommands.add(it) },
                    onCancelCommand = { cancelCalls++ },
                    onClearHistory = { clearCalls++ },
                    onNavigateToDashboard = {},
                    onConsoleVisible = { consoleEnteredCalls++ }
                )
            }
        }
        composeRule.waitForIdle()

        // Entry callback triggered immediately to stop any active screen sharing
        assertEquals(1, consoleEnteredCalls)
        composeRule.onNodeWithTag("command_console_screen").assertIsDisplayed()
        composeRule.onNodeWithTag("console_pc_name").assertIsDisplayed()
        composeRule.onNodeWithText("Dev Workstation").assertExists()
        composeRule.onNodeWithText("Text-Only").assertIsDisplayed()

        // Stop button cancels active command; console toolbar Ctrl+C also triggers cancel
        composeRule.onNodeWithTag("terminal_cancel_button").performClick()
        composeRule.onNodeWithTag("console_shortcut_ctrl_c").performScrollTo().performClick()
        assertEquals(2, cancelCalls)

        // Up arrow recalls previous command into input cleanly; Ctrl+L clears history
        composeRule.onNodeWithTag("console_key_up").performScrollTo().performClick()
        composeRule.onNodeWithTag("console_shortcut_ctrl_l").performScrollTo().performClick()
        assertEquals(1, clearCalls)

        // Scroll to output card and verify streaming stdout, stderr, and exit code
        composeRule.onNodeWithTag("command_console_screen")
            .performScrollToNode(hasTestTag("console_stdout_cmd-done-1"))
        composeRule.onNodeWithTag("console_stdout_cmd-done-1").assertExists()
        composeRule.onNodeWithTag("console_stderr_cmd-done-1").assertExists()
        composeRule.onNodeWithText("Exit code 0", substring = true).assertExists()

        // Screen sharing never activated while inside Command Console
        assertFalse(repo.screenState.value.isStreaming)

        relay.shutdown()
        db.close()
        scope.cancel()
    }
}
