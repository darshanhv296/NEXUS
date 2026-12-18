package com.example

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import com.example.data.AuthStatus
import com.example.data.ComputerConnectionProgress
import com.example.data.RemoteRegisteredApp
import com.example.data.RemoteWindowInfo
import com.example.data.SecuritySessionState
import com.example.data.SessionCryptoStatus
import com.example.data.db.DeviceEntity
import com.example.network.RelayConnectionState
import com.example.protocol.ProtocolConfig
import com.example.ui.components.PasswordConnectDialog
import com.example.ui.screens.ApplicationsScreen
import com.example.ui.screens.DevicesScreen
import com.example.ui.screens.RemoteControlScreen
import com.example.ui.theme.Remote296Theme
import com.example.viewmodel.Remote296UiState
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class Remote296UiRedesignRobolectricTest {

    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun `devices screen shows Connect ONLY for eligible paired online non-busy PCs`() {
        val eligiblePc = DeviceEntity(
            deviceId = "pc-eligible",
            name = "Workstation-Ready",
            platform = "windows",
            isOnline = true,
            isPaired = true,
            remoteEnabled = true,
            isBusy = false,
            availabilityStatus = ProtocolConfig.DeviceAvailability.AVAILABLE,
            lastSeenMs = 1_760_000_000_000L
        )
        val busyPc = DeviceEntity(
            deviceId = "pc-busy",
            name = "Workstation-Busy",
            platform = "windows",
            isOnline = true,
            isPaired = true,
            remoteEnabled = true,
            isBusy = true,
            availabilityStatus = ProtocolConfig.DeviceAvailability.BUSY,
            lastSeenMs = 1_760_000_000_000L
        )
        val offlinePc = DeviceEntity(
            deviceId = "pc-offline",
            name = "Workstation-Offline",
            platform = "windows",
            isOnline = false,
            isPaired = true,
            remoteEnabled = false,
            isBusy = false,
            availabilityStatus = ProtocolConfig.DeviceAvailability.OFFLINE,
            lastSeenMs = 1_760_000_000_000L
        )
        val remoteOffPc = DeviceEntity(
            deviceId = "pc-remote-off",
            name = "Workstation-RemoteOff",
            platform = "windows",
            isOnline = true,
            isPaired = true,
            remoteEnabled = false,
            isBusy = false,
            availabilityStatus = ProtocolConfig.DeviceAvailability.REMOTE_DISABLED,
            lastSeenMs = 1_760_000_000_000L
        )

        var requestedConnectId: String? = null
        val uiState = Remote296UiState(
            relayState = RelayConnectionState.CONNECTED,
            devices = listOf(eligiblePc, busyPc, offlinePc, remoteOffPc)
        )

        composeRule.setContent {
            Remote296Theme {
                DevicesScreen(
                    uiState = uiState,
                    onConnectService = {},
                    onRefreshDevices = {},
                    onRequestConnectDevice = { requestedConnectId = it.deviceId },
                    onDisconnectComputer = {},
                    onOpenDesktop = {},
                    onPairDevice = {},
                    onRemovePairing = {},
                    onOpenCredentialsSetup = {}
                )
            }
        }
        composeRule.waitForIdle()

        // Eligible PC has Connect button; busy, offline, and remote-disabled PCs do NOT
        composeRule.onNodeWithTag("device_connect_pc-eligible").assertIsDisplayed().assertIsEnabled()
        composeRule.onNodeWithTag("device_connect_pc-busy").assertDoesNotExist()
        composeRule.onNodeWithTag("device_connect_pc-offline").assertDoesNotExist()
        composeRule.onNodeWithTag("device_connect_pc-remote-off").assertDoesNotExist()

        composeRule.onNodeWithTag("device_connect_pc-eligible").performClick()
        assertEquals("pc-eligible", requestedConnectId)
    }

    @Test
    fun `password connect dialog validates input, displays error, submits password, and cancels cleanly`() {
        var submittedPassword: String? = null
        var cancelCalls = 0

        composeRule.setContent {
            Remote296Theme {
                PasswordConnectDialog(
                    pcName = "DESKTOP-MAIN",
                    progress = ComputerConnectionProgress(
                        isConnecting = false,
                        errorMessage = "Incorrect PC password."
                    ),
                    isCooldownActive = false,
                    cooldownRemainingFormatted = "0:00",
                    onConnect = { submittedPassword = it },
                    onCancel = { cancelCalls++ }
                )
            }
        }
        composeRule.waitForIdle()

        composeRule.onNodeWithTag("password_dialog_pc_name").assertIsDisplayed()
        composeRule.onNodeWithTag("password_dialog_error").assertIsDisplayed()
        composeRule.onNodeWithTag("password_dialog_connect_button").assertIsNotEnabled()

        composeRule.onNodeWithTag("password_dialog_input").performTextInput("MySecret99!")
        composeRule.onNodeWithTag("password_dialog_connect_button").assertIsEnabled().performClick()
        assertEquals("MySecret99!", submittedPassword)

        composeRule.onNodeWithTag("password_dialog_cancel_button").performClick()
        assertEquals(1, cancelCalls)
    }

    @Test
    fun `applications screen renders real PC agent windows and routes focus and launch actions`() {
        val activePc = DeviceEntity(
            deviceId = "pc-1",
            name = "Studio-PC",
            platform = "windows",
            isOnline = true,
            isPaired = true,
            lastSeenMs = 1_760_000_000_000L
        )
        val win = RemoteWindowInfo(
            id = "1048576",
            hwnd = 1048576L,
            title = "Visual Studio Code",
            processName = "Code.exe",
            pid = 4242,
            isActive = true
        )
        var focusedWindow: RemoteWindowInfo? = null
        var launchedApp: String? = null

        val uiState = Remote296UiState(
            relayState = RelayConnectionState.CONNECTED,
            devices = listOf(activePc),
            settings = com.example.data.prefs.AppSettings(selectedDeviceId = activePc.deviceId),
            security = SecuritySessionState(
                authStatus = AuthStatus.AUTHENTICATED,
                sessionStatus = SessionCryptoStatus.ESTABLISHED,
                sessionId = "sess_apps_1"
            ),
            registeredApps = listOf(
                RemoteRegisteredApp(appId = "notepad", name = "Notepad", isAvailable = true)
            ),
            remoteWindows = listOf(win)
        )

        composeRule.setContent {
            Remote296Theme {
                ApplicationsScreen(
                    uiState = uiState,
                    onRefreshWindows = {},
                    onFocusWindow = { focusedWindow = it },
                    onCloseWindow = {},
                    onLaunchApp = { launchedApp = it },
                    onNavigateToDevices = {}
                )
            }
        }
        composeRule.waitForIdle()

        // Manual app_id input has been removed in NEXUS automatic applications UI
        composeRule.onNodeWithTag("apps_launch_input").assertDoesNotExist()

        composeRule.onNodeWithTag("applications_screen")
            .performScrollToNode(hasTestTag("registered_app_launch_notepad"))
        composeRule.onNodeWithTag("registered_app_launch_notepad").performClick()
        assertEquals("notepad", launchedApp)

        composeRule.onNodeWithTag("applications_screen")
            .performScrollToNode(hasTestTag("app_focus_1048576"))
        composeRule.onNodeWithText("Visual Studio Code").assertIsDisplayed()
        composeRule.onNodeWithTag("app_focus_1048576").performClick()
        assertEquals(1048576L, focusedWindow?.hwnd)
    }

    @Test
    fun `remote desktop toggles touchpad overlay and floating keyboard overlay while keeping preview visible`() {
        val activePc = DeviceEntity(
            deviceId = "pc-1",
            name = "Studio-PC",
            platform = "windows",
            isOnline = true,
            isPaired = true,
            lastSeenMs = 1_760_000_000_000L
        )
        var sentText: String? = null
        var clickedButton: String? = null

        val uiState = Remote296UiState(
            relayState = RelayConnectionState.CONNECTED,
            devices = listOf(activePc),
            settings = com.example.data.prefs.AppSettings(selectedDeviceId = activePc.deviceId),
            security = SecuritySessionState(
                authStatus = AuthStatus.AUTHENTICATED,
                sessionStatus = SessionCryptoStatus.ESTABLISHED,
                sessionId = "sess_desk_1"
            )
        )

        composeRule.setContent {
            Remote296Theme {
                RemoteControlScreen(
                    uiState = uiState,
                    onDesktopVisible = {},
                    onDesktopHidden = {},
                    onMouseMove = { _, _ -> },
                    onAbsoluteMove = { _, _, _ -> },
                    onMouseClick = { btn, _ -> clickedButton = btn },
                    onClickAt = { _, _, _, _ -> },
                    onMouseScroll = { _, _ -> },
                    onMouseButtonDown = { _, _ -> },
                    onMouseButtonDownAt = { _, _, _, _ -> },
                    onToggleModifier = {},
                    onReleaseAllInputs = {},
                    onKeyPress = {},
                    onTextInput = { sentText = it },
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
        composeRule.waitForIdle()

        // Screen preview viewport visible
        composeRule.onNodeWithTag("desktop_preview_viewport").assertIsDisplayed()

        // Open Touchpad overlay and click Left
        composeRule.onNodeWithTag("desktop_toggle_touchpad_button").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("desktop_touchpad_overlay").assertIsDisplayed()
        composeRule.onNodeWithTag("mouse_left_click_button").performClick()
        assertEquals("left", clickedButton)

        // Switch to Floating Keyboard overlay, enter text, and send
        composeRule.onNodeWithTag("desktop_toggle_keyboard_button").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("desktop_floating_keyboard").assertIsDisplayed()
        composeRule.onNodeWithTag("desktop_preview_viewport").assertIsDisplayed()
        composeRule.onNodeWithTag("remote_text_input").performTextInput("hello pc")
        composeRule.onNodeWithTag("remote_send_text_button").performClick()
        assertEquals("hello pc", sentText)
    }
}
