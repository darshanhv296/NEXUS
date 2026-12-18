package com.example

import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.test.core.app.ApplicationProvider
import com.example.protocol.ProtocolConfig
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class ExampleRobolectricTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    @Test
    fun `app preserves launcher name and NEXUS 296 workspace branding plus v2 protocol constants`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        assertEquals("NEXUS", context.getString(R.string.app_name))
        assertEquals("NEXUS 296", context.getString(R.string.brand_wordmark))
        assertEquals("Remote PC Control", context.getString(R.string.brand_subtitle))
        assertEquals("296", context.getString(R.string.brand_symbol))

        // Internal protocol identifiers and Render URL remain strictly aligned with REMOTE296 v2.0
        assertEquals("wss://arc-link-kwkq.onrender.com/ws", ProtocolConfig.DEFAULT_RELAY_URL)
        assertEquals("register_apk", ProtocolConfig.MessageType.REGISTER_APK)
        assertEquals("first_connection_pairing_request", ProtocolConfig.MessageType.FIRST_CONNECTION_PAIRING_REQUEST)
        assertEquals("encrypted_message", ProtocolConfig.MessageType.ENCRYPTED_MESSAGE)
    }

    @Test
    fun `home screen displays NEXUS 296 branding, Connect to Server button, hides password input, and locks workspace until connected`() {
        composeRule.waitForIdle()

        // NEXUS 296 branding & Connect to Server visible on Home
        composeRule.onNodeWithTag("dashboard_brand_title").assertIsDisplayed()
        composeRule.onAllNodesWithText("NEXUS 296").onFirst().assertIsDisplayed()
        composeRule.onNodeWithTag("dashboard_connect_service_button").assertIsDisplayed().assertIsEnabled()

        // Password input must NOT be permanently visible on the Home screen
        composeRule.onNodeWithTag("password_dialog_input").assertDoesNotExist()
        composeRule.onNodeWithTag("manual_password_input").assertDoesNotExist()

        // Workspace tiles remain locked until a PC session is established (Files removed in Phase 7)
        composeRule.onNodeWithTag("dashboard_screen")
            .performScrollToNode(hasTestTag("dashboard_open_console_button"))
        composeRule.onNodeWithTag("home_tile_desktop").assertIsNotEnabled()
        composeRule.onNodeWithTag("home_tile_applications").assertIsNotEnabled()
        composeRule.onNodeWithTag("dashboard_open_console_button").assertIsNotEnabled()
        composeRule.onNodeWithTag("dashboard_open_files_button").assertDoesNotExist()
    }

    @Test
    fun `all 5 primary bottom tabs and contextual Terminal and Diagnostics routes render cleanly without Files`() {
        composeRule.waitForIdle()

        // 1. Home
        composeRule.onNodeWithTag("nav_home").assertIsDisplayed()
        composeRule.onNodeWithTag("dashboard_screen").assertExists()

        // 2. Devices
        composeRule.onNodeWithTag("nav_devices").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("devices_screen").assertExists()
        composeRule.onNodeWithTag("devices_connect_server_button").assertIsDisplayed()

        // 3. Remote Desktop
        composeRule.onNodeWithTag("nav_remote_desktop").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("remote_desktop_screen").assertExists()
        composeRule.onNodeWithTag("desktop_preview_viewport").assertIsDisplayed()
        composeRule.onNodeWithTag("desktop_toggle_touchpad_button").assertIsNotEnabled()
        composeRule.onNodeWithTag("desktop_toggle_keyboard_button").assertIsNotEnabled()

        // 4. Applications
        composeRule.onNodeWithTag("nav_applications").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("applications_screen").assertExists()
        composeRule.onNodeWithTag("apps_refresh_button").assertIsNotEnabled()

        // 5. Settings (Server, Credentials pass.txt, Controls)
        composeRule.onNodeWithTag("nav_settings").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("settings_screen").assertExists()
        composeRule.onNodeWithTag("settings_screen")
            .performScrollToNode(hasTestTag("settings_advanced_connection_toggle"))
        composeRule.onNodeWithTag("settings_advanced_connection_toggle").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("settings_screen")
            .performScrollToNode(hasTestTag("settings_service_address_input"))
        composeRule.onNodeWithTag("settings_service_address_input").assertExists()

        composeRule.onNodeWithTag("settings_screen")
            .performScrollToNode(hasTestTag("settings_tab_secure_access"))
        composeRule.onNodeWithTag("settings_tab_secure_access").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("settings_import_credentials_button").assertExists()
        composeRule.onNodeWithTag("credentials_security_status_badge").assertExists()

        // Contextual Terminal and Diagnostics routes (Files UI removed in Phase 7)
        composeRule.onNodeWithTag("top_files_button").assertDoesNotExist()
        composeRule.onNodeWithTag("top_terminal_button").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("command_console_screen").assertExists()
        composeRule.onNodeWithTag("terminal_run_button").assertIsNotEnabled()

        composeRule.onNodeWithTag("top_activity_button").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("activity_screen").assertExists()
    }
}
