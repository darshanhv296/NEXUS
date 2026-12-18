package com.example.ui.navigation

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.exclude
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.ExperimentalMaterial3Api
import com.example.ui.theme.NexusIcons
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Snackbar
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import android.app.Activity
import android.content.ContextWrapper
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.view.WindowCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.example.R
import com.example.data.db.DeviceEntity
import com.example.data.prefs.AppThemeStyle
import com.example.network.RelayConnectionState
import com.example.ui.components.BadgeTone
import com.example.ui.components.BrandSymbolBadge
import com.example.ui.components.PasswordConnectDialog
import com.example.ui.components.StatusPill
import com.example.ui.screens.ActivityScreen
import com.example.ui.screens.AppOutputViewerScreen
import com.example.ui.screens.ApplicationsScreen
import com.example.ui.screens.DashboardScreen
import com.example.ui.screens.DevicesScreen
import com.example.ui.screens.LandscapeDesktopScreen
import com.example.ui.screens.LiveAppScreen
import com.example.ui.screens.RemoteControlScreen
import com.example.ui.screens.SettingsScreen
import com.example.ui.screens.SettingsSection
import com.example.ui.screens.TerminalScreen
import com.example.ui.screens.matchAllWindowsForApp
import com.example.ui.theme.Remote296Theme
import com.example.viewmodel.Remote296ViewModel

const val ROUTE_HOME = "home"
const val ROUTE_DEVICES = "devices"
const val ROUTE_REMOTE_DESKTOP = "remote_desktop"
const val ROUTE_APPLICATIONS = "applications"
const val ROUTE_SETTINGS = "settings"

// Secondary contextual destinations
const val ROUTE_TERMINAL = "terminal"
const val ROUTE_ACTIVITY = "activity"
const val ROUTE_LANDSCAPE_DESKTOP = "landscape_desktop"
const val ROUTE_LIVE_DESKTOP = ROUTE_LANDSCAPE_DESKTOP
const val ROUTE_APP_OUTPUT = "app_output"
const val ROUTE_LIVE_APP = "live_app"

enum class PrimaryDestination(
    val route: String,
    val labelRes: Int,
    val icon: ImageVector,
    val testTag: String
) {
    HOME(ROUTE_HOME, R.string.nav_home, Icons.Default.Home, "nav_home"),
    DEVICES(ROUTE_DEVICES, R.string.nav_devices, NexusIcons.Devices, "nav_devices"),
    DESKTOP(ROUTE_REMOTE_DESKTOP, R.string.nav_remote, NexusIcons.DesktopWindows, "nav_remote_desktop"),
    APPLICATIONS(ROUTE_APPLICATIONS, R.string.nav_applications, NexusIcons.Apps, "nav_applications"),
    SETTINGS(ROUTE_SETTINGS, R.string.nav_settings, Icons.Default.Settings, "nav_settings")
}

private tailrec fun android.content.Context.findActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findActivity()
    else -> null
}

@Composable
fun Remote296Root(viewModel: Remote296ViewModel) {
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    val themeStyle = uiState.settings.themeStyle
    val view = LocalView.current

    if (!view.isInEditMode) {
        SideEffect {
            val window = view.context.findActivity()?.window ?: return@SideEffect
            val isLight = themeStyle == AppThemeStyle.LIGHT_GRAPHITE
            val controller = WindowCompat.getInsetsController(window, view)
            controller.isAppearanceLightStatusBars = isLight
            controller.isAppearanceLightNavigationBars = isLight
        }
    }

    Remote296Theme(themeStyle = themeStyle) {
        Remote296AppScaffold(viewModel = viewModel)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun Remote296AppScaffold(viewModel: Remote296ViewModel) {
    val navController = rememberNavController()
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    val isTestingRelay by viewModel.isTestingRelay.collectAsStateWithLifecycle()
    val relayTestResult by viewModel.relayTestResult.collectAsStateWithLifecycle()

    val snackbarHostState = remember { SnackbarHostState() }
    var settingsSectionRequest by remember { mutableStateOf<Pair<SettingsSection, Int>?>(null) }
    var settingsRequestSeq by remember { mutableIntStateOf(0) }
    var pendingPasswordDevice by remember { mutableStateOf<DeviceEntity?>(null) }

    val backStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = backStackEntry?.destination?.route ?: ROUTE_HOME

    val isFullScreenLandscape = currentRoute == ROUTE_LANDSCAPE_DESKTOP || currentRoute == ROUTE_LIVE_APP
    val isPrimaryRoute = PrimaryDestination.entries.any { it.route == currentRoute }
    val showTopBar = !isFullScreenLandscape && currentRoute != ROUTE_REMOTE_DESKTOP

    // Automatically close password dialog once the encrypted PC session is established
    LaunchedEffect(uiState.isSessionActive) {
        if (uiState.isSessionActive) {
            pendingPasswordDevice = null
        }
    }

    LaunchedEffect(uiState.feedback) {
        val fb = uiState.feedback ?: return@LaunchedEffect
        snackbarHostState.showSnackbar(fb.message)
        viewModel.clearFeedback()
    }

    fun navigatePrimary(route: String) {
        navController.navigate(route) {
            popUpTo(navController.graph.findStartDestination().id) {
                saveState = true
            }
            launchSingleTop = true
            restoreState = true
        }
    }

    fun openSettingsSection(section: SettingsSection) {
        settingsRequestSeq += 1
        settingsSectionRequest = section to settingsRequestSeq
        navigatePrimary(ROUTE_SETTINGS)
    }

    fun requestPasswordConnect(device: DeviceEntity) {
        viewModel.selectComputer(device.deviceId)
        pendingPasswordDevice = device
    }

    // Centralized Modal Password Dialog (Phase 3)
    pendingPasswordDevice?.let { targetDevice ->
        PasswordConnectDialog(
            pcName = targetDevice.name,
            progress = uiState.computerProgress,
            isCooldownActive = uiState.isCooldownActive,
            cooldownRemainingFormatted = uiState.cooldownRemainingFormatted,
            onConnect = { password ->
                viewModel.connectToComputer(targetDevice.deviceId, password.toCharArray())
            },
            onCancel = {
                viewModel.cancelComputerConnection()
                pendingPasswordDevice = null
            }
        )
    }

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val useNavRail = maxWidth >= 720.dp

        Scaffold(
            contentWindowInsets = when {
                isFullScreenLandscape -> WindowInsets(0, 0, 0, 0)
                currentRoute == ROUTE_TERMINAL -> WindowInsets.safeDrawing.exclude(WindowInsets.ime)
                else -> WindowInsets.safeDrawing
            },
            containerColor = MaterialTheme.colorScheme.background,
            topBar = {
                if (showTopBar) {
                    TopAppBar(
                        colors = TopAppBarDefaults.topAppBarColors(
                            containerColor = MaterialTheme.colorScheme.surface,
                            titleContentColor = MaterialTheme.colorScheme.onSurface
                        ),
                        navigationIcon = {
                            if (!isPrimaryRoute) {
                                IconButton(
                                    onClick = { navController.popBackStack() },
                                    modifier = Modifier.testTag("top_back_button")
                                ) {
                                    Icon(
                                        imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                                        contentDescription = "Navigate back"
                                    )
                                }
                            }
                        },
                        title = {
                            val titleText = when (currentRoute) {
                                ROUTE_HOME -> stringResource(id = R.string.brand_wordmark)
                                ROUTE_DEVICES -> stringResource(id = R.string.nav_devices)
                                ROUTE_APPLICATIONS -> stringResource(id = R.string.nav_applications)
                                ROUTE_APP_OUTPUT -> stringResource(id = R.string.nav_app_output)
                                ROUTE_SETTINGS -> stringResource(id = R.string.nav_settings)
                                ROUTE_TERMINAL -> stringResource(id = R.string.nav_terminal)
                                ROUTE_ACTIVITY -> stringResource(id = R.string.nav_activity)
                                else -> stringResource(id = R.string.brand_wordmark)
                            }
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                if (currentRoute == ROUTE_HOME) {
                                    BrandSymbolBadge(symbol = stringResource(id = R.string.brand_symbol))
                                }
                                Text(
                                    text = titleText,
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.Bold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        },
                        actions = {
                            val pillLabel = when {
                                uiState.isSessionActive -> uiState.selectedDevice?.name ?: "Connected"
                                uiState.isServiceOnline -> "Online"
                                uiState.relayState == RelayConnectionState.RECONNECTING -> "Reconnecting"
                                uiState.relayState == RelayConnectionState.CONNECTING -> "Connecting"
                                else -> "Offline"
                            }
                            val pillTone = when {
                                uiState.isSessionActive -> BadgeTone.SUCCESS
                                uiState.isServiceOnline -> BadgeTone.INFO
                                uiState.relayState == RelayConnectionState.CONNECTING ||
                                    uiState.relayState == RelayConnectionState.RECONNECTING -> BadgeTone.WARNING
                                else -> BadgeTone.NEUTRAL
                            }
                            StatusPill(label = pillLabel, tone = pillTone)
                            Spacer(modifier = Modifier.width(4.dp))
                            if (currentRoute != ROUTE_TERMINAL) {
                                IconButton(
                                    onClick = { navController.navigate(ROUTE_TERMINAL) { launchSingleTop = true } },
                                    modifier = Modifier.testTag("top_terminal_button")
                                ) {
                                    Icon(
                                        NexusIcons.Terminal,
                                        contentDescription = "Open Terminal",
                                        tint = if (uiState.isSessionActive) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                                        modifier = Modifier.size(20.dp)
                                    )
                                }
                            }
                            if (currentRoute != ROUTE_ACTIVITY) {
                                IconButton(
                                    onClick = { navController.navigate(ROUTE_ACTIVITY) { launchSingleTop = true } },
                                    modifier = Modifier.testTag("top_activity_button")
                                ) {
                                    Icon(
                                        NexusIcons.History,
                                        contentDescription = "Open Diagnostics",
                                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                        modifier = Modifier.size(20.dp)
                                    )
                                }
                            }
                        }
                    )
                }
            },
            bottomBar = {
                if (!useNavRail && !isFullScreenLandscape && isPrimaryRoute) {
                    NavigationBar(
                        containerColor = MaterialTheme.colorScheme.surface,
                        tonalElevation = 0.dp
                    ) {
                        PrimaryDestination.entries.forEach { dest ->
                            val selected = currentRoute == dest.route
                            NavigationBarItem(
                                selected = selected,
                                onClick = { navigatePrimary(dest.route) },
                                icon = {
                                    Icon(
                                        imageVector = dest.icon,
                                        contentDescription = stringResource(id = dest.labelRes)
                                    )
                                },
                                label = {
                                    Text(
                                        text = stringResource(id = dest.labelRes),
                                        style = MaterialTheme.typography.labelSmall,
                                        maxLines = 1
                                    )
                                },
                                colors = NavigationBarItemDefaults.colors(
                                    selectedIconColor = MaterialTheme.colorScheme.onPrimaryContainer,
                                    selectedTextColor = MaterialTheme.colorScheme.primary,
                                    indicatorColor = MaterialTheme.colorScheme.primaryContainer,
                                    unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                    unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant
                                ),
                                modifier = Modifier.testTag(dest.testTag)
                            )
                        }
                    }
                }
            },
            snackbarHost = {
                SnackbarHost(snackbarHostState) { data ->
                    val isErr = uiState.feedback?.isError == true
                    Snackbar(
                        snackbarData = data,
                        containerColor = if (isErr) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.surfaceContainerHigh,
                        contentColor = if (isErr) MaterialTheme.colorScheme.onErrorContainer else MaterialTheme.colorScheme.onSurface
                    )
                }
            }
        ) { innerPadding ->
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
                    .consumeWindowInsets(innerPadding)
            ) {
                if (useNavRail && !isFullScreenLandscape) {
                    NavigationRail(containerColor = MaterialTheme.colorScheme.surface) {
                        PrimaryDestination.entries.forEach { dest ->
                            val selected = currentRoute == dest.route
                            NavigationRailItem(
                                selected = selected,
                                onClick = { navigatePrimary(dest.route) },
                                icon = {
                                    Icon(
                                        imageVector = dest.icon,
                                        contentDescription = stringResource(id = dest.labelRes)
                                    )
                                },
                                label = { Text(stringResource(id = dest.labelRes)) },
                                colors = NavigationRailItemDefaults.colors(
                                    selectedIconColor = MaterialTheme.colorScheme.onPrimaryContainer,
                                    selectedTextColor = MaterialTheme.colorScheme.primary,
                                    indicatorColor = MaterialTheme.colorScheme.primaryContainer,
                                    unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                    unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant
                                ),
                                modifier = Modifier.testTag(dest.testTag)
                            )
                        }
                    }
                }

                Box(modifier = Modifier.weight(1f).fillMaxSize()) {
                    NavHost(
                        navController = navController,
                        startDestination = ROUTE_HOME
                    ) {
                        composable(ROUTE_HOME) {
                            DashboardScreen(
                                uiState = uiState,
                                onConnectService = viewModel::connectRelay,
                                onDisconnectService = { viewModel.disconnectRelay(emergency = false) },
                                onDisconnectComputer = viewModel::disconnectComputer,
                                onRequestConnectDevice = ::requestPasswordConnect,
                                onRefreshDevices = viewModel::refreshDevices,
                                onOpenDevices = { navigatePrimary(ROUTE_DEVICES) },
                                onOpenDesktop = { navigatePrimary(ROUTE_REMOTE_DESKTOP) },
                                onOpenApplications = { navigatePrimary(ROUTE_APPLICATIONS) },
                                onOpenTerminal = { navController.navigate(ROUTE_TERMINAL) { launchSingleTop = true } },
                                onOpenActivity = { navController.navigate(ROUTE_ACTIVITY) { launchSingleTop = true } },
                                onOpenCredentialsSetup = { openSettingsSection(SettingsSection.SECURE_ACCESS) },
                                onRecoverRevokedIdentity = viewModel::recoverRevokedIdentity
                            )
                        }

                        composable(ROUTE_DEVICES) {
                            DevicesScreen(
                                uiState = uiState,
                                onConnectService = viewModel::connectRelay,
                                onRefreshDevices = viewModel::refreshDevices,
                                onRequestConnectDevice = ::requestPasswordConnect,
                                onDisconnectComputer = viewModel::disconnectComputer,
                                onOpenDesktop = { navigatePrimary(ROUTE_REMOTE_DESKTOP) },
                                onPairDevice = { device -> viewModel.pairDevice(device.deviceId) },
                                onRemovePairing = viewModel::removePairing,
                                onOpenCredentialsSetup = { openSettingsSection(SettingsSection.SECURE_ACCESS) }
                            )
                        }

                        composable(ROUTE_REMOTE_DESKTOP) {
                            RemoteControlScreen(
                                uiState = uiState,
                                onDesktopVisible = { viewModel.onDesktopViewerVisible("portrait_desktop") },
                                onDesktopHidden = { viewModel.onDesktopViewerHidden("portrait_desktop") },
                                onMouseMove = viewModel::enqueueRelativeMouseMove,
                                onAbsoluteMove = viewModel::enqueueAbsoluteMouseMove,
                                onMouseClick = { btn, dbl -> viewModel.sendMouseClick(btn, dbl) },
                                onClickAt = { btn, dbl, x, y -> viewModel.sendMouseClick(btn, dbl, x, y) },
                                onMouseScroll = viewModel::sendTouchpadScroll,
                                onMouseButtonDown = { btn, down -> viewModel.setMouseButtonDown(btn, down) },
                                onMouseButtonDownAt = { btn, down, x, y -> viewModel.setMouseButtonDown(btn, down, x, y) },
                                onToggleModifier = viewModel::toggleModifier,
                                onReleaseAllInputs = viewModel::releaseAllHeldInputs,
                                onKeyPress = viewModel::sendKeyPress,
                                onTextInput = viewModel::sendTextInput,
                                onShortcut = viewModel::sendShortcut,
                                onSelectMonitor = viewModel::selectMonitor,
                                onSystemPowerAction = viewModel::sendSystemPowerAction,
                                onRequestScreenRefresh = viewModel::requestScreenRefresh,
                                onLaunchLandscapeDesktop = {
                                    navController.navigate(ROUTE_LANDSCAPE_DESKTOP) { launchSingleTop = true }
                                },
                                onDisconnectComputer = viewModel::disconnectComputer,
                                onOpenApplications = { navigatePrimary(ROUTE_APPLICATIONS) },
                                onOpenTerminal = { navController.navigate(ROUTE_TERMINAL) { launchSingleTop = true } },
                                onNavigateToDevices = { navigatePrimary(ROUTE_DEVICES) },
                                onSetScreenshotQuality = viewModel::setScreenshotQuality,
                                renderedFrameFlow = viewModel.renderedDesktopFrame,
                                frameMetricsFlow = viewModel.frameMetrics,
                                videoStateFlow = viewModel.desktopVideoState,
                                onAttachVideoSurface = { surface ->
                                    viewModel.attachDesktopVideoSurface("portrait_desktop", surface)
                                },
                                onDetachVideoSurface = {
                                    viewModel.detachDesktopVideoSurface("portrait_desktop")
                                }
                            )
                        }

                        composable(ROUTE_LANDSCAPE_DESKTOP) {
                            LandscapeDesktopScreen(
                                uiState = uiState,
                                onDesktopVisible = { viewModel.onDesktopViewerVisible("landscape_desktop") },
                                onDesktopHidden = { viewModel.onDesktopViewerHidden("landscape_desktop") },
                                onAbsoluteMove = viewModel::enqueueAbsoluteMouseMove,
                                onClickAt = { btn, dbl, x, y -> viewModel.sendMouseClick(btn, dbl, x, y) },
                                onMouseButtonDown = { btn, down, x, y -> viewModel.setMouseButtonDown(btn, down, x, y) },
                                onScroll = viewModel::sendTouchpadScroll,
                                onScrollNotches = viewModel::sendScrollNotches,
                                onToggleModifier = viewModel::toggleModifier,
                                onReleaseAllInputs = viewModel::releaseAllHeldInputs,
                                onKeyPress = viewModel::sendKeyPress,
                                onTextInput = viewModel::sendTextInput,
                                onShortcut = viewModel::sendShortcut,
                                onSelectMonitor = viewModel::selectMonitor,
                                onRequestRefresh = { viewModel.requestScreenRefresh(false) },
                                onEmergencyDisconnect = viewModel::disconnectComputer,
                                onExitDesktop = { navController.popBackStack() },
                                onSetScreenshotQuality = viewModel::setScreenshotQuality,
                                renderedFrameFlow = viewModel.renderedDesktopFrame,
                                frameMetricsFlow = viewModel.frameMetrics,
                                videoStateFlow = viewModel.desktopVideoState,
                                onAttachVideoSurface = { surface ->
                                    viewModel.attachDesktopVideoSurface("landscape_desktop", surface)
                                },
                                onDetachVideoSurface = {
                                    viewModel.detachDesktopVideoSurface("landscape_desktop")
                                }
                            )
                        }

                        composable(ROUTE_APPLICATIONS) {
                            ApplicationsScreen(
                                uiState = uiState,
                                onRefreshWindows = { viewModel.refreshRemoteWindows(forceRefresh = false, debounceRecent = true) },
                                onManualRefresh = { viewModel.refreshRemoteWindows(forceRefresh = true, debounceRecent = false) },
                                onVisibleAppsChanged = viewModel::requestVisibleAppIcons,
                                onScreenHidden = viewModel::cancelAppIconPrefetch,
                                onFocusWindow = { win ->
                                    viewModel.openAppOutput(app = null, window = win)
                                    navController.navigate(ROUTE_APP_OUTPUT) { launchSingleTop = true }
                                },
                                onCloseWindow = viewModel::closeRemoteWindow,
                                onLaunchApp = { appId ->
                                    viewModel.launchRemoteApp(appId, openInViewer = true)
                                    navController.navigate(ROUTE_APP_OUTPUT) { launchSingleTop = true }
                                },
                                onOpenAppOutput = { app, win ->
                                    viewModel.openAppOutput(app = app, window = win)
                                    navController.navigate(ROUTE_APP_OUTPUT) { launchSingleTop = true }
                                },
                                onOpenWindowOutput = { win ->
                                    viewModel.openAppOutput(app = null, window = win)
                                    navController.navigate(ROUTE_APP_OUTPUT) { launchSingleTop = true }
                                },
                                onNavigateToDevices = { navigatePrimary(ROUTE_DEVICES) }
                            )
                        }

                        composable(ROUTE_APP_OUTPUT) {
                            val currentOut = uiState.appOutputState
                            val matchedApp = currentOut?.appId?.let { id ->
                                uiState.registeredApps.firstOrNull { it.appId.equals(id, ignoreCase = true) }
                            }
                            val matchingWindows = if (matchedApp != null) {
                                matchAllWindowsForApp(matchedApp, uiState.remoteWindows)
                            } else {
                                emptyList()
                            }
                            AppOutputViewerScreen(
                                outputState = currentOut,
                                isSessionActive = uiState.isSessionActive,
                                onRefreshScreenshot = viewModel::refreshAppScreenshot,
                                onCancelTask = viewModel::cancelAppOutputTask,
                                onCloseViewer = viewModel::onAppOutputViewerClosed,
                                renderedFrameFlow = viewModel.renderedWindowFrame,
                                windowMetricsFlow = viewModel.windowFrameMetrics,
                                matchingWindows = matchingWindows,
                                onSwitchWindow = { win ->
                                    viewModel.openAppOutput(app = matchedApp, window = win)
                                },
                                onOpenLiveApp = {
                                    viewModel.enterLiveAppMode()
                                    navController.navigate(ROUTE_LIVE_APP) { launchSingleTop = true }
                                },
                                onTouchWindow = { hwnd, appId, mapping, doubleClick ->
                                    viewModel.sendAppWindowTouchClick(hwnd, appId, mapping, doubleClick = doubleClick)
                                },
                                onBackToApps = { navController.popBackStack() },
                                onRelaunchApp = { appId ->
                                    viewModel.launchRemoteApp(
                                        appIdentifier = appId,
                                        openInViewer = true,
                                        reuseExisting = false
                                    )
                                },
                                videoStateFlow = viewModel.windowVideoState,
                                onAttachVideoSurface = { surface ->
                                    viewModel.attachWindowVideoSurface("app_output", surface)
                                },
                                onDetachVideoSurface = {
                                    viewModel.detachWindowVideoSurface("app_output")
                                }
                            )
                        }

                        composable(ROUTE_LIVE_APP) {
                            LiveAppScreen(
                                outputState = uiState.appOutputState,
                                isSessionActive = uiState.isSessionActive,
                                renderedFrameFlow = viewModel.renderedWindowFrame,
                                windowMetricsFlow = viewModel.windowFrameMetrics,
                                onEnterLiveApp = viewModel::enterLiveAppMode,
                                onExitLiveApp = { stopStream ->
                                    viewModel.exitLiveAppMode(stopStream = stopStream)
                                    if (navController.currentBackStackEntry?.destination?.route == ROUTE_LIVE_APP) {
                                        navController.popBackStack()
                                    }
                                },
                                onRefreshSnapshot = viewModel::refreshAppScreenshot,
                                onTouchWindow = { hwnd, appId, mapping, doubleClick, onResult ->
                                    viewModel.sendAppWindowTouchClick(hwnd, appId, mapping, doubleClick, onResult)
                                },
                                onSendWindowText = { hwnd, appId, text, onResult ->
                                    viewModel.sendAppWindowTextInput(hwnd, appId, text, onResult)
                                },
                                onSendWindowKeyPress = { hwnd, appId, key, hold, onResult ->
                                    viewModel.sendAppWindowKeyPress(hwnd, appId, key, hold, onResult)
                                },
                                onSendWindowKeyRelease = { hwnd, appId, key, onResult ->
                                    viewModel.sendAppWindowKeyRelease(hwnd, appId, key, onResult)
                                },
                                onSendWindowShortcut = { hwnd, appId, combo, onResult ->
                                    viewModel.sendAppWindowShortcut(hwnd, appId, combo, onResult)
                                },
                                onScrollWindow = { hwnd, appId, deltaY, deltaX, onResult ->
                                    viewModel.sendAppWindowScroll(hwnd, appId, deltaY, deltaX, onResult)
                                },
                                onClearInputError = viewModel::clearAppWindowInputError,
                                onBackToApps = {
                                    navController.popBackStack(ROUTE_APPLICATIONS, inclusive = false)
                                },
                                onRelaunchApp = { appId ->
                                    viewModel.launchRemoteApp(
                                        appIdentifier = appId,
                                        openInViewer = true,
                                        reuseExisting = false
                                    )
                                },
                                videoStateFlow = viewModel.windowVideoState,
                                onAttachVideoSurface = { surface ->
                                    viewModel.attachWindowVideoSurface("live_app", surface)
                                },
                                onDetachVideoSurface = {
                                    viewModel.detachWindowVideoSurface("live_app")
                                }
                            )
                        }

                        composable(ROUTE_TERMINAL) {
                            TerminalScreen(
                                uiState = uiState,
                                onRunCommand = { cmd -> viewModel.runCommand(cmd) },
                                onCancelCommand = viewModel::cancelCommand,
                                onClearHistory = viewModel::clearCommandHistory,
                                onNavigateToDashboard = { navigatePrimary(ROUTE_DEVICES) },
                                onConsoleVisible = viewModel::onConsoleVisible,
                                onSelectProject = viewModel::selectProject,
                                onRefreshCommandTypes = viewModel::refreshCommandTypes,
                                onListTasks = viewModel::listTasks,
                                onRequestTaskStatus = viewModel::requestTaskStatus,
                                onRequestTaskOutput = viewModel::requestTaskOutput,
                                onStartInteractiveTerminal = { shell -> viewModel.startInteractiveTerminal(shell) },
                                onSendInteractiveTerminalInput = { cmd -> viewModel.sendInteractiveTerminalInput(cmd) },
                                onCloseInteractiveTerminal = { viewModel.closeInteractiveTerminal() }
                            )
                        }

                        composable(ROUTE_ACTIVITY) {
                            ActivityScreen(
                                uiState = uiState,
                                onClearLogs = viewModel::clearActivityLogs
                            )
                        }

                        composable(ROUTE_SETTINGS) {
                            SettingsScreen(
                                uiState = uiState,
                                initialSection = SettingsSection.CONNECTION,
                                requestedSection = settingsSectionRequest?.first,
                                sectionRequestToken = settingsSectionRequest?.second ?: 0,
                                onConsumeSectionRequest = { settingsSectionRequest = null },
                                isTestingRelay = isTestingRelay,
                                relayTestResult = relayTestResult,
                                onConnectService = viewModel::connectRelay,
                                onDisconnectService = { viewModel.disconnectRelay(emergency = false) },
                                onTestRelayUrl = viewModel::testRelayConnection,
                                onSaveRelayUrl = viewModel::saveRelayUrl,
                                onImportCredentialsFile = viewModel::selectPasswordFile,
                                onReloadCredentials = viewModel::reloadPasswordFile,
                                onRemoveCredentials = viewModel::clearPasswordFile,
                                onRemovePairing = viewModel::removePairing,
                                onRotateIdentity = viewModel::rotateDeviceIdentity,
                                onClearActivityLogs = viewModel::clearActivityLogs,
                                onOpenDiagnostics = { navController.navigate(ROUTE_ACTIVITY) { launchSingleTop = true } },
                                onSetThemeStyle = viewModel::setThemeStyle,
                                onSetAutoReconnect = viewModel::setAutoReconnect,
                                onSetNotifications = viewModel::setNotificationsEnabled,
                                onSetDeviceName = viewModel::setDeviceDisplayName,
                                onSetMouseSensitivity = viewModel::setMouseSensitivity,
                                onSetMouseUpdateHz = viewModel::setMouseUpdateHz,
                                onSetDefaultZoom = viewModel::setDefaultDesktopZoom,
                                onSetTapToClick = viewModel::setTapToClick,
                                onSetNaturalScroll = viewModel::setNaturalScroll,
                                onSetKeyboardAutoShow = viewModel::setKeyboardAutoShow,
                                onSelectMonitor = viewModel::selectMonitor,
                                onSetScreenshotQuality = viewModel::setScreenshotQuality,
                                onSetAutoRefresh = viewModel::setAutoRefreshScreen,
                                onSetPreferDelta = viewModel::setPreferDeltaFrames,
                                onSetStreamTargetFps = viewModel::setStreamTargetFps,
                                onSetStreamResolution = viewModel::setStreamResolution,
                                onSetScreenOffBehavior = viewModel::setScreenOffBehavior,
                                onSetRemoteIdleTimeoutMinutes = viewModel::setRemoteIdleTimeoutMinutes,
                                onSetPcSessionIdleTimeoutMinutes = viewModel::setPcSessionIdleTimeoutMinutes,
                                onSetRotationPattern = viewModel::saveRotationPattern
                            )
                        }
                    }
                }
            }
        }
    }
}
