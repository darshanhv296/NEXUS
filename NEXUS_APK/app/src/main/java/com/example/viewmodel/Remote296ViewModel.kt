package com.example.viewmodel

import android.content.ContentResolver
import android.net.Uri
import android.view.Surface
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.example.control.DecodedDesktopFrame
import com.example.control.FramePipelineMetrics
import com.example.control.LiveVideoStreamState
import com.example.control.WindowTouchMapping
import com.example.crypto.DeviceIdentityInfo
import com.example.crypto.PasswordFileMatchStatus
import com.example.crypto.PasswordFileMetadata
import com.example.data.ActionFeedback
import com.example.data.AppOutputViewerState
import com.example.data.AuthCooldownState
import com.example.data.AuthStatus
import com.example.data.ComputerConnectionProgress
import com.example.data.InteractiveTerminalState
import com.example.data.LiveTerminalOutput
import com.example.data.RelayRegistrationStatus
import com.example.data.Remote296Repository
import com.example.data.RemoteFileMetadata
import com.example.data.RemoteRegisteredApp
import com.example.data.RemoteTaskSummary
import com.example.data.RemoteWindowInfo
import com.example.data.ScreenFrameState
import com.example.data.SecuritySessionState
import com.example.data.SessionCryptoStatus
import com.example.data.WindowInputResult
import com.example.data.db.ActivityLogEntity
import com.example.data.db.CommandHistoryEntity
import com.example.data.db.DeviceEntity
import com.example.data.db.FileTransferEntity
import com.example.data.prefs.AppSettings
import com.example.data.prefs.AppThemeStyle
import com.example.data.prefs.AuthenticationMode
import com.example.data.prefs.ScreenOffBehavior
import com.example.data.prefs.ScreenshotQuality
import com.example.data.prefs.StreamResolutionPreset
import com.example.network.RelayConnectionState
import com.example.network.RelayTelemetrySnapshot
import com.example.network.RelayTestResult
import com.example.protocol.ComputerConnectionStep
import com.example.protocol.ConnectionLifecycleState
import com.example.protocol.ConnectionStage
import com.example.protocol.IncomingPairRequest
import com.example.protocol.MonitorInfo
import com.example.protocol.ProtocolConfig
import com.example.protocol.RemoteFileEntry
import com.example.protocol.RemoteProjectInfo
import com.example.protocol.SessionConnectionStatus
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

data class Remote296UiState(
    val settings: AppSettings = AppSettings(),
    val relayState: RelayConnectionState = RelayConnectionState.STOPPED,
    val relayLastError: String? = null,
    val relayTelemetry: RelayTelemetrySnapshot = RelayTelemetrySnapshot(),
    val heartbeatIntervalSec: Int = ProtocolConfig.DEFAULT_HEARTBEAT_INTERVAL_SEC,
    val heartbeatTimeoutSec: Int = ProtocolConfig.DEFAULT_HEARTBEAT_TIMEOUT_SEC,
    val identity: DeviceIdentityInfo = DeviceIdentityInfo("", "", "", false),
    val security: SecuritySessionState = SecuritySessionState(),
    val passwordFile: PasswordFileMetadata = PasswordFileMetadata(),
    val computerProgress: ComputerConnectionProgress = ComputerConnectionProgress(),
    val cooldownState: AuthCooldownState = AuthCooldownState(),
    val currentTimeMs: Long = System.currentTimeMillis(),
    val devices: List<DeviceEntity> = emptyList(),
    val monitors: List<MonitorInfo> = emptyList(),
    val incomingPairRequests: List<IncomingPairRequest> = emptyList(),
    val activityLogs: List<ActivityLogEntity> = emptyList(),
    val commandHistory: List<CommandHistoryEntity> = emptyList(),
    val fileTransfers: List<FileTransferEntity> = emptyList(),
    val screenState: ScreenFrameState = ScreenFrameState(),
    val remoteFiles: List<RemoteFileEntry> = emptyList(),
    val currentRemotePath: String = ".",
    val isLoadingFiles: Boolean = false,
    val projects: List<RemoteProjectInfo> = emptyList(),
    val selectedProjectName: String = "",
    val commandTypes: List<String> = emptyList(),
    val runningCommandId: String? = null,
    val registeredApps: List<RemoteRegisteredApp> = emptyList(),
    val isLoadingRegisteredApps: Boolean = false,
    val registeredAppsStatusNote: String? = null,
    val remoteWindows: List<RemoteWindowInfo> = emptyList(),
    val isLoadingWindows: Boolean = false,
    val windowsStatusNote: String? = null,
    val closingWindowHwnds: Set<Long> = emptySet(),
    val filesStatusNote: String? = null,
    val selectedFileMetadata: RemoteFileMetadata? = null,
    val remoteTasks: List<RemoteTaskSummary> = emptyList(),
    val appOutputState: AppOutputViewerState? = null,
    val liveTerminalOutputs: Map<String, LiveTerminalOutput> = emptyMap(),
    val interactiveTerminalState: InteractiveTerminalState = InteractiveTerminalState(),
    val heldModifiers: Set<String> = emptySet(),
    val feedback: ActionFeedback? = null
) {
    val selectedDevice: DeviceEntity?
        get() = devices.find { it.deviceId == settings.selectedDeviceId }

    val selectedProjectInfo: RemoteProjectInfo?
        get() = projects.find { it.name == selectedProjectName }

    val currentWorkingDirectory: String
        get() = interactiveTerminalState.cwd.takeIf { interactiveTerminalState.isRunning && it.isNotBlank() }
            ?: selectedProjectInfo?.path?.takeIf { it.isNotBlank() }
            ?: selectedProjectName.takeIf {
                it.isNotBlank() && !it.equals(ProtocolConfig.DEFAULT_PC_PROJECT, ignoreCase = true)
            }.orEmpty()

    val activeMonitor: MonitorInfo?
        get() = monitors.find { it.monitorId == (settings.preferredMonitorId ?: screenState.monitorId) }
            ?: monitors.firstOrNull()
            ?: if (screenState.widthPx > 0 && screenState.heightPx > 0) {
                MonitorInfo(
                    monitorId = screenState.monitorId ?: "screen",
                    name = "Computer Display",
                    widthPx = screenState.widthPx,
                    heightPx = screenState.heightPx,
                    originX = 0,
                    originY = 0,
                    isPrimary = true
                )
            } else {
                null
            }

    val pairedCount: Int get() = devices.count { it.isPaired }
    val onlineCount: Int get() = devices.count { it.isOnline }
    val onlinePairedCount: Int get() = devices.count { it.isPaired && it.isOnline }

    val isCooldownActive: Boolean
        get() = cooldownState.isLocked(currentTimeMs)

    val cooldownRemainingFormatted: String
        get() = cooldownState.remainingFormatted(currentTimeMs)

    val isServiceOnline: Boolean
        get() = relayState == RelayConnectionState.CONNECTED

    val isServiceConnecting: Boolean
        get() = relayState == RelayConnectionState.CONNECTING || relayState == RelayConnectionState.RECONNECTING

    /**
     * Strict 11-state internal connection lifecycle.
     * SESSION_ACTIVE is ONLY reported when ALL 5 requirements hold:
     * 1. Connection Service CONNECTED
     * 2. Computer registered & online
     * 3. Device approval confirmed
     * 4. Identity verification succeeded
     * 5. Secure session established
     */
    val lifecycleState: ConnectionLifecycleState
        get() = when (relayState) {
            RelayConnectionState.STOPPED -> ConnectionLifecycleState.STOPPED
            RelayConnectionState.CONNECTING -> ConnectionLifecycleState.CONNECTING
            RelayConnectionState.RECONNECTING -> ConnectionLifecycleState.RECONNECTING
            RelayConnectionState.DISCONNECTED -> ConnectionLifecycleState.DISCONNECTED
            RelayConnectionState.ERROR -> ConnectionLifecycleState.ERROR
            RelayConnectionState.CONNECTED -> {
                val target = selectedDevice
                when {
                    security.isRegisteringWithRelay -> ConnectionLifecycleState.REGISTERING
                    target == null -> if (security.isRegisteredWithRelay) ConnectionLifecycleState.REGISTERED else ConnectionLifecycleState.WAITING_FOR_PC
                    !target.isOnline -> ConnectionLifecycleState.WAITING_FOR_PC
                    !target.isPaired -> ConnectionLifecycleState.PAIRING_REQUIRED
                    security.authStatus != AuthStatus.AUTHENTICATED ||
                        security.sessionStatus != SessionCryptoStatus.ESTABLISHED -> ConnectionLifecycleState.AUTHENTICATION_REQUIRED
                    else -> ConnectionLifecycleState.SESSION_ACTIVE
                }
            }
        }

    val isSessionActive: Boolean
        get() = lifecycleState == ConnectionLifecycleState.SESSION_ACTIVE

    /**
     * Normalized session state guaranteed never to report CONNECTED when the relay or encrypted
     * session is dead or awaiting re-authentication.
     */
    val sessionConnectionStatus: SessionConnectionStatus
        get() = when (lifecycleState) {
            ConnectionLifecycleState.SESSION_ACTIVE -> SessionConnectionStatus.CONNECTED
            ConnectionLifecycleState.CONNECTING,
            ConnectionLifecycleState.RECONNECTING -> SessionConnectionStatus.RECONNECTING
            ConnectionLifecycleState.AUTHENTICATION_REQUIRED,
            ConnectionLifecycleState.PAIRING_REQUIRED -> SessionConnectionStatus.AUTHENTICATION_REQUIRED
            else -> SessionConnectionStatus.DISCONNECTED
        }

    /**
     * Shared 10-stage user-facing connection workflow displayed consistently across Dashboard & Status indicators.
     */
    val connectionStage: ConnectionStage
        get() = when {
            isSessionActive -> ConnectionStage.CONNECTED
            relayState == RelayConnectionState.CONNECTING || relayState == RelayConnectionState.RECONNECTING ->
                ConnectionStage.CONNECTING_TO_SERVICE
            relayState != RelayConnectionState.CONNECTED -> ConnectionStage.SERVICE_OFFLINE
            computerProgress.isConnecting -> when (computerProgress.currentStep) {
                ComputerConnectionStep.CONNECTING_TO_COMPUTER -> ConnectionStage.CONNECTING_TO_COMPUTER
                ComputerConnectionStep.VERIFYING_ACCESS -> ConnectionStage.VERIFYING_ACCESS
                ComputerConnectionStep.SECURING_CONNECTION -> ConnectionStage.SECURING_CONNECTION
                ComputerConnectionStep.ESTABLISHING_SESSION -> ConnectionStage.ESTABLISHING_SESSION
                ComputerConnectionStep.CONNECTED -> ConnectionStage.CONNECTED
                ComputerConnectionStep.IDLE -> ConnectionStage.CONNECTING_TO_COMPUTER
            }
            security.authStatus == AuthStatus.AUTHENTICATED &&
                security.sessionStatus == SessionCryptoStatus.KEY_EXCHANGE_IN_PROGRESS ->
                ConnectionStage.SECURING_CONNECTION
            security.authStatus == AuthStatus.AUTHENTICATING ||
                passwordFile.matchStatus == PasswordFileMatchStatus.MATCHING ->
                ConnectionStage.VERIFYING_ACCESS
            security.isRegisteringWithRelay -> ConnectionStage.SERVICE_ONLINE
            devices.isEmpty() -> ConnectionStage.FINDING_COMPUTERS
            selectedDevice == null -> ConnectionStage.SELECT_COMPUTER
            else -> ConnectionStage.SERVICE_ONLINE
        }

    val isIdentityRevoked: Boolean
        get() = security.registrationStatus == RelayRegistrationStatus.REVOKED

    val isRegistrationRejected: Boolean
        get() = security.registrationStatus == RelayRegistrationStatus.REJECTED

    val canConnectToService: Boolean
        get() = !isCooldownActive &&
            !isIdentityRevoked &&
            (relayState == RelayConnectionState.STOPPED ||
                relayState == RelayConnectionState.DISCONNECTED ||
                relayState == RelayConnectionState.ERROR)

    val canConnectToSelectedComputer: Boolean
        get() = !isCooldownActive &&
            isServiceOnline &&
            selectedDevice != null &&
            selectedDevice?.isOnline == true &&
            selectedDevice?.isBusy == false &&
            selectedDevice?.availabilityStatus != ProtocolConfig.DeviceAvailability.REMOTE_DISABLED &&
            !computerProgress.isConnecting &&
            !isSessionActive

    fun canConnectDevice(device: DeviceEntity): Boolean =
        !isCooldownActive &&
            isServiceOnline &&
            device.isOnline &&
            device.isPaired &&
            !device.isBusy &&
            device.availabilityStatus != ProtocolConfig.DeviceAvailability.REMOTE_DISABLED &&
            device.availabilityStatus != ProtocolConfig.DeviceAvailability.BUSY &&
            !computerProgress.isConnecting &&
            !(isSessionActive && settings.selectedDeviceId == device.deviceId)
}

private data class BaseTelemetry(
    val settings: AppSettings,
    val relayState: RelayConnectionState,
    val relayError: String?,
    val telemetry: RelayTelemetrySnapshot,
    val heartbeat: Pair<Int, Int>
)

private data class SecurityBundle(
    val security: SecuritySessionState,
    val passwordFile: PasswordFileMetadata,
    val identity: DeviceIdentityInfo,
    val monitors: List<MonitorInfo>,
    val heldModifiers: Set<String>
)

private data class ConnectionExtras(
    val computerProgress: ComputerConnectionProgress,
    val cooldownState: AuthCooldownState,
    val currentTimeMs: Long,
    val feedback: ActionFeedback?
)

private data class WorkspaceCollections(
    val devices: List<DeviceEntity>,
    val pairRequests: List<IncomingPairRequest>,
    val logs: List<ActivityLogEntity>,
    val commands: List<CommandHistoryEntity>,
    val transfers: List<FileTransferEntity>
)

private data class ProjectBundle(
    val projects: List<RemoteProjectInfo>,
    val selectedProjectName: String,
    val commandTypes: List<String>
)

private data class AppsAndMetadataBundle(
    val registeredApps: List<RemoteRegisteredApp> = emptyList(),
    val isLoadingRegisteredApps: Boolean = false,
    val registeredAppsStatusNote: String? = null,
    val windows: List<RemoteWindowInfo> = emptyList(),
    val isLoadingWindows: Boolean = false,
    val windowsStatusNote: String? = null,
    val closingWindowHwnds: Set<Long> = emptySet(),
    val filesStatusNote: String? = null,
    val selectedFileMetadata: RemoteFileMetadata? = null,
    val remoteTasks: List<RemoteTaskSummary> = emptyList(),
    val appOutputState: AppOutputViewerState? = null,
    val liveTerminalOutputs: Map<String, LiveTerminalOutput> = emptyMap(),
    val interactiveTerminalState: InteractiveTerminalState = InteractiveTerminalState()
)

private data class LiveSessionData(
    val screen: ScreenFrameState,
    val files: List<RemoteFileEntry>,
    val remotePath: String,
    val loadingFiles: Boolean,
    val runningCmdId: String?,
    val projectBundle: ProjectBundle,
    val appsBundle: AppsAndMetadataBundle = AppsAndMetadataBundle()
)

class Remote296ViewModel(
    private val repository: Remote296Repository
) : ViewModel() {

    private val _heldModifiers = MutableStateFlow<Set<String>>(emptySet())
    private val _currentTimeMs = MutableStateFlow(System.currentTimeMillis())

    init {
        viewModelScope.launch {
            while (isActive) {
                val cooldown = repository.cooldownState.value
                if (cooldown.cooldownUntilMs > 0L) {
                    val now = System.currentTimeMillis()
                    _currentTimeMs.value = now
                    if (now >= cooldown.cooldownUntilMs) {
                        repository.checkAndRefreshCooldownError()
                    }
                    delay(1000L)
                } else {
                    delay(2000L)
                }
            }
        }
    }

    val renderedDesktopFrame: StateFlow<DecodedDesktopFrame?> = repository.renderedDesktopFrame
    val renderedWindowFrame: StateFlow<DecodedDesktopFrame?> = repository.renderedWindowFrame
    val desktopVideoState: StateFlow<LiveVideoStreamState> = repository.desktopVideoState
    val windowVideoState: StateFlow<LiveVideoStreamState> = repository.windowVideoState
    val frameMetrics: StateFlow<FramePipelineMetrics> = repository.framePipelineMetrics
    val windowFrameMetrics: StateFlow<FramePipelineMetrics> = repository.windowFramePipelineMetrics

    private val isolatedRelayTelemetry = repository.relayTelemetry
        .map { it.copy(sentCount = 0L, receivedCount = 0L) }
        .distinctUntilChanged()

    private val isolatedSecurityState = repository.securityState
        .map { it.copy(txSequence = 0L, rxSequence = 0L) }
        .distinctUntilChanged()

    private val isolatedScreenLifecycleState = repository.screenState
        .map { it.copy(frameId = null, imageBytes = null, updatedAtMs = 0L, frameCount = 0L, statusNote = "") }
        .distinctUntilChanged()

    private val baseFlow = combine(
        repository.settingsFlow,
        repository.relayConnectionState,
        repository.relayLastError,
        isolatedRelayTelemetry,
        repository.heartbeatConfig
    ) { settings, relayState, err, telemetry, hb ->
        BaseTelemetry(settings, relayState, err, telemetry, hb)
    }

    private val securityFlow = combine(
        isolatedSecurityState,
        repository.passwordFileState,
        repository.identity,
        repository.monitors,
        _heldModifiers
    ) { sec, pf, id, mons, mods ->
        SecurityBundle(sec, pf, id, mons, mods)
    }

    private val extrasFlow = combine(
        repository.computerProgress,
        repository.cooldownState,
        _currentTimeMs,
        repository.actionFeedback
    ) { progress, cooldown, nowMs, feedback ->
        ConnectionExtras(progress, cooldown, nowMs, feedback)
    }

    private val collectionsFlow = combine(
        repository.devicesFlow,
        repository.incomingPairRequests,
        repository.activityLogsFlow,
        repository.commandHistoryFlow,
        repository.fileTransfersFlow
    ) { devices, pairs, logs, cmds, transfers ->
        WorkspaceCollections(devices, pairs, logs, cmds, transfers)
    }

    private val projectFlow = combine(
        repository.projects,
        repository.selectedProjectName,
        repository.commandTypes
    ) { projects, selected, cmdTypes ->
        ProjectBundle(projects, selected, cmdTypes)
    }

    private val appsAndMetaFlow = combine(
        repository.registeredApps,
        repository.isLoadingRegisteredApps,
        repository.registeredAppsStatusNote,
        repository.remoteWindows,
        repository.isLoadingWindows,
        repository.windowsStatusNote,
        repository.closingWindowHwnds,
        repository.filesStatusNote,
        repository.selectedFileMetadata,
        repository.remoteTasks,
        repository.appOutputState,
        repository.liveTerminalOutputs,
        repository.interactiveTerminalState
    ) { arr ->
        @Suppress("UNCHECKED_CAST")
        AppsAndMetadataBundle(
            registeredApps = arr[0] as List<RemoteRegisteredApp>,
            isLoadingRegisteredApps = arr[1] as Boolean,
            registeredAppsStatusNote = arr[2] as String?,
            windows = arr[3] as List<RemoteWindowInfo>,
            isLoadingWindows = arr[4] as Boolean,
            windowsStatusNote = arr[5] as String?,
            closingWindowHwnds = arr[6] as Set<Long>,
            filesStatusNote = arr[7] as String?,
            selectedFileMetadata = arr[8] as RemoteFileMetadata?,
            remoteTasks = arr[9] as List<RemoteTaskSummary>,
            appOutputState = arr[10] as AppOutputViewerState?,
            liveTerminalOutputs = arr[11] as Map<String, LiveTerminalOutput>,
            interactiveTerminalState = arr[12] as InteractiveTerminalState
        )
    }

    private val liveFlow = combine(
        isolatedScreenLifecycleState,
        repository.remoteFiles,
        repository.currentRemotePath,
        repository.isLoadingFiles,
        repository.runningCommandId
    ) { screen, files, path, loading, runningId ->
        LiveSessionData(screen, files, path, loading, runningId, ProjectBundle(emptyList(), "", emptyList()))
    }.combine(projectFlow) { live, proj ->
        live.copy(projectBundle = proj)
    }.combine(appsAndMetaFlow) { live, apps ->
        live.copy(appsBundle = apps)
    }

    val uiState: StateFlow<Remote296UiState> = combine(
        baseFlow,
        securityFlow,
        collectionsFlow,
        liveFlow,
        extrasFlow
    ) { base, sec, col, live, extras ->
        Remote296UiState(
            settings = base.settings,
            relayState = base.relayState,
            relayLastError = base.relayError,
            relayTelemetry = base.telemetry,
            heartbeatIntervalSec = base.heartbeat.first,
            heartbeatTimeoutSec = base.heartbeat.second,
            identity = sec.identity,
            security = sec.security,
            passwordFile = sec.passwordFile,
            computerProgress = extras.computerProgress,
            cooldownState = extras.cooldownState,
            currentTimeMs = extras.currentTimeMs,
            devices = col.devices,
            monitors = sec.monitors,
            incomingPairRequests = col.pairRequests,
            activityLogs = col.logs,
            commandHistory = col.commands,
            fileTransfers = col.transfers,
            screenState = live.screen,
            remoteFiles = live.files,
            currentRemotePath = live.remotePath,
            isLoadingFiles = live.loadingFiles,
            projects = live.projectBundle.projects,
            selectedProjectName = live.projectBundle.selectedProjectName,
            commandTypes = live.projectBundle.commandTypes,
            runningCommandId = live.runningCmdId,
            registeredApps = live.appsBundle.registeredApps,
            isLoadingRegisteredApps = live.appsBundle.isLoadingRegisteredApps,
            registeredAppsStatusNote = live.appsBundle.registeredAppsStatusNote,
            remoteWindows = live.appsBundle.windows,
            isLoadingWindows = live.appsBundle.isLoadingWindows,
            windowsStatusNote = live.appsBundle.windowsStatusNote,
            closingWindowHwnds = live.appsBundle.closingWindowHwnds,
            filesStatusNote = live.appsBundle.filesStatusNote,
            selectedFileMetadata = live.appsBundle.selectedFileMetadata,
            remoteTasks = live.appsBundle.remoteTasks,
            appOutputState = live.appsBundle.appOutputState,
            liveTerminalOutputs = live.appsBundle.liveTerminalOutputs,
            interactiveTerminalState = live.appsBundle.interactiveTerminalState,
            heldModifiers = sec.heldModifiers,
            feedback = extras.feedback
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = Remote296UiState(identity = repository.identity.value)
    )

    private val _isTestingRelay = MutableStateFlow(false)
    val isTestingRelay: StateFlow<Boolean> = _isTestingRelay.asStateFlow()

    private val _relayTestResult = MutableStateFlow<RelayTestResult?>(null)
    val relayTestResult: StateFlow<RelayTestResult?> = _relayTestResult.asStateFlow()

    // --- Connection Service ---
    fun connectRelay() {
        _currentTimeMs.value = System.currentTimeMillis()
        viewModelScope.launch { repository.connectToRelay(forceReconnect = false) }
    }

    fun reconnectRelay() {
        _currentTimeMs.value = System.currentTimeMillis()
        viewModelScope.launch { repository.connectToRelay(forceReconnect = true) }
    }

    fun disconnectRelay(emergency: Boolean = false) {
        repository.disconnectAll(emergency = emergency)
        _heldModifiers.value = emptySet()
    }

    fun testRelayConnection(url: String, allowLocalWs: Boolean) {
        viewModelScope.launch {
            _isTestingRelay.value = true
            _relayTestResult.value = null
            _relayTestResult.value = repository.testRelayUrl(url, allowLocalWs)
            _isTestingRelay.value = false
        }
    }

    fun saveRelayUrl(url: String, allowLocalWs: Boolean, onResult: (Result<String>) -> Unit) {
        viewModelScope.launch { onResult(repository.saveRelayUrlAndReconnect(url, allowLocalWs)) }
    }

    // --- Computer Connection & Secure Access Credentials (REMOTE296 v2.0) ---
    fun selectComputer(deviceId: String) {
        viewModelScope.launch { repository.selectComputer(deviceId) }
    }

    fun connectToComputer(deviceId: String? = null, manualPasswordChars: CharArray? = null) {
        _currentTimeMs.value = System.currentTimeMillis()
        val passwordSnapshot = manualPasswordChars?.copyOf()
        manualPasswordChars?.fill('\u0000')
        viewModelScope.launch {
            try {
                repository.connectToComputer(deviceId, passwordSnapshot)
            } finally {
                passwordSnapshot?.fill('\u0000')
            }
        }
    }

    fun retryComputerConnection(manualPasswordChars: CharArray? = null) {
        connectToComputer(uiState.value.settings.selectedDeviceId, manualPasswordChars)
    }

    fun disconnectComputer() {
        repository.disconnectFromComputer("client_disconnect")
        _heldModifiers.value = emptySet()
    }

    fun cancelComputerConnection() {
        repository.cancelComputerConnection()
    }

    fun setAuthMode(mode: AuthenticationMode) {
        viewModelScope.launch { repository.setAuthenticationMode(mode) }
    }

    fun selectPasswordFile(contentResolver: ContentResolver, uri: Uri) {
        viewModelScope.launch { repository.selectPasswordFile(contentResolver, uri) }
    }

    fun reloadPasswordFile(contentResolver: ContentResolver?) {
        viewModelScope.launch { repository.reloadSavedPasswordFile(contentResolver) }
    }

    fun clearPasswordFile() {
        viewModelScope.launch { repository.clearSelectedPasswordFile() }
    }

    fun clearRetainedCredentials() { viewModelScope.launch { repository.clearRetainedCredentials() } }
    fun rotateDeviceIdentity() { repository.rotateDeviceIdentity() }
    fun recoverRevokedIdentity() { repository.recoverRevokedIdentity() }

    // --- Computers / Devices ---
    fun refreshDevices() = repository.requestDevicesRefresh()

    fun selectAndControlDevice(deviceId: String, onResult: (Result<Boolean>) -> Unit) {
        viewModelScope.launch { onResult(repository.selectAndCheckControlReadiness(deviceId)) }
    }

    fun pairDevice(deviceId: String) {
        viewModelScope.launch { repository.requestPairDevice(deviceId) }
    }
    fun respondToPair(request: IncomingPairRequest, approve: Boolean) = repository.respondToPairRequest(request, approve)
    fun removePairing(deviceId: String) = repository.removePairing(deviceId)

    // --- High-Performance Remote Desktop Input ---
    fun onDesktopViewerVisible(viewerId: String) {
        val cleanId = viewerId.trim()
        if (cleanId.isEmpty()) return
        if (repository.onDesktopViewerAttached(cleanId)) {
            repository.logRemoteDesktopOpened()
        }
    }

    fun onDesktopViewerHidden(viewerId: String) {
        val cleanId = viewerId.trim()
        if (cleanId.isEmpty()) return
        repository.onDesktopViewerDetached(cleanId)
        releaseAllHeldInputs()
    }

    fun attachDesktopVideoSurface(ownerId: String, surface: Surface?) {
        repository.attachDesktopVideoSurface(ownerId, surface)
    }

    fun detachDesktopVideoSurface(ownerId: String) {
        repository.detachDesktopVideoSurface(ownerId)
    }

    fun attachWindowVideoSurface(ownerId: String, surface: Surface?) {
        repository.attachWindowVideoSurface(ownerId, surface)
    }

    fun detachWindowVideoSurface(ownerId: String) {
        repository.detachWindowVideoSurface(ownerId)
    }

    fun requestVideoKeyframe() {
        repository.requestVideoKeyframeThrottled(force = true)
    }

    fun onConsoleVisible() {
        // Text-only Command Console MUST NOT run or request screen sharing
        repository.stopScreenStreaming()
        releaseAllHeldInputs()
        // Re-attach to any existing PC interactive terminal session instead of creating duplicates
        viewModelScope.launch {
            repository.syncInteractiveTerminalsIfNeeded()
            if (repository.projects.value.isEmpty()) {
                repository.refreshProjects(forceRefresh = false)
            }
            if (repository.commandTypes.value.isEmpty()) {
                repository.refreshCommandTypes(forceRefresh = false)
            }
        }
    }

    fun onAppForegrounded() {
        repository.onAppForegrounded()
    }

    fun onAppBackgrounded() {
        repository.onAppBackgrounded()
        _heldModifiers.value = emptySet()
    }

    fun enqueueRelativeMouseMove(dx: Float, dy: Float) {
        repository.recordUserActivity()
        val sens = uiState.value.settings.mouseSensitivity
        repository.inputController.enqueueRelativeMove(dx * sens, dy * sens)
    }

    fun enqueueAbsoluteMouseMove(x: Int, y: Int, monitorId: String) {
        repository.recordUserActivity()
        repository.inputController.enqueueAbsoluteMove(x, y, monitorId)
    }

    fun sendMouseClick(button: String = "left", doubleClick: Boolean = false, x: Int? = null, y: Int? = null) {
        repository.recordUserActivity()
        repository.inputController.sendClick(button, doubleClick, x, y)
    }

    fun setMouseButtonDown(button: String, down: Boolean, x: Int? = null, y: Int? = null) {
        if (down) repository.inputController.sendMouseButtonDown(button, x, y)
        else repository.inputController.sendMouseButtonUp(button, x, y)
    }

    fun sendTouchpadScroll(dxPx: Float, dyPx: Float) {
        repository.inputController.sendTouchpadScroll(
            dxPx = dxPx,
            dyPx = dyPx,
            naturalScroll = uiState.value.settings.naturalScroll
        )
    }

    fun sendScrollNotches(deltaYNotches: Int, deltaXNotches: Int = 0) {
        repository.inputController.sendScrollNotches(
            deltaYNotches = deltaYNotches,
            deltaXNotches = deltaXNotches,
            naturalScroll = true
        )
    }

    fun sendMouseScroll(deltaY: Float, deltaX: Float = 0f) {
        sendTouchpadScroll(dxPx = deltaX, dyPx = deltaY)
    }

    fun toggleModifier(modifier: String) {
        repository.recordUserActivity()
        val norm = repository.inputController.normalizeKeyName(modifier)
        val nextHeld = _heldModifiers.value.none { it.equals(norm, ignoreCase = true) }
        repository.inputController.setModifierState(norm, nextHeld)
        _heldModifiers.value = repository.inputController.getHeldModifiers()
    }

    fun releaseAllHeldInputs() {
        repository.inputController.releaseAllHeldInputs()
        _heldModifiers.value = emptySet()
    }

    fun sendKeyPress(key: String) {
        repository.recordUserActivity()
        repository.inputController.sendKeyPress(key)
    }

    fun sendTextInput(text: String) {
        repository.recordUserActivity()
        repository.inputController.sendText(text)
    }

    fun sendShortcut(combo: String) {
        repository.recordUserActivity()
        repository.inputController.sendShortcut(combo)
    }

    fun sendAppWindowTextInput(
        hwnd: Long,
        appId: String?,
        text: String,
        onResult: (WindowInputResult) -> Unit = {}
    ) {
        viewModelScope.launch {
            val res = repository.sendAppWindowTextInput(hwnd, appId, text)
            onResult(res)
        }
    }

    fun sendAppWindowKeyPress(
        hwnd: Long,
        appId: String?,
        key: String,
        hold: Boolean = false,
        onResult: (WindowInputResult) -> Unit = {}
    ) {
        viewModelScope.launch {
            val res = repository.sendAppWindowKeyPress(hwnd, appId, key, hold = hold)
            onResult(res)
        }
    }

    fun sendAppWindowKeyRelease(
        hwnd: Long,
        appId: String?,
        key: String,
        onResult: (WindowInputResult) -> Unit = {}
    ) {
        viewModelScope.launch {
            val res = repository.sendAppWindowKeyRelease(hwnd, appId, key)
            onResult(res)
        }
    }

    fun sendAppWindowShortcut(
        hwnd: Long,
        appId: String?,
        combo: String,
        onResult: (WindowInputResult) -> Unit = {}
    ) {
        viewModelScope.launch {
            val res = repository.sendAppWindowShortcut(hwnd, appId, combo)
            onResult(res)
        }
    }

    fun sendAppWindowTouchClick(
        hwnd: Long,
        appId: String?,
        mapping: WindowTouchMapping,
        doubleClick: Boolean = false,
        onResult: (WindowInputResult) -> Unit = {}
    ) {
        viewModelScope.launch {
            val res = repository.sendAppWindowTouchClick(
                expectedHwnd = hwnd,
                expectedAppId = appId,
                mapping = mapping,
                doubleClick = doubleClick
            )
            onResult(res)
        }
    }

    fun sendAppWindowScroll(
        hwnd: Long,
        appId: String?,
        deltaYNotches: Int,
        deltaXNotches: Int = 0,
        onResult: (WindowInputResult) -> Unit = {}
    ) {
        viewModelScope.launch {
            val res = repository.sendAppWindowScroll(
                expectedHwnd = hwnd,
                expectedAppId = appId,
                deltaYNotches = deltaYNotches,
                deltaXNotches = deltaXNotches
            )
            onResult(res)
        }
    }

    fun clearAppWindowInputError() {
        repository.clearAppWindowInputError()
    }

    fun requestVisibleAppIcons(visibleAppIds: List<String>) {
        repository.requestVisibleAppIcons(visibleAppIds)
    }

    fun cancelAppIconPrefetch() {
        repository.cancelAppIconPrefetch()
    }

    fun refreshRegisteredApps(forceRefresh: Boolean = false, debounceRecent: Boolean = false) {
        viewModelScope.launch { repository.refreshRegisteredApps(forceRefresh = forceRefresh, debounceRecent = debounceRecent) }
    }

    fun refreshRemoteWindows(forceRefresh: Boolean = false, debounceRecent: Boolean = false) {
        viewModelScope.launch {
            repository.refreshRemoteWindows(forceRefresh = forceRefresh, debounceRecent = debounceRecent)
            repository.refreshRegisteredApps(forceRefresh = forceRefresh, debounceRecent = debounceRecent)
        }
    }

    fun focusRemoteWindow(window: RemoteWindowInfo) {
        viewModelScope.launch { repository.focusRemoteWindow(window) }
    }

    fun focusWindowByHwnd(hwnd: Long, appId: String? = null) {
        viewModelScope.launch { repository.focusWindowByHwnd(hwnd, appId) }
    }

    fun closeRemoteWindow(window: RemoteWindowInfo) {
        viewModelScope.launch { repository.closeRemoteWindow(window) }
    }

    fun launchRemoteApp(
        appIdentifier: String,
        openInViewer: Boolean = false,
        preferredHwnd: Long? = null,
        reuseExisting: Boolean = true
    ) {
        viewModelScope.launch {
            repository.launchRemoteApp(
                appIdentifier = appIdentifier,
                openInViewer = openInViewer,
                preferredHwnd = preferredHwnd,
                reuseExisting = reuseExisting
            )
        }
    }

    fun openAppOutput(app: RemoteRegisteredApp? = null, window: RemoteWindowInfo? = null) {
        viewModelScope.launch { repository.openAppOutput(app = app, window = window) }
    }

    fun enterLiveAppMode() {
        repository.enterLiveAppMode()
    }

    fun exitLiveAppMode(stopStream: Boolean = true) {
        repository.exitLiveAppMode(stopStream = stopStream)
    }

    fun refreshAppScreenshot() {
        viewModelScope.launch { repository.refreshAppScreenshot() }
    }

    fun toggleAppWindowLiveStream() {
        repository.toggleAppWindowLiveStream()
    }

    fun cancelAppOutputTask() {
        viewModelScope.launch { repository.cancelAppOutputTask() }
    }

    fun onAppOutputViewerClosed() {
        repository.stopAppOutputViewerStream()
    }

    fun closeAppOutput() {
        repository.closeAppOutput()
    }

    fun sendAppAction(appName: String, operation: String) {
        viewModelScope.launch {
            when (operation.lowercase()) {
                "list" -> repository.refreshRemoteWindows()
                "focus" -> repository.focusRemoteWindow(
                    RemoteWindowInfo(id = appName, title = appName, processName = appName)
                )
                "close" -> repository.closeRemoteWindow(
                    RemoteWindowInfo(id = appName, title = appName, processName = appName)
                )
                else -> repository.launchRemoteApp(appName)
            }
        }
    }

    fun sendSystemPowerAction(operation: String) {
        viewModelScope.launch {
            repository.sendEncryptedAction(
                action = ProtocolConfig.InnerAction.POWER_REQUEST,
                params = mapOf("action" to operation.lowercase()),
                logTitle = "Power Request: $operation"
            )
        }
    }

    fun selectMonitor(monitorId: String) { viewModelScope.launch { repository.selectMonitor(monitorId) } }

    fun requestScreenRefresh(deltaOnly: Boolean = true) {
        viewModelScope.launch {
            repository.requestScreenUpdate(uiState.value.settings.screenshotQuality, deltaOnly)
        }
    }

    // --- Projects ---
    fun selectProject(projectName: String) { repository.selectProject(projectName) }
    fun refreshProjects() { viewModelScope.launch { repository.refreshProjects() } }
    fun registerProject(name: String, path: String) { viewModelScope.launch { repository.registerProject(name, path) } }
    fun removeProject(name: String) { viewModelScope.launch { repository.removeProject(name) } }

    // --- Command Console & Tasks ---
    fun refreshCommandTypes() { viewModelScope.launch { repository.refreshCommandTypes() } }
    fun runCommand(command: String, onResult: (Result<String>) -> Unit = {}) {
        viewModelScope.launch { onResult(repository.executeProjectCommand(command)) }
    }
    fun cancelCommand() { viewModelScope.launch { repository.cancelRunningCommand() } }
    fun requestTaskStatus(taskId: String) { viewModelScope.launch { repository.requestTaskStatus(taskId) } }
    fun requestTaskOutput(taskId: String) { viewModelScope.launch { repository.requestTaskOutput(taskId) } }
    fun sendTaskInput(taskId: String, input: String) { viewModelScope.launch { repository.sendTaskInput(taskId, input) } }
    fun listTasks() { viewModelScope.launch { repository.listTasks() } }
    fun clearCommandHistory() { viewModelScope.launch { repository.clearCommandHistory() } }

    // --- Interactive Terminal Sessions ---
    fun startInteractiveTerminal(shell: String = "powershell", cwd: String? = null) {
        viewModelScope.launch { repository.startInteractiveTerminal(shell = shell, cwd = cwd) }
    }
    fun sendInteractiveTerminalInput(input: String, appendNewline: Boolean = true) {
        viewModelScope.launch { repository.sendInteractiveTerminalInput(input = input, appendNewline = appendNewline) }
    }
    fun requestInteractiveTerminalOutput(sessionId: String? = null) {
        viewModelScope.launch { repository.requestInteractiveTerminalOutput(sessionId = sessionId) }
    }
    fun listInteractiveTerminals() { viewModelScope.launch { repository.listInteractiveTerminals() } }
    fun closeInteractiveTerminal(sessionId: String? = null) {
        viewModelScope.launch { repository.closeInteractiveTerminal(sessionId = sessionId) }
    }

    // --- File Manager ---
    fun browseRemotePath(path: String) { viewModelScope.launch { repository.browseDirectory(path) } }
    fun requestFileMetadata(relativePath: String) { viewModelScope.launch { repository.requestFileMetadata(relativePath) } }
    fun clearSelectedFileMetadata() = repository.clearSelectedFileMetadata()
    fun uploadFile(fileName: String, bytes: ByteArray) { viewModelScope.launch { repository.requestFileUpload(fileName, bytes) } }
    fun uploadFileUri(contentResolver: ContentResolver, uri: Uri, fallbackName: String? = null) {
        viewModelScope.launch { repository.requestFileUploadUri(contentResolver, uri, fallbackName) }
    }
    fun downloadFile(entry: RemoteFileEntry) { viewModelScope.launch { repository.requestFileDownload(entry) } }
    fun createRemoteDirectory(relativePath: String) { viewModelScope.launch { repository.createRemoteDirectory(relativePath) } }
    fun renameRemoteFile(sourcePath: String, destPath: String) { viewModelScope.launch { repository.renameRemoteFile(sourcePath, destPath) } }
    fun copyRemoteFile(sourcePath: String, destPath: String) { viewModelScope.launch { repository.copyRemoteFile(sourcePath, destPath) } }
    fun deleteRemoteFile(relativePath: String, confirmationToken: String? = null) {
        viewModelScope.launch { repository.deleteRemoteFile(relativePath, confirmationToken) }
    }
    fun retryTransfer(transfer: FileTransferEntity) { viewModelScope.launch { repository.retryFileTransfer(transfer) } }
    fun cancelTransfer(transferId: String) { viewModelScope.launch { repository.cancelFileTransfer(transferId) } }

    // --- Activity & Preferences ---
    fun clearActivityLogs() { viewModelScope.launch { repository.clearActivityLogs() } }
    fun clearFeedback() = repository.clearFeedback()

    fun setAutoReconnect(enabled: Boolean) { viewModelScope.launch { repository.prefs.setAutoReconnect(enabled) } }
    fun setNotificationsEnabled(enabled: Boolean) { viewModelScope.launch { repository.prefs.setNotificationsEnabled(enabled) } }
    fun setThemeStyle(style: AppThemeStyle) { viewModelScope.launch { repository.prefs.setThemeStyle(style) } }
    fun setDeviceDisplayName(name: String) { viewModelScope.launch { repository.prefs.setDeviceDisplayName(name) } }
    fun setMouseSensitivity(value: Float) { viewModelScope.launch { repository.prefs.setMouseSensitivity(value) } }
    fun setMouseUpdateHz(hz: Int) { viewModelScope.launch { repository.prefs.setMouseUpdateHz(hz) } }
    fun setDefaultDesktopZoom(zoom: Float) { viewModelScope.launch { repository.prefs.setDefaultDesktopZoom(zoom) } }
    fun setTapToClick(enabled: Boolean) { viewModelScope.launch { repository.prefs.setTapToClick(enabled) } }
    fun setNaturalScroll(enabled: Boolean) { viewModelScope.launch { repository.prefs.setNaturalScroll(enabled) } }
    fun setKeyboardAutoShow(enabled: Boolean) { viewModelScope.launch { repository.prefs.setKeyboardAutoShow(enabled) } }
    fun setScreenshotQuality(quality: ScreenshotQuality) {
        viewModelScope.launch {
            repository.prefs.setScreenshotQuality(quality)
            if (uiState.value.screenState.isStreaming && uiState.value.isSessionActive) {
                repository.startScreenStreaming(forceRestart = true)
            }
        }
    }
    fun setStreamTargetFps(fps: Int) {
        viewModelScope.launch {
            repository.prefs.setStreamTargetFps(fps)
        }
    }
    fun setStreamResolution(preset: StreamResolutionPreset) {
        viewModelScope.launch {
            repository.prefs.setStreamResolution(preset)
            repository.prefs.setStreamTargetFps(preset.defaultFps)
        }
    }
    fun setAutoRefreshScreen(enabled: Boolean) { viewModelScope.launch { repository.prefs.setAutoRefreshScreen(enabled) } }
    fun setPreferDeltaFrames(enabled: Boolean) { viewModelScope.launch { repository.prefs.setPreferDeltaFrames(enabled) } }
    fun setScreenOffBehavior(behavior: ScreenOffBehavior) { viewModelScope.launch { repository.prefs.setScreenOffBehavior(behavior) } }
    fun setRemoteIdleTimeoutMinutes(minutes: Int) { viewModelScope.launch { repository.prefs.setRemoteIdleTimeoutMinutes(minutes) } }
    fun setPcSessionIdleTimeoutMinutes(minutes: Int) { viewModelScope.launch { repository.prefs.setPcSessionIdleTimeoutMinutes(minutes) } }
    fun saveRotationPattern(pattern: String, onResult: (Result<String>) -> Unit = {}) {
        viewModelScope.launch {
            onResult(repository.setRotationPattern(pattern))
        }
    }

    class Factory(private val repository: Remote296Repository) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return Remote296ViewModel(repository) as T
        }
    }
}
