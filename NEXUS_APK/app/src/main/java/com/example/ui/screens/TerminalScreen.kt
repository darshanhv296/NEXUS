package com.example.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.AssistChip
import com.example.ui.theme.NexusIcons
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.ui.components.BadgeTone
import com.example.ui.components.DestructiveConfirmDialog
import com.example.ui.components.FailClosedGuardBanner
import com.example.ui.components.StatusPill
import com.example.ui.components.TechCard
import com.example.ui.components.formatTimestamp
import com.example.protocol.ProtocolConfig
import com.example.ui.theme.MonoFontFamily
import com.example.ui.theme.nexusSuccessColor
import com.example.ui.theme.nexusWarningColor
import com.example.viewmodel.Remote296UiState
import kotlinx.coroutines.launch
import kotlin.math.roundToInt

/**
 * Modern Chat + Developer Terminal Command Center.
 *
 * Strictly text-only and decoupled from desktop streaming:
 * - Calls [onConsoleVisible] on entry to immediately stop any active screen frame streaming.
 * - Scrollable command/output stream above; floating keyboard + command input + run/cancel bar anchored below.
 * - Supports project selection, command.list_types, command.run, task.status, task.output, task.list, task.cancel.
 */
@Composable
fun TerminalScreen(
    uiState: Remote296UiState,
    onRunCommand: (String) -> Unit,
    onCancelCommand: () -> Unit,
    onClearHistory: () -> Unit,
    onNavigateToDashboard: () -> Unit,
    onConsoleVisible: () -> Unit = {},
    onSelectProject: (String) -> Unit = {},
    onRefreshCommandTypes: () -> Unit = {},
    onListTasks: () -> Unit = {},
    onRequestTaskStatus: (String) -> Unit = {},
    onRequestTaskOutput: (String) -> Unit = {},
    onStartInteractiveTerminal: (String) -> Unit = {},
    onSendInteractiveTerminalInput: (String) -> Unit = {},
    onCloseInteractiveTerminal: () -> Unit = {}
) {
    var wasSessionActive by remember { mutableStateOf(uiState.isSessionActive) }
    DisposableEffect(Unit) {
        onConsoleVisible()
        onDispose { }
    }
    LaunchedEffect(uiState.isSessionActive) {
        if (uiState.isSessionActive && !wasSessionActive) {
            onConsoleVisible()
        }
        wasSessionActive = uiState.isSessionActive
    }

    var commandField by remember { mutableStateOf(TextFieldValue("")) }
    var historyCursor by remember { mutableIntStateOf(-1) }
    var keyboardVisible by remember { mutableStateOf(false) }
    var devKeysExpandedWhileImeOpen by remember { mutableStateOf(false) }
    var suppressNextImeSend by remember { mutableStateOf(false) }
    var showTasksPanel by remember { mutableStateOf(false) }
    var ctrlActive by remember { mutableStateOf(false) }
    var altActive by remember { mutableStateOf(false) }
    var shiftActive by remember { mutableStateOf(false) }
    var copiedEntryId by remember { mutableStateOf<String?>(null) }
    var pendingDependencyInstallCommand by remember { mutableStateOf<String?>(null) }
    var showCommandPalette by remember { mutableStateOf(false) }
    var terminalOutputCollapsed by remember { mutableStateOf(false) }
    var terminalOutputExtraHeightDp by remember { mutableFloatStateOf(0f) }
    var inlineValidationHint by remember { mutableStateOf<String?>(null) }

    val listState = rememberLazyListState()
    val coroutineScope = rememberCoroutineScope()
    val density = LocalDensity.current
    val isImeVisible = WindowInsets.ime.getBottom(density) > 0
    val keyboardController = LocalSoftwareKeyboardController.current
    val clipboardManager = LocalClipboardManager.current
    val inputFocusRequester = remember { FocusRequester() }

    LaunchedEffect(isImeVisible) {
        keyboardVisible = isImeVisible
        if (!isImeVisible) {
            devKeysExpandedWhileImeOpen = false
        }
    }

    val isRunning = uiState.runningCommandId != null
    val selectedPcName = uiState.selectedDevice?.name ?: "No Computer Selected"
    val interactiveTerm = uiState.interactiveTerminalState
    val isInteractiveShellRunning = interactiveTerm.isRunning
    val hasInteractiveOutput = !interactiveTerm.sessionId.isNullOrBlank() ||
        interactiveTerm.output.isNotBlank() ||
        !interactiveTerm.errorMessage.isNullOrBlank()
    val isDefaultPcProject = uiState.selectedProjectName.equals(ProtocolConfig.DEFAULT_PC_PROJECT, ignoreCase = true)
    val hasRegisteredProject = uiState.selectedProjectName.isNotBlank() &&
        !isDefaultPcProject &&
        (uiState.projects.isEmpty() || uiState.projects.any { it.name == uiState.selectedProjectName })
    val hasValidProject = hasRegisteredProject
    val canExecute = uiState.isSessionActive && (hasValidProject || isInteractiveShellRunning)
    val historyCommands = remember(uiState.commandHistory) {
        uiState.commandHistory.map { it.command }.filter { it.isNotBlank() }.distinct()
    }
    val unpersistedLiveOutputs = remember(uiState.commandHistory, uiState.liveTerminalOutputs) {
        val persistedIds = uiState.commandHistory.map { it.requestId }.toSet()
        uiState.liveTerminalOutputs.entries.filter { it.key !in persistedIds }
    }
    val hasAnyOutput = uiState.commandHistory.isNotEmpty() || unpersistedLiveOutputs.isNotEmpty()

    val quickCommands = remember(uiState.commandTypes) {
        if (uiState.commandTypes.isNotEmpty()) {
            uiState.commandTypes
        } else {
            listOf(
                "git_status",
                "git_diff",
                "git_log",
                "dir",
                "pytest -q",
                "python_module",
                "python_script",
                "type",
                "approved_build_test",
                "dependency_install"
            )
        }
    }

    fun dispatchVerifiedCommand(text: String) {
        inlineValidationHint = null
        onRunCommand(text)
        commandField = TextFieldValue("")
        historyCursor = -1
        ctrlActive = false
        altActive = false
        shiftActive = false
    }

    fun submitCommand() {
        val rawText = commandField.text
        if (!uiState.isSessionActive) return
        if (isInteractiveShellRunning) {
            // Preserve exact spaces (leading, internal, trailing) for interactive shell input
            inlineValidationHint = null
            onSendInteractiveTerminalInput(rawText)
            commandField = TextFieldValue("")
            historyCursor = -1
            ctrlActive = false
            altActive = false
            shiftActive = false
            return
        }
        val text = rawText.trim()
        if (text.isEmpty()) return
        if (hasValidProject && !isRunning) {
            val tokens = text.split(Regex("\\s+"), limit = 2)
            val firstToken = tokens.firstOrNull()?.lowercase().orEmpty()
            val argTail = tokens.getOrNull(1)?.trim().orEmpty()
            if (firstToken in ARG_REQUIRED_TASK_COMMANDS && argTail.isEmpty()) {
                inlineValidationHint = "Enter an argument after '$firstToken ' before executing."
                commandField = TextFieldValue("$firstToken ", TextRange(firstToken.length + 1))
                runCatching { inputFocusRequester.requestFocus() }
                return
            }
            if (firstToken == "dependency_install") {
                inlineValidationHint = null
                pendingDependencyInstallCommand = text
            } else {
                dispatchVerifiedCommand(text)
            }
        }
    }

    fun recallHistory(direction: Int) {
        if (historyCommands.isEmpty()) return
        val nextCursor = (historyCursor + direction).coerceIn(-1, historyCommands.lastIndex)
        historyCursor = nextCursor
        val recalled = if (nextCursor < 0) "" else historyCommands[nextCursor]
        commandField = TextFieldValue(recalled, TextRange(recalled.length))
    }

    fun moveCursor(delta: Int) {
        val text = commandField.text
        val nextPos = (commandField.selection.end + delta).coerceIn(0, text.length)
        commandField = commandField.copy(selection = TextRange(nextPos))
    }

    fun jumpCursor(toEnd: Boolean) {
        val pos = if (toEnd) commandField.text.length else 0
        commandField = commandField.copy(selection = TextRange(pos))
    }

    fun handleBackspace() {
        val text = commandField.text
        val start = commandField.selection.min
        val end = commandField.selection.max
        if (start != end) {
            val updated = text.removeRange(start, end)
            commandField = TextFieldValue(updated, TextRange(start))
        } else if (start > 0) {
            val updated = text.removeRange(start - 1, start)
            commandField = TextFieldValue(updated, TextRange(start - 1))
        }
    }

    fun handleTabCompletion() {
        val prefix = commandField.text.trim()
        if (prefix.isEmpty()) {
            commandField = TextFieldValue("  ", TextRange(2))
            return
        }
        val candidates = (historyCommands + quickCommands).distinct()
        val match = candidates.firstOrNull { it.startsWith(prefix, ignoreCase = true) && it != prefix }
        if (match != null) {
            commandField = TextFieldValue(match, TextRange(match.length))
        } else {
            val pos = commandField.selection.end.coerceIn(0, commandField.text.length)
            val updated = commandField.text.substring(0, pos) + " " + commandField.text.substring(pos)
            commandField = TextFieldValue(updated, TextRange(pos + 1))
        }
    }

    fun handleCtrlC() {
        ctrlActive = false
        if (isInteractiveShellRunning) {
            onSendInteractiveTerminalInput("\u0003")
            commandField = TextFieldValue("")
            historyCursor = -1
        } else if (isRunning) {
            onCancelCommand()
        } else {
            commandField = TextFieldValue("")
            historyCursor = -1
        }
    }

    fun scrollConsoleBy(itemDelta: Int) {
        val total = listState.layoutInfo.totalItemsCount
        if (total == 0) return
        val target = (listState.firstVisibleItemIndex + itemDelta).coerceIn(0, (total - 1).coerceAtLeast(0))
        coroutineScope.launch { listState.animateScrollToItem(target) }
    }

    pendingDependencyInstallCommand?.let { pendingCmd ->
        DestructiveConfirmDialog(
            title = "Confirm Dependency Install?",
            message = "Running \"$pendingCmd\" on ${uiState.selectedProjectName} modifies project dependencies and requires a single-use PC security confirmation token.",
            confirmLabel = "Confirm & Run",
            onConfirm = {
                pendingDependencyInstallCommand = null
                dispatchVerifiedCommand(pendingCmd)
            },
            onDismiss = {
                pendingDependencyInstallCommand = null
            }
        )
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .imePadding()
            .background(MaterialTheme.colorScheme.background)
    ) {
        // 1. Compact Header + Project & Task Controls (compacts automatically when IME is visible)
        Surface(
            color = MaterialTheme.colorScheme.surface,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.7f)),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.padding(horizontal = 14.dp, vertical = if (isImeVisible) 6.dp else 10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = selectedPcName,
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.testTag("console_pc_name")
                        )
                        Text(
                            text = when {
                                isInteractiveShellRunning -> "Interactive Shell: ${interactiveTerm.shell.uppercase().ifBlank { "SHELL" }}"
                                hasRegisteredProject -> "Project: ${uiState.selectedProjectName}"
                                isDefaultPcProject -> "PC Workspace • Start PowerShell/CMD for shell"
                                else -> "Project: None selected"
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = if (hasValidProject || isInteractiveShellRunning) {
                                MaterialTheme.colorScheme.onSurfaceVariant
                            } else {
                                nexusWarningColor()
                            },
                            modifier = Modifier.testTag("console_selected_project_label")
                        )
                    }
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        if (uiState.isSessionActive) {
                            StatusPill(label = "Text-Only", tone = BadgeTone.INFO)
                            if (isRunning) {
                                StatusPill(label = "Running", tone = BadgeTone.WARNING)
                            }
                        } else {
                            StatusPill(label = "Offline", tone = BadgeTone.NEUTRAL)
                        }
                        IconButton(
                            onClick = {
                                showTasksPanel = !showTasksPanel
                                if (showTasksPanel && uiState.isSessionActive) onListTasks()
                            },
                            enabled = uiState.isSessionActive,
                            modifier = Modifier.testTag("console_tasks_button")
                        ) {
                            Icon(
                                NexusIcons.ListAlt,
                                contentDescription = "View PC tasks",
                                tint = if (showTasksPanel) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        if (hasAnyOutput) {
                            IconButton(
                                onClick = onClearHistory,
                                modifier = Modifier.testTag("console_clear_history_button")
                            ) {
                                Icon(NexusIcons.DeleteSweep, contentDescription = "Clear output")
                            }
                        }
                    }
                }

                // Current Working Directory (CWD) bar reported by PC Agent (hidden while IME is open to maximize output space)
                AnimatedVisibility(visible = !isImeVisible) {
                    Column {
                        Spacer(modifier = Modifier.height(6.dp))
                        Surface(
                            shape = MaterialTheme.shapes.small,
                            color = MaterialTheme.colorScheme.surfaceContainerLow,
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.6f)),
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("terminal_cwd_bar")
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Icon(
                                    imageVector = NexusIcons.FolderOpen,
                                    contentDescription = "Current working directory",
                                    tint = if (uiState.currentWorkingDirectory.isNotBlank()) {
                                        MaterialTheme.colorScheme.primary
                                    } else {
                                        MaterialTheme.colorScheme.onSurfaceVariant
                                    },
                                    modifier = Modifier.size(15.dp)
                                )
                                Text(
                                    text = when {
                                        uiState.currentWorkingDirectory.isNotBlank() -> uiState.currentWorkingDirectory
                                        interactiveTerm.isStarting -> "CWD: Starting PC terminal..."
                                        isInteractiveShellRunning -> "CWD: Awaiting PC confirmation..."
                                        hasRegisteredProject -> "CWD: ${uiState.selectedProjectName} (path not reported)"
                                        else -> "CWD: No active terminal session"
                                    },
                                    fontFamily = MonoFontFamily,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = if (uiState.currentWorkingDirectory.isNotBlank()) {
                                        MaterialTheme.colorScheme.onSurface
                                    } else {
                                        MaterialTheme.colorScheme.onSurfaceVariant
                                    },
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier
                                        .weight(1f)
                                        .testTag("terminal_cwd_text")
                                )
                            }
                        }

                        if (uiState.isSessionActive && (uiState.projects.isNotEmpty() || (isDefaultPcProject && !isInteractiveShellRunning))) {
                            Spacer(modifier = Modifier.height(8.dp))
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState())
                                    .testTag("console_project_selector"),
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                if (!isInteractiveShellRunning) {
                                    AssistChip(
                                        onClick = { onStartInteractiveTerminal("powershell") },
                                        enabled = !interactiveTerm.isStarting,
                                        label = {
                                            Text(
                                                if (interactiveTerm.isStarting && interactiveTerm.shell.equals("powershell", ignoreCase = true)) {
                                                    "Starting PowerShell..."
                                                } else {
                                                    "PowerShell"
                                                },
                                                style = MaterialTheme.typography.labelSmall
                                            )
                                        },
                                        modifier = Modifier.testTag("terminal_header_start_powershell")
                                    )
                                    AssistChip(
                                        onClick = { onStartInteractiveTerminal("cmd") },
                                        enabled = !interactiveTerm.isStarting,
                                        label = {
                                            Text(
                                                if (interactiveTerm.isStarting && interactiveTerm.shell.equals("cmd", ignoreCase = true)) {
                                                    "Starting CMD..."
                                                } else {
                                                    "CMD"
                                                },
                                                style = MaterialTheme.typography.labelSmall
                                            )
                                        },
                                        modifier = Modifier.testTag("terminal_header_start_cmd")
                                    )
                                }
                                uiState.projects.forEach { proj ->
                                    FilterChip(
                                        selected = uiState.selectedProjectName == proj.name,
                                        onClick = { onSelectProject(proj.name) },
                                        label = { Text(proj.name) }
                                    )
                                }
                            }
                        }
                    }
                }

                if (isRunning) {
                    Spacer(modifier = Modifier.height(6.dp))
                    LinearProgressIndicator(
                        modifier = Modifier.fillMaxWidth(),
                        color = MaterialTheme.colorScheme.primary
                    )
                }
            }
        }

        // Optional PC Tasks panel (`task.list`, `task.status`, `task.output`)
        AnimatedVisibility(visible = showTasksPanel && uiState.isSessionActive) {
            Surface(
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "PC Tasks (${uiState.remoteTasks.size})",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Row {
                            IconButton(onClick = onRefreshCommandTypes, modifier = Modifier.size(36.dp)) {
                                Icon(Icons.Default.Refresh, contentDescription = "Refresh command types", modifier = Modifier.size(16.dp))
                            }
                            IconButton(onClick = onListTasks, modifier = Modifier.size(36.dp)) {
                                Icon(
                                    NexusIcons.ListAlt,
                                    contentDescription = "Refresh tasks",
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(16.dp)
                                )
                            }
                        }
                    }
                    if (uiState.remoteTasks.isEmpty()) {
                        Text(
                            text = "No background tasks reported by the PC agent.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else {
                        uiState.remoteTasks.take(4).forEach { task ->
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(task.command, fontFamily = MonoFontFamily, style = MaterialTheme.typography.labelMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    Text("${task.taskId} • ${task.status}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                    OutlinedButton(
                                        onClick = { onRequestTaskStatus(task.taskId) },
                                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp)
                                    ) { Text("Status", style = MaterialTheme.typography.labelSmall) }
                                    OutlinedButton(
                                        onClick = { onRequestTaskOutput(task.taskId) },
                                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp)
                                    ) { Text("Output", style = MaterialTheme.typography.labelSmall) }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2. Responsive Scrollable Command & Output Stream + Optional Movable Command Palette Overlay
        BoxWithConstraints(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
        ) {
            val minPanelDp = 120.dp
            val maxPanelDp = (maxHeight - 72.dp).coerceAtLeast(160.dp)
            val defaultPanelDp = (maxHeight - 88.dp).coerceIn(130.dp, 460.dp)
            val adaptiveInteractiveOutputHeight = (defaultPanelDp + terminalOutputExtraHeightDp.dp).coerceIn(minPanelDp, maxPanelDp)
            LazyColumn(
                state = listState,
                modifier = Modifier
                    .fillMaxSize()
                    .testTag("command_console_screen"),
                contentPadding = PaddingValues(horizontal = 14.dp, vertical = if (isImeVisible) 8.dp else 12.dp),
                verticalArrangement = Arrangement.spacedBy(if (isImeVisible) 8.dp else 10.dp)
            ) {
            if (!uiState.isSessionActive) {
                item(key = "console_guard") {
                    FailClosedGuardBanner(
                        reason = stringResource(id = R.string.security_fail_closed_notice),
                        actionLabel = "Devices",
                        onActionClick = onNavigateToDashboard
                    )
                }
            } else if (!hasValidProject && !isInteractiveShellRunning) {
                item(key = "console_no_project") {
                    TechCard(
                        borderColor = nexusWarningColor().copy(alpha = 0.65f),
                        modifier = Modifier.testTag("terminal_no_project_banner")
                    ) {
                        Text(
                            text = if (uiState.projects.isEmpty()) {
                                "No registered projects on PC"
                            } else {
                                "Select a registered PC project"
                            },
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = if (uiState.projects.isEmpty()) {
                                "Start an interactive PowerShell or CMD shell below to run shell commands (ls, cd, pwd, python), or register a project on the PC Agent for structured tasks."
                            } else {
                                "Choose a project chip above for structured tasks, or start an interactive PowerShell / CMD shell to run shell commands (ls, cd, pwd)."
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(Modifier.height(10.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Button(
                                onClick = { onStartInteractiveTerminal("powershell") },
                                enabled = !interactiveTerm.isStarting,
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 48.dp)
                                    .testTag("terminal_banner_start_powershell")
                            ) {
                                Text(if (interactiveTerm.isStarting && interactiveTerm.shell.equals("powershell", ignoreCase = true)) "Starting..." else "Start PowerShell")
                            }
                            OutlinedButton(
                                onClick = { onStartInteractiveTerminal("cmd") },
                                enabled = !interactiveTerm.isStarting,
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 48.dp)
                                    .testTag("terminal_banner_start_cmd")
                            ) {
                                Text(if (interactiveTerm.isStarting && interactiveTerm.shell.equals("cmd", ignoreCase = true)) "Starting..." else "Start CMD")
                            }
                        }
                    }
                }
            }

            if (hasInteractiveOutput) {
                item(key = "console_interactive_shell") {
                    TechCard(
                        borderColor = if (isInteractiveShellRunning) {
                            MaterialTheme.colorScheme.primary.copy(alpha = 0.55f)
                        } else {
                            MaterialTheme.colorScheme.outline
                        },
                        contentPadding = PaddingValues(12.dp),
                        modifier = Modifier.testTag("terminal_interactive_card")
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                modifier = Modifier.weight(1f)
                            ) {
                                Icon(
                                    NexusIcons.Terminal,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(18.dp)
                                )
                                Text(
                                    text = "${interactiveTerm.shell.uppercase().ifBlank { "INTERACTIVE" }} Shell",
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                            }
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                StatusPill(
                                    label = interactiveTerm.status,
                                    tone = when (interactiveTerm.status.uppercase()) {
                                        "RUNNING" -> BadgeTone.SUCCESS
                                        "STARTING" -> BadgeTone.INFO
                                        "ERROR" -> BadgeTone.ERROR
                                        else -> BadgeTone.NEUTRAL
                                    }
                                )
                                if (interactiveTerm.output.isNotBlank() || isInteractiveShellRunning) {
                                    OutlinedButton(
                                        onClick = { terminalOutputCollapsed = !terminalOutputCollapsed },
                                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                        modifier = Modifier
                                            .heightIn(min = 38.dp)
                                            .testTag("terminal_output_collapse_toggle")
                                    ) {
                                        Text(
                                            text = if (terminalOutputCollapsed) "Expand" else "Collapse",
                                            style = MaterialTheme.typography.labelSmall
                                        )
                                    }
                                }
                                if (isInteractiveShellRunning) {
                                    OutlinedButton(
                                        onClick = onCloseInteractiveTerminal,
                                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                        modifier = Modifier.testTag("terminal_close_interactive_button")
                                    ) {
                                        Text("Close", style = MaterialTheme.typography.labelSmall)
                                    }
                                }
                            }
                        }
                        if (!interactiveTerm.errorMessage.isNullOrBlank()) {
                            Spacer(Modifier.height(6.dp))
                            Text(
                                text = interactiveTerm.errorMessage,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error,
                                modifier = Modifier.testTag("terminal_interactive_error")
                            )
                        }
                        if ((interactiveTerm.output.isNotBlank() || isInteractiveShellRunning) && !terminalOutputCollapsed) {
                            Spacer(Modifier.height(8.dp))
                            val sanitizedOutput = remember(interactiveTerm.output) {
                                stripTerminalAnsiCodes(interactiveTerm.output)
                            }
                            val outputLines = remember(sanitizedOutput) {
                                if (sanitizedOutput.isEmpty()) emptyList()
                                else sanitizedOutput.split('\n').takeLast(1_000)
                            }
                            val outputListState = rememberLazyListState()
                            var autoFollow by remember(interactiveTerm.sessionId) { mutableStateOf(true) }
                            val isAtBottom by remember {
                                derivedStateOf {
                                    val total = outputListState.layoutInfo.totalItemsCount
                                    if (total == 0) true
                                    else {
                                        val lastVisible = outputListState.layoutInfo.visibleItemsInfo.lastOrNull()?.index ?: 0
                                        lastVisible >= total - 2
                                    }
                                }
                            }
                            // Pause auto-follow if the user scrolls upward away from the latest output
                            LaunchedEffect(outputListState.isScrollInProgress, isAtBottom) {
                                if (outputListState.isScrollInProgress && !isAtBottom) {
                                    autoFollow = false
                                } else if (!outputListState.isScrollInProgress && isAtBottom) {
                                    autoFollow = true
                                }
                            }
                            // Auto-follow newest output lines when user hasn't scrolled up (including when keyboard opens)
                            LaunchedEffect(outputLines.size, autoFollow, isImeVisible) {
                                if (autoFollow && outputLines.isNotEmpty()) {
                                    outputListState.scrollToItem(outputLines.lastIndex)
                                }
                            }

                            Surface(
                                shape = MaterialTheme.shapes.small,
                                color = MaterialTheme.colorScheme.surfaceContainerLow,
                                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(adaptiveInteractiveOutputHeight)
                                    .testTag("terminal_output_panel")
                            ) {
                                Box(modifier = Modifier.fillMaxSize()) {
                                    if (outputLines.isEmpty()) {
                                        Text(
                                            text = "Shell connected. Enter a command below...",
                                            fontFamily = MonoFontFamily,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            modifier = Modifier
                                                .padding(10.dp)
                                                .testTag("terminal_interactive_output")
                                        )
                                    } else {
                                        SelectionContainer {
                                            LazyColumn(
                                                state = outputListState,
                                                contentPadding = PaddingValues(10.dp),
                                                verticalArrangement = Arrangement.spacedBy(2.dp),
                                                modifier = Modifier
                                                    .fillMaxSize()
                                                    .testTag("terminal_output_list")
                                            ) {
                                                itemsIndexed(
                                                    items = outputLines,
                                                    key = { idx, _ -> "term_line_$idx" }
                                                ) { idx, line ->
                                                    Text(
                                                        text = line,
                                                        fontFamily = MonoFontFamily,
                                                        style = MaterialTheme.typography.bodySmall,
                                                        color = MaterialTheme.colorScheme.onSurface,
                                                        modifier = if (idx == outputLines.lastIndex) {
                                                            Modifier
                                                                .fillMaxWidth()
                                                                .testTag("terminal_interactive_output")
                                                        } else {
                                                            Modifier.fillMaxWidth()
                                                        }
                                                    )
                                                }
                                            }
                                        }
                                    }

                                    if (!autoFollow && outputLines.isNotEmpty()) {
                                        Button(
                                            onClick = {
                                                autoFollow = true
                                                coroutineScope.launch {
                                                    outputListState.animateScrollToItem(outputLines.lastIndex)
                                                }
                                            },
                                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                                            modifier = Modifier
                                                .align(Alignment.BottomEnd)
                                                .padding(8.dp)
                                                .heightIn(min = 36.dp)
                                                .testTag("terminal_jump_to_latest_button")
                                        ) {
                                            Icon(
                                                imageVector = NexusIcons.ArrowDownward,
                                                contentDescription = "Jump to latest output",
                                                modifier = Modifier.size(14.dp)
                                            )
                                            Spacer(Modifier.width(4.dp))
                                            Text("Jump to Latest", style = MaterialTheme.typography.labelSmall)
                                        }
                                    }
                                }
                            }

                            // Tactile vertical resize handle for Terminal Output panel
                            Surface(
                                shape = MaterialTheme.shapes.small,
                                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(top = 6.dp)
                                    .heightIn(min = 32.dp)
                                    .pointerInput(defaultPanelDp, minPanelDp, maxPanelDp) {
                                        detectDragGestures { change, dragAmount ->
                                            change.consume()
                                            val deltaDp = dragAmount.y / density.density
                                            val nextExtra = terminalOutputExtraHeightDp + deltaDp
                                            val minExtra = (minPanelDp - defaultPanelDp).value
                                            val maxExtra = (maxPanelDp - defaultPanelDp).value
                                            terminalOutputExtraHeightDp = nextExtra.coerceIn(minExtra, maxExtra)
                                        }
                                    }
                                    .testTag("terminal_output_resize_handle")
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 10.dp, vertical = 4.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = "Drag to resize output (${adaptiveInteractiveOutputHeight.value.roundToInt()} dp)",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    Text(
                                        text = "${outputLines.size} lines",
                                        fontFamily = MonoFontFamily,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                        }
                    }
                }
            }

            if (!hasAnyOutput && !hasInteractiveOutput) {
                item(key = "console_empty") {
                    TechCard {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Icon(
                                NexusIcons.Terminal,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(22.dp)
                            )
                            Column {
                                Text(
                                    text = "NEXUS 296 PC Terminal Ready",
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                Spacer(Modifier.height(2.dp))
                                Text(
                                    text = "Run authorized PC commands below (git_status, git_diff, git_log, dir, pytest, python_module, python_script, type, approved_build_test, dependency_install).",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                }
            } else if (hasAnyOutput) {
                // Render any live streaming outputs not yet flushed by Room for zero-delay feedback
                items(unpersistedLiveOutputs, key = { "live_${it.key}" }) { (reqId, live) ->
                    TerminalOutputEntryCard(
                        requestId = reqId,
                        command = "Running command ($reqId)",
                        status = live.status,
                        exitCode = live.exitCode,
                        stdout = live.stdout,
                        stderr = live.stderr,
                        timestampMs = System.currentTimeMillis(),
                        isCopied = copiedEntryId == reqId,
                        onRecall = {},
                        onCopy = { combined ->
                            clipboardManager.setText(AnnotatedString(combined))
                            copiedEntryId = reqId
                        }
                    )
                }

                items(uiState.commandHistory, key = { it.requestId }) { entry ->
                    val live = uiState.liveTerminalOutputs[entry.requestId]
                    val displayStdout = if (live != null && live.stdout.length >= entry.stdout.length) live.stdout else entry.stdout
                    val displayStderr = if (live != null && live.stderr.length >= entry.stderr.length) live.stderr else entry.stderr
                    val displayStatus = live?.status?.takeIf { it.isNotBlank() } ?: entry.status
                    val displayExitCode = live?.exitCode ?: entry.exitCode

                    TerminalOutputEntryCard(
                        requestId = entry.requestId,
                        command = entry.command,
                        status = displayStatus,
                        exitCode = displayExitCode,
                        stdout = displayStdout,
                        stderr = displayStderr,
                        timestampMs = entry.timestampMs,
                        isCopied = copiedEntryId == entry.requestId,
                        onRecall = { commandField = TextFieldValue(entry.command, TextRange(entry.command.length)) },
                        onCopy = { combined ->
                            clipboardManager.setText(AnnotatedString(combined))
                            copiedEntryId = entry.requestId
                        }
                    )
                }
            }
        }
            if (showCommandPalette) {
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(8.dp)
                ) {
                    FloatingTerminalCommandPalette(
                        isSessionActive = uiState.isSessionActive,
                        isInteractiveShellRunning = isInteractiveShellRunning,
                        hasValidProject = hasValidProject,
                        extraCommandTypes = uiState.commandTypes,
                        containerWidth = this@BoxWithConstraints.maxWidth,
                        containerHeight = this@BoxWithConstraints.maxHeight,
                        onDismiss = { showCommandPalette = false },
                        onExecuteCommand = { commandText, requiresApproval ->
                            showCommandPalette = false
                            if (isInteractiveShellRunning) {
                                onSendInteractiveTerminalInput(commandText)
                            } else if (requiresApproval) {
                                pendingDependencyInstallCommand = commandText
                            } else if (hasValidProject) {
                                dispatchVerifiedCommand(commandText)
                            }
                        },
                        onInsertCommand = { commandText ->
                            showCommandPalette = false
                            commandField = TextFieldValue(commandText, TextRange(commandText.length))
                            runCatching { inputFocusRequester.requestFocus() }
                        },
                        onStartPowerShell = {
                            onStartInteractiveTerminal("powershell")
                        }
                    )
                }
            }
        }

        // 3. Anchored Bottom Composer & Terminal Toolbar (compacts cleanly when IME is visible)
        Surface(
            color = MaterialTheme.colorScheme.surface,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = if (isImeVisible) 6.dp else 8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                // Quick command chips: interactive shell commands when PTY active, otherwise project task types
                AnimatedVisibility(visible = !isImeVisible) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        if (isInteractiveShellRunning) {
                            listOf("pwd", "ls", "dir", "git status", "whoami", "cd ..").forEach { shellCmd ->
                                val tagSuffix = shellCmd.replace(" ", "_").replace("..", "up")
                                AssistChip(
                                    onClick = { onSendInteractiveTerminalInput(shellCmd) },
                                    enabled = uiState.isSessionActive,
                                    label = {
                                        Text(shellCmd, fontFamily = MonoFontFamily, style = MaterialTheme.typography.labelSmall)
                                    },
                                    modifier = Modifier.testTag("terminal_interactive_quick_$tagSuffix")
                                )
                            }
                        } else {
                            quickCommands.forEach { preset ->
                                val needsArg = preset.lowercase() in ARG_REQUIRED_TASK_COMMANDS
                                AssistChip(
                                    onClick = {
                                        val nextText = if (needsArg) "$preset " else preset
                                        commandField = TextFieldValue(nextText, TextRange(nextText.length))
                                        if (needsArg) {
                                            inlineValidationHint = "Add required argument after '$preset '."
                                            runCatching { inputFocusRequester.requestFocus() }
                                        } else {
                                            inlineValidationHint = null
                                        }
                                    },
                                    enabled = uiState.isSessionActive && hasValidProject,
                                    label = { Text(preset, fontFamily = MonoFontFamily, style = MaterialTheme.typography.labelSmall) }
                                )
                            }
                        }
                    }
                }

                inlineValidationHint?.let { hint ->
                    Text(
                        text = hint,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.testTag("terminal_validation_hint")
                    )
                }

                // Compact developer key bar (auto-compacts to a toggle when IME is open, always visible when closed)
                val showFullDevKeys = !isImeVisible || devKeysExpandedWhileImeOpen
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("console_input_toolbar"),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        FilterChip(
                            selected = showCommandPalette,
                            onClick = { showCommandPalette = !showCommandPalette },
                            enabled = uiState.isSessionActive,
                            leadingIcon = {
                                Icon(
                                    imageVector = NexusIcons.ListAlt,
                                    contentDescription = "Open command palette",
                                    modifier = Modifier.size(16.dp)
                                )
                            },
                            label = { Text("Commands", style = MaterialTheme.typography.labelSmall) },
                            modifier = Modifier.testTag("console_command_palette_button")
                        )
                        FilterChip(
                            selected = keyboardVisible,
                            onClick = {
                                if (keyboardVisible) {
                                    keyboardController?.hide()
                                    keyboardVisible = false
                                } else {
                                    runCatching { inputFocusRequester.requestFocus() }
                                    keyboardController?.show()
                                    keyboardVisible = true
                                }
                            },
                            enabled = uiState.isSessionActive,
                            leadingIcon = {
                                Icon(
                                    imageVector = if (keyboardVisible) NexusIcons.KeyboardHide else NexusIcons.Keyboard,
                                    contentDescription = if (keyboardVisible) "Hide keyboard" else "Show keyboard",
                                    modifier = Modifier.size(16.dp)
                                )
                            },
                            label = { Text(if (keyboardVisible) "Hide" else "Keys", style = MaterialTheme.typography.labelSmall) },
                            modifier = Modifier.testTag("console_keyboard_toggle")
                        )
                        if (isImeVisible) {
                            FilterChip(
                                selected = devKeysExpandedWhileImeOpen,
                                onClick = { devKeysExpandedWhileImeOpen = !devKeysExpandedWhileImeOpen },
                                label = { Text(if (devKeysExpandedWhileImeOpen) "Less" else "Dev Keys", style = MaterialTheme.typography.labelSmall) },
                                modifier = Modifier.testTag("console_dev_keys_toggle")
                            )
                        }
                        if (showFullDevKeys) {
                            ConsoleModifierChip("Ctrl", ctrlActive, uiState.isSessionActive, "console_mod_ctrl") { ctrlActive = !ctrlActive }
                            ConsoleModifierChip("Alt", altActive, uiState.isSessionActive, "console_mod_alt") { altActive = !altActive }
                            ConsoleModifierChip("Shift", shiftActive, uiState.isSessionActive, "console_mod_shift") { shiftActive = !shiftActive }
                            ConsoleKeyButton("Ctrl+C", uiState.isSessionActive, "console_shortcut_ctrl_c") { handleCtrlC() }
                            ConsoleKeyButton("Ctrl+L", hasAnyOutput, "console_shortcut_ctrl_l") { onClearHistory() }
                            ConsoleKeyButton("Up", historyCommands.isNotEmpty(), "console_key_up") { recallHistory(+1) }
                            ConsoleKeyButton("Down", historyCommands.isNotEmpty(), "console_key_down") { recallHistory(-1) }
                            ConsoleKeyButton("Tab", uiState.isSessionActive, "console_key_tab") { handleTabCompletion() }
                            ConsoleKeyButton("Left", uiState.isSessionActive, "console_key_left") { moveCursor(-1) }
                            ConsoleKeyButton("Right", uiState.isSessionActive, "console_key_right") { moveCursor(+1) }
                            ConsoleKeyButton("Home", uiState.isSessionActive, "console_key_home") { jumpCursor(false) }
                            ConsoleKeyButton("End", uiState.isSessionActive, "console_key_end") { jumpCursor(true) }
                            ConsoleKeyButton("PgUp", hasAnyOutput, "console_key_pgup") { scrollConsoleBy(-3) }
                            ConsoleKeyButton("PgDn", hasAnyOutput, "console_key_pgdn") { scrollConsoleBy(+3) }
                            ConsoleKeyButton("Esc", uiState.isSessionActive, "console_key_esc") {
                                ctrlActive = false
                                altActive = false
                                shiftActive = false
                                if (isRunning) onCancelCommand() else commandField = TextFieldValue("")
                            }
                            ConsoleKeyButton("Bksp", uiState.isSessionActive, "console_key_bksp") { handleBackspace() }
                            ConsoleKeyButton(
                                "Enter",
                                canExecute && (isInteractiveShellRunning || (commandField.text.isNotBlank() && !isRunning)),
                                "console_key_enter"
                            ) { submitCommand() }
                        } else {
                            ConsoleKeyButton("Ctrl+C", uiState.isSessionActive, "console_shortcut_ctrl_c") { handleCtrlC() }
                            ConsoleKeyButton("Up", historyCommands.isNotEmpty(), "console_key_up") { recallHistory(+1) }
                            ConsoleKeyButton("Tab", uiState.isSessionActive, "console_key_tab") { handleTabCompletion() }
                        }
                    }
                }

                // Bottom Terminal Input + Execute / Cancel
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.Bottom,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = commandField,
                        onValueChange = { next ->
                            if (ctrlActive && next.text.length == commandField.text.length + 1) {
                                when (next.text.last().lowercaseChar()) {
                                    'c' -> {
                                        handleCtrlC()
                                        return@OutlinedTextField
                                    }
                                    'l' -> {
                                        ctrlActive = false
                                        onClearHistory()
                                        return@OutlinedTextField
                                    }
                                    'u' -> {
                                        ctrlActive = false
                                        commandField = TextFieldValue("")
                                        return@OutlinedTextField
                                    }
                                }
                            }
                            if (next.text == commandField.text + "\n" && (isInteractiveShellRunning || commandField.text.isNotBlank())) {
                                submitCommand()
                                return@OutlinedTextField
                            }
                            commandField = next
                        },
                        // Separate input focusability from execution authorization:
                        // Users can always tap and focus the terminal input when connected; execution remains strictly guarded by `canExecute`.
                        enabled = uiState.isSessionActive,
                        placeholder = {
                            Text(
                                text = when {
                                    isInteractiveShellRunning -> "Type shell command and press Send..."
                                    hasValidProject -> "Enter command (e.g. git_status, pytest -q)"
                                    else -> "Select a project or start PowerShell / CMD to execute"
                                },
                                fontFamily = MonoFontFamily
                            )
                        },
                        singleLine = true,
                        textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = MonoFontFamily),
                        keyboardOptions = KeyboardOptions(
                            imeAction = ImeAction.Send,
                            autoCorrectEnabled = false,
                            capitalization = KeyboardCapitalization.None,
                            keyboardType = KeyboardType.Text
                        ),
                        keyboardActions = KeyboardActions(
                            onSend = {
                                if (suppressNextImeSend) {
                                    suppressNextImeSend = false
                                } else {
                                    submitCommand()
                                }
                            }
                        ),
                        modifier = Modifier
                            .weight(1f)
                            .focusRequester(inputFocusRequester)
                            .onPreviewKeyEvent { keyEvent ->
                                if (keyEvent.type == KeyEventType.KeyDown &&
                                    (keyEvent.key == Key.Enter || keyEvent.key == Key.NumPadEnter)
                                ) {
                                    if (canExecute && (isInteractiveShellRunning || commandField.text.isNotBlank())) {
                                        suppressNextImeSend = true
                                        submitCommand()
                                        true
                                    } else {
                                        false
                                    }
                                } else {
                                    false
                                }
                            }
                            .testTag("terminal_command_input")
                    )

                    if (isRunning && !isInteractiveShellRunning) {
                        Button(
                            onClick = onCancelCommand,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = MaterialTheme.colorScheme.error,
                                contentColor = MaterialTheme.colorScheme.onError
                            ),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 12.dp),
                            modifier = Modifier
                                .heightIn(min = 52.dp)
                                .testTag("terminal_cancel_button")
                        ) {
                            Icon(NexusIcons.Stop, contentDescription = "Cancel command", modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Cancel", style = MaterialTheme.typography.labelMedium)
                        }
                    } else {
                        Button(
                            onClick = { submitCommand() },
                            enabled = canExecute && (isInteractiveShellRunning || commandField.text.isNotBlank()),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 12.dp),
                            modifier = Modifier
                                .heightIn(min = 52.dp)
                                .testTag("terminal_run_button")
                        ) {
                            Icon(Icons.AutoMirrored.Filled.Send, contentDescription = "Execute command", modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(stringResource(id = R.string.action_execute), style = MaterialTheme.typography.labelMedium)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun TerminalOutputEntryCard(
    requestId: String,
    command: String,
    status: String,
    exitCode: Int?,
    stdout: String,
    stderr: String,
    timestampMs: Long,
    isCopied: Boolean,
    onRecall: () -> Unit,
    onCopy: (String) -> Unit
) {
    val tone = when (status.uppercase()) {
        "COMPLETED", "SUCCESS" -> if (exitCode == null || exitCode == 0) BadgeTone.SUCCESS else BadgeTone.WARNING
        "RUNNING" -> BadgeTone.INFO
        "CANCELLED", "PROJECT", "CONFIRMATION" -> BadgeTone.WARNING
        else -> BadgeTone.ERROR
    }
    val friendlyStatus = when (status.uppercase()) {
        "COMPLETED", "SUCCESS" -> "Completed"
        "RUNNING" -> "Running"
        "CANCELLED" -> "Cancelled"
        "TIMEOUT" -> "Timed Out"
        "PERMISSION" -> "Permission Denied"
        "COMMAND" -> "Invalid Command"
        "PROJECT" -> "Project Not Registered"
        "CONFIRMATION" -> "Confirmation Error"
        "NETWORK" -> "Network Failure"
        "CONNECTION" -> "Agent Offline"
        "VALIDATION" -> "Validation Error"
        else -> "Failed"
    }
    val cleanStdout = remember(stdout) { stripTerminalAnsiCodes(stdout) }
    val cleanStderr = remember(stderr) { stripTerminalAnsiCodes(stderr) }
    val combinedOutput = remember(cleanStdout, cleanStderr) {
        buildString {
            if (cleanStdout.isNotBlank()) append(cleanStdout)
            if (cleanStderr.isNotBlank()) {
                if (isNotEmpty()) append("\n")
                append(cleanStderr)
            }
        }
    }

    TechCard(
        borderColor = if (status.equals("RUNNING", ignoreCase = true)) {
            MaterialTheme.colorScheme.primary.copy(alpha = 0.45f)
        } else {
            MaterialTheme.colorScheme.outline
        },
        contentPadding = PaddingValues(12.dp),
        modifier = Modifier.testTag("console_entry_$requestId")
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "> $command",
                fontFamily = MonoFontFamily,
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.primary,
                modifier = Modifier
                    .weight(1f)
                    .padding(end = 8.dp)
            )
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                if (exitCode != null) {
                    StatusPill(
                        label = "Exit $exitCode",
                        tone = if (exitCode == 0) BadgeTone.SUCCESS else BadgeTone.ERROR,
                        showDot = false,
                        modifier = Modifier.testTag("console_exit_code_$requestId")
                    )
                }
                StatusPill(label = friendlyStatus, tone = tone)
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = buildString {
                    append(formatTimestamp(timestampMs))
                    if (exitCode != null) append(" • Exit code $exitCode")
                },
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Row {
                IconButton(
                    onClick = onRecall,
                    modifier = Modifier.testTag("console_recall_$requestId")
                ) {
                    Icon(NexusIcons.Replay, contentDescription = "Recall command", modifier = Modifier.size(16.dp))
                }
                if (combinedOutput.isNotBlank()) {
                    IconButton(
                        onClick = { onCopy(combinedOutput) },
                        modifier = Modifier.testTag("console_copy_$requestId")
                    ) {
                        Icon(
                            NexusIcons.ContentCopy,
                            contentDescription = "Copy output",
                            tint = if (isCopied) nexusSuccessColor() else MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(16.dp)
                        )
                    }
                }
            }
        }

        if (cleanStdout.isNotBlank() || cleanStderr.isNotBlank()) {
            Spacer(Modifier.height(6.dp))
            SelectionContainer {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    if (cleanStdout.isNotBlank()) {
                        Surface(
                            shape = MaterialTheme.shapes.small,
                            color = MaterialTheme.colorScheme.surfaceContainerLow,
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                modifier = Modifier.padding(10.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                Text(
                                    text = "STDOUT",
                                    fontFamily = MonoFontFamily,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontWeight = FontWeight.SemiBold,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Text(
                                    text = cleanStdout,
                                    fontFamily = MonoFontFamily,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurface,
                                    modifier = Modifier.testTag("console_stdout_$requestId")
                                )
                            }
                        }
                    }
                    if (cleanStderr.isNotBlank()) {
                        Surface(
                            shape = MaterialTheme.shapes.small,
                            color = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.45f),
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.45f)),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                modifier = Modifier.padding(10.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                Text(
                                    text = "STDERR",
                                    fontFamily = MonoFontFamily,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontWeight = FontWeight.SemiBold,
                                    color = MaterialTheme.colorScheme.error
                                )
                                Text(
                                    text = cleanStderr,
                                    fontFamily = MonoFontFamily,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.error,
                                    modifier = Modifier.testTag("console_stderr_$requestId")
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ConsoleModifierChip(
    label: String,
    active: Boolean,
    enabled: Boolean,
    tag: String,
    onClick: () -> Unit
) {
    FilterChip(
        selected = active,
        onClick = onClick,
        enabled = enabled,
        label = { Text(label, fontFamily = MonoFontFamily, style = MaterialTheme.typography.labelSmall) },
        colors = FilterChipDefaults.filterChipColors(
            selectedContainerColor = MaterialTheme.colorScheme.secondaryContainer,
            selectedLabelColor = MaterialTheme.colorScheme.primary
        ),
        modifier = Modifier.testTag(tag)
    )
}

@Composable
private fun ConsoleKeyButton(
    label: String,
    enabled: Boolean,
    tag: String,
    onClick: () -> Unit
) {
    OutlinedButton(
        onClick = onClick,
        enabled = enabled,
        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
        modifier = Modifier
            .heightIn(min = 36.dp)
            .testTag(tag)
    ) {
        Text(label, fontFamily = MonoFontFamily, style = MaterialTheme.typography.labelSmall)
    }
}

private val ARG_REQUIRED_TASK_COMMANDS = setOf("python_module", "python_script", "type", "dependency_install")

private val TERMINAL_CLEAR_SCREEN_REGEX = Regex("""(?:\u001B\[(?:[23]|0)?J|\u001B\[H\u001B\[J|\u000C)""")
private val ANSI_ESCAPE_REGEX = Regex("""\u001B\[[0-9;?]*[ -/]*[@-~]|\u001B\][^\u0007\u001B]*(?:\u0007|\u001B\\)|\u001B[@-Z\\-_]""")

/**
 * Applies VT/ANSI clear-screen sequences (`cls` / `clear`, ESC[2J, ESC[3J, ESC[H ESC[J, FF)
 * by discarding output preceding the final clear marker.
 */
internal fun applyTerminalClearScreen(raw: String): String {
    if (raw.isEmpty()) return raw
    val matches = TERMINAL_CLEAR_SCREEN_REGEX.findAll(raw).toList()
    if (matches.isEmpty()) return raw
    return raw.substring(matches.last().range.last + 1).trimStart('\r', '\n')
}

/**
 * Strips ANSI CSI/OSC escape codes cleanly while respecting clear-screen sequences, line breaks, and Unicode characters.
 */
internal fun stripTerminalAnsiCodes(raw: String): String {
    if (raw.isEmpty()) return raw
    val cleared = applyTerminalClearScreen(raw)
    return ANSI_ESCAPE_REGEX.replace(cleared, "").replace("\r\n", "\n").replace('\r', '\n')
}
