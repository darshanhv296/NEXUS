package com.example.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.KeyboardArrowUp
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import com.example.ui.components.BadgeTone
import com.example.ui.components.StatusPill
import com.example.ui.theme.MonoFontFamily
import kotlin.math.roundToInt

enum class PaletteCommandStatus(val label: String, val tone: BadgeTone) {
    READY("Ready", BadgeTone.SUCCESS),
    NEEDS_ARGS("Needs Args", BadgeTone.INFO),
    APPROVAL_REQUIRED("Approval Required", BadgeTone.WARNING),
    BLOCKED("Blocked", BadgeTone.ERROR)
}

enum class PaletteCommandMode {
    INTERACTIVE_SHELL,
    PROJECT_TASK,
    BOTH
}

data class TerminalPaletteEntry(
    val id: String,
    val category: String,
    val command: String,
    val description: String,
    val mode: PaletteCommandMode,
    val requiresArgs: Boolean = false,
    val argPlaceholder: String = "",
    val requiresApproval: Boolean = false
)

internal fun defaultTerminalPaletteCatalog(extraProjectCommandTypes: List<String>): List<TerminalPaletteEntry> {
    val builtin = listOf(
        // Navigation
        TerminalPaletteEntry("nav_pwd", "Navigation", "pwd", "Show current working directory", PaletteCommandMode.INTERACTIVE_SHELL),
        TerminalPaletteEntry("nav_cd_home", "Navigation", """cd C:\Users\Darshan H V""", "Return to default PC user directory", PaletteCommandMode.INTERACTIVE_SHELL),
        TerminalPaletteEntry("nav_cd_up", "Navigation", "cd ..", "Move up one directory", PaletteCommandMode.INTERACTIVE_SHELL),
        TerminalPaletteEntry("nav_cd_arg", "Navigation", "cd", "Change directory to target path", PaletteCommandMode.INTERACTIVE_SHELL, requiresArgs = true, argPlaceholder = """e.g. Projects\my-app"""),
        TerminalPaletteEntry("nav_dir", "Navigation", "dir", "List files in current directory", PaletteCommandMode.BOTH),
        TerminalPaletteEntry("nav_ls", "Navigation", "ls", "List directory contents (PowerShell)", PaletteCommandMode.INTERACTIVE_SHELL),
        // Files & Folders
        TerminalPaletteEntry("file_dir_b", "Files & Folders", "dir /b", "Compact list of filenames", PaletteCommandMode.INTERACTIVE_SHELL),
        TerminalPaletteEntry("file_type", "Files & Folders", "type", "Inspect file contents", PaletteCommandMode.BOTH, requiresArgs = true, argPlaceholder = "e.g. README.md"),
        TerminalPaletteEntry("file_mkdir", "Files & Folders", "mkdir", "Create new folder", PaletteCommandMode.INTERACTIVE_SHELL, requiresArgs = true, argPlaceholder = "e.g. build_logs"),
        TerminalPaletteEntry("file_findstr", "Files & Folders", "findstr /n", "Search text inside file", PaletteCommandMode.INTERACTIVE_SHELL, requiresArgs = true, argPlaceholder = "e.g. TODO *.py"),
        // System Diagnostics
        TerminalPaletteEntry("sys_whoami", "System Diagnostics", "whoami", "Show current Windows user", PaletteCommandMode.INTERACTIVE_SHELL),
        TerminalPaletteEntry("sys_hostname", "System Diagnostics", "hostname", "Show Windows PC hostname", PaletteCommandMode.INTERACTIVE_SHELL),
        TerminalPaletteEntry("sys_tasklist", "System Diagnostics", "tasklist", "List active PC processes", PaletteCommandMode.INTERACTIVE_SHELL),
        TerminalPaletteEntry("sys_systeminfo", "System Diagnostics", "systeminfo", "Show Windows OS & hardware summary", PaletteCommandMode.INTERACTIVE_SHELL),
        // Network Diagnostics
        TerminalPaletteEntry("net_ipconfig", "Network Diagnostics", "ipconfig", "Show local network interfaces", PaletteCommandMode.INTERACTIVE_SHELL),
        TerminalPaletteEntry("net_netstat", "Network Diagnostics", "netstat -ano", "List active TCP/UDP sockets", PaletteCommandMode.INTERACTIVE_SHELL),
        TerminalPaletteEntry("net_ping", "Network Diagnostics", "ping -n 4 8.8.8.8", "Test outbound network connectivity", PaletteCommandMode.INTERACTIVE_SHELL),
        TerminalPaletteEntry("net_nslookup", "Network Diagnostics", "nslookup", "Query DNS resolution for host", PaletteCommandMode.INTERACTIVE_SHELL, requiresArgs = true, argPlaceholder = "e.g. github.com"),
        // Python
        TerminalPaletteEntry("py_ver", "Python", "python --version", "Check active Python version", PaletteCommandMode.INTERACTIVE_SHELL),
        TerminalPaletteEntry("py_pip", "Python", "pip list", "List installed Python packages", PaletteCommandMode.INTERACTIVE_SHELL),
        TerminalPaletteEntry("py_pytest", "Python", "pytest -q", "Run pytest suite quietly", PaletteCommandMode.BOTH),
        TerminalPaletteEntry("py_module", "Python", "python_module", "Run allowed Python module in project", PaletteCommandMode.PROJECT_TASK, requiresArgs = true, argPlaceholder = "e.g. pytest -q"),
        TerminalPaletteEntry("py_script", "Python", "python_script", "Run project Python script", PaletteCommandMode.PROJECT_TASK, requiresArgs = true, argPlaceholder = "e.g. scripts/check.py"),
        // Node / npm
        TerminalPaletteEntry("node_ver", "Node / npm", "node -v", "Check Node.js version", PaletteCommandMode.INTERACTIVE_SHELL),
        TerminalPaletteEntry("npm_ver", "Node / npm", "npm -v", "Check npm version", PaletteCommandMode.INTERACTIVE_SHELL),
        TerminalPaletteEntry("npm_test", "Node / npm", "npm test", "Run npm test script", PaletteCommandMode.INTERACTIVE_SHELL),
        TerminalPaletteEntry("npm_build", "Node / npm", "npm run build", "Run npm production build", PaletteCommandMode.INTERACTIVE_SHELL),
        // Git
        TerminalPaletteEntry("git_shell_status", "Git", "git status", "Check working tree status (Shell)", PaletteCommandMode.INTERACTIVE_SHELL),
        TerminalPaletteEntry("git_branch", "Git", "git branch", "List local Git branches", PaletteCommandMode.INTERACTIVE_SHELL),
        TerminalPaletteEntry("git_task_status", "Git", "git_status", "Structured Git status task", PaletteCommandMode.PROJECT_TASK),
        TerminalPaletteEntry("git_task_diff", "Git", "git_diff", "Structured Git diff task", PaletteCommandMode.PROJECT_TASK),
        TerminalPaletteEntry("git_task_log", "Git", "git_log", "Structured Git log task", PaletteCommandMode.PROJECT_TASK),
        // Java / Gradle
        TerminalPaletteEntry("java_ver", "Java / Gradle", "java -version", "Check installed Java runtime", PaletteCommandMode.INTERACTIVE_SHELL),
        TerminalPaletteEntry("gradle_ver", "Java / Gradle", "./gradlew --version", "Check Gradle wrapper version", PaletteCommandMode.INTERACTIVE_SHELL),
        TerminalPaletteEntry("gradle_test", "Java / Gradle", "./gradlew test", "Run Gradle unit tests", PaletteCommandMode.INTERACTIVE_SHELL),
        // Ollama / Local AI
        TerminalPaletteEntry("ollama_list", "Ollama", "ollama list", "List local Ollama models on PC", PaletteCommandMode.INTERACTIVE_SHELL),
        TerminalPaletteEntry("ollama_ps", "Ollama", "ollama ps", "Show running Ollama models", PaletteCommandMode.INTERACTIVE_SHELL),
        // Project Tasks
        TerminalPaletteEntry("task_build_test", "Project Tasks", "approved_build_test", "Run PC agent approved build & test", PaletteCommandMode.PROJECT_TASK),
        TerminalPaletteEntry("task_dep_install", "Project Tasks", "dependency_install", "Install project dependencies (Requires confirmation)", PaletteCommandMode.PROJECT_TASK, requiresArgs = true, argPlaceholder = "e.g. -r requirements.txt", requiresApproval = true)
    )
    val knownCommands = builtin.map { it.command.lowercase() }.toSet()
    val customExtras = extraProjectCommandTypes
        .map { it.trim() }
        .filter { it.isNotEmpty() && it.lowercase() !in knownCommands }
        .distinctBy { it.lowercase() }
        .mapIndexed { idx, cmd ->
            TerminalPaletteEntry(
                id = "custom_task_$idx",
                category = "Project Tasks",
                command = cmd,
                description = "PC agent registered command type",
                mode = PaletteCommandMode.PROJECT_TASK,
                requiresArgs = cmd in setOf("python_module", "python_script", "type", "dependency_install"),
                argPlaceholder = if (cmd == "dependency_install") "e.g. -r requirements.txt" else "Enter arguments...",
                requiresApproval = cmd == "dependency_install"
            )
        }
    return builtin + customExtras
}

internal fun resolvePaletteEntryStatus(
    entry: TerminalPaletteEntry,
    isSessionActive: Boolean,
    isInteractiveShellRunning: Boolean,
    hasValidProject: Boolean
): Pair<PaletteCommandStatus, String?> {
    if (!isSessionActive) {
        return PaletteCommandStatus.BLOCKED to "Connect to a paired PC first"
    }
    val modeSupported = when (entry.mode) {
        PaletteCommandMode.BOTH -> true
        PaletteCommandMode.INTERACTIVE_SHELL -> isInteractiveShellRunning
        PaletteCommandMode.PROJECT_TASK -> !isInteractiveShellRunning && hasValidProject
    }
    if (!modeSupported) {
        val reason = when (entry.mode) {
            PaletteCommandMode.INTERACTIVE_SHELL -> "Start PowerShell or CMD shell first"
            PaletteCommandMode.PROJECT_TASK -> if (isInteractiveShellRunning) {
                "Close interactive shell or run shell command directly"
            } else {
                "Select a registered PC project first"
            }
            PaletteCommandMode.BOTH -> null
        }
        return PaletteCommandStatus.BLOCKED to reason
    }
    return when {
        entry.requiresApproval -> PaletteCommandStatus.APPROVAL_REQUIRED to null
        entry.requiresArgs -> PaletteCommandStatus.NEEDS_ARGS to null
        else -> PaletteCommandStatus.READY to null
    }
}

@Composable
fun FloatingTerminalCommandPalette(
    isSessionActive: Boolean,
    isInteractiveShellRunning: Boolean,
    hasValidProject: Boolean,
    extraCommandTypes: List<String>,
    containerWidth: Dp,
    containerHeight: Dp,
    onDismiss: () -> Unit,
    onExecuteCommand: (commandText: String, requiresApproval: Boolean) -> Unit,
    onInsertCommand: (commandText: String) -> Unit,
    onStartPowerShell: () -> Unit,
    modifier: Modifier = Modifier
) {
    val density = LocalDensity.current
    val catalog = remember(extraCommandTypes) { defaultTerminalPaletteCatalog(extraCommandTypes) }
    val categories = remember(catalog) { listOf("All") + catalog.map { it.category }.distinct() }

    var searchQuery by remember { mutableStateOf("") }
    var selectedCategory by remember { mutableStateOf("All") }
    var isCollapsed by remember { mutableStateOf(false) }
    var activeArgEntry by remember { mutableStateOf<TerminalPaletteEntry?>(null) }
    var argInput by remember { mutableStateOf("") }

    val minW = 260.dp.coerceAtMost(containerWidth - 16.dp)
    val maxW = (containerWidth - 16.dp).coerceAtLeast(minW)
    val minH = 210.dp.coerceAtMost(containerHeight - 16.dp)
    val maxH = (containerHeight - 16.dp).coerceAtLeast(minH)

    var widthDp by remember(containerWidth) {
        mutableFloatStateOf((containerWidth.value - 24f).coerceIn(minW.value, minOf(maxW.value, 540f)))
    }
    var heightDp by remember(containerHeight) {
        mutableFloatStateOf((containerHeight.value * 0.72f).coerceIn(minH.value, minOf(maxH.value, 480f)))
    }
    var offsetXpx by remember { mutableFloatStateOf(0f) }
    var offsetYpx by remember { mutableFloatStateOf(0f) }

    val panelWidth = widthDp.dp.coerceIn(minW, maxW)
    val panelHeight = if (isCollapsed) 60.dp else heightDp.dp.coerceIn(minH, maxH)
    val maxOffsetXpx = with(density) { ((containerWidth - panelWidth).coerceAtLeast(0.dp)).toPx() / 2f }
    val maxOffsetYpx = with(density) { ((containerHeight - panelHeight).coerceAtLeast(0.dp)).toPx() / 2f }

    val clampedX = offsetXpx.coerceIn(-maxOffsetXpx, maxOffsetXpx)
    val clampedY = offsetYpx.coerceIn(-maxOffsetYpx, maxOffsetYpx)

    val filtered = remember(catalog, selectedCategory, searchQuery) {
        val q = searchQuery.trim()
        catalog.filter { entry ->
            val catOk = selectedCategory == "All" || entry.category == selectedCategory
            val qOk = q.isEmpty() ||
                entry.command.contains(q, ignoreCase = true) ||
                entry.description.contains(q, ignoreCase = true) ||
                entry.category.contains(q, ignoreCase = true)
            catOk && qOk
        }
    }

    Surface(
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surface,
        tonalElevation = 8.dp,
        shadowElevation = 10.dp,
        border = BorderStroke(1.2.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.55f)),
        modifier = modifier
            .width(panelWidth)
            .height(panelHeight)
            .offset { IntOffset(clampedX.roundToInt(), clampedY.roundToInt()) }
            .testTag("terminal_command_palette")
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            // Draggable Movable Header
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .fillMaxWidth()
                    .pointerInput(maxOffsetXpx, maxOffsetYpx) {
                        detectDragGestures { change, dragAmount ->
                            change.consume()
                            offsetXpx = (offsetXpx + dragAmount.x).coerceIn(-maxOffsetXpx, maxOffsetXpx)
                            offsetYpx = (offsetYpx + dragAmount.y).coerceIn(-maxOffsetYpx, maxOffsetYpx)
                        }
                    }
                    .padding(start = 12.dp, end = 4.dp, top = 4.dp, bottom = 4.dp)
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Command Palette",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    if (!isCollapsed) {
                        Text(
                            text = if (isInteractiveShellRunning) "Shell Mode • Drag header to move" else "Project Mode • Drag header to move",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
                IconButton(
                    onClick = { isCollapsed = !isCollapsed },
                    modifier = Modifier.testTag("terminal_command_palette_collapse")
                ) {
                    Icon(
                        imageVector = if (isCollapsed) Icons.Default.KeyboardArrowDown else Icons.Default.KeyboardArrowUp,
                        contentDescription = if (isCollapsed) "Expand command palette" else "Collapse command palette"
                    )
                }
                IconButton(
                    onClick = onDismiss,
                    modifier = Modifier.testTag("terminal_command_palette_close")
                ) {
                    Icon(
                        imageVector = Icons.Default.Close,
                        contentDescription = "Close command palette"
                    )
                }
            }

            AnimatedVisibility(visible = !isCollapsed) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f, fill = false)
                ) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f)
                            .padding(horizontal = 12.dp, vertical = 8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedTextField(
                            value = searchQuery,
                            onValueChange = { searchQuery = it },
                            placeholder = { Text("Search commands or categories...") },
                            leadingIcon = {
                                Icon(Icons.Default.Search, contentDescription = null, modifier = Modifier.size(18.dp))
                            },
                            trailingIcon = {
                                if (searchQuery.isNotEmpty()) {
                                    IconButton(onClick = { searchQuery = "" }) {
                                        Icon(Icons.Default.Clear, contentDescription = "Clear command search")
                                    }
                                }
                            },
                            singleLine = true,
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("terminal_palette_search")
                        )

                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            categories.forEach { category ->
                                FilterChip(
                                    selected = selectedCategory == category,
                                    onClick = { selectedCategory = category },
                                    label = { Text(category, style = MaterialTheme.typography.labelSmall) },
                                    modifier = Modifier.testTag("terminal_palette_cat_${category.lowercase().replace(" ", "_")}")
                                )
                            }
                        }

                        // Inline argument prompt when a NEEDS_ARGS command is selected
                        activeArgEntry?.let { entry ->
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = MaterialTheme.colorScheme.surfaceContainerLow,
                                border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.6f)),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("terminal_palette_arg_prompt")
                            ) {
                                Column(
                                    modifier = Modifier.padding(10.dp),
                                    verticalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    Text(
                                        text = "Arguments required for ${entry.command}",
                                        style = MaterialTheme.typography.labelMedium,
                                        fontWeight = FontWeight.SemiBold,
                                        color = MaterialTheme.colorScheme.primary
                                    )
                                    OutlinedTextField(
                                        value = argInput,
                                        onValueChange = { argInput = it },
                                        placeholder = { Text(entry.argPlaceholder.ifBlank { "Enter required arguments..." }) },
                                        singleLine = true,
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .testTag("terminal_palette_arg_input")
                                    )
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                                    ) {
                                        OutlinedButton(
                                            onClick = {
                                                activeArgEntry = null
                                                argInput = ""
                                            },
                                            modifier = Modifier.heightIn(min = 48.dp)
                                        ) {
                                            Text("Cancel")
                                        }
                                        Button(
                                            onClick = {
                                                val argTrim = argInput.trim()
                                                if (argTrim.isNotEmpty()) {
                                                    val fullCmd = "${entry.command} $argTrim"
                                                    activeArgEntry = null
                                                    argInput = ""
                                                    onExecuteCommand(fullCmd, entry.requiresApproval)
                                                }
                                            },
                                            enabled = argInput.trim().isNotEmpty(),
                                            modifier = Modifier
                                                .weight(1f)
                                                .heightIn(min = 48.dp)
                                                .testTag("terminal_palette_arg_run")
                                        ) {
                                            Text(if (entry.requiresApproval) "Review & Run" else "Run Command")
                                        }
                                    }
                                }
                            }
                        }

                        if (!isInteractiveShellRunning && isSessionActive && !hasValidProject) {
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Text(
                                        text = "Start PowerShell to run shell commands.",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        modifier = Modifier.weight(1f)
                                    )
                                    OutlinedButton(
                                        onClick = onStartPowerShell,
                                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                        modifier = Modifier.heightIn(min = 40.dp)
                                    ) {
                                        Text("Start Shell", style = MaterialTheme.typography.labelSmall)
                                    }
                                }
                            }
                        }

                        LazyColumn(
                            modifier = Modifier
                                .fillMaxWidth()
                                .weight(1f)
                                .testTag("terminal_palette_list"),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            if (filtered.isEmpty()) {
                                item(key = "palette_empty") {
                                    Text(
                                        text = "No commands match \"$searchQuery\".",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        modifier = Modifier.padding(12.dp)
                                    )
                                }
                            } else {
                                items(filtered, key = { it.id }) { entry ->
                                    val (status, blockReason) = resolvePaletteEntryStatus(
                                        entry = entry,
                                        isSessionActive = isSessionActive,
                                        isInteractiveShellRunning = isInteractiveShellRunning,
                                        hasValidProject = hasValidProject
                                    )
                                    val canTap = status != PaletteCommandStatus.BLOCKED
                                    Surface(
                                        shape = RoundedCornerShape(10.dp),
                                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .testTag("terminal_palette_item_${entry.id}")
                                    ) {
                                        Column(
                                            modifier = Modifier.padding(10.dp),
                                            verticalArrangement = Arrangement.spacedBy(4.dp)
                                        ) {
                                            Row(
                                                modifier = Modifier.fillMaxWidth(),
                                                horizontalArrangement = Arrangement.SpaceBetween,
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Text(
                                                    text = entry.command,
                                                    fontFamily = MonoFontFamily,
                                                    style = MaterialTheme.typography.labelLarge,
                                                    fontWeight = FontWeight.SemiBold,
                                                    color = MaterialTheme.colorScheme.primary,
                                                    modifier = Modifier.weight(1f),
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis
                                                )
                                                StatusPill(
                                                    label = status.label,
                                                    tone = status.tone,
                                                    showDot = false
                                                )
                                            }
                                            Text(
                                                text = blockReason ?: entry.description,
                                                style = MaterialTheme.typography.bodySmall,
                                                color = if (status == PaletteCommandStatus.BLOCKED) {
                                                    MaterialTheme.colorScheme.error
                                                } else {
                                                    MaterialTheme.colorScheme.onSurfaceVariant
                                                }
                                            )
                                            Row(
                                                modifier = Modifier.fillMaxWidth(),
                                                horizontalArrangement = Arrangement.End,
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                OutlinedButton(
                                                    onClick = {
                                                        val insertText = if (entry.requiresArgs) "${entry.command} " else entry.command
                                                        onInsertCommand(insertText)
                                                    },
                                                    enabled = isSessionActive,
                                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                                    modifier = Modifier
                                                        .heightIn(min = 40.dp)
                                                        .testTag("terminal_palette_insert_${entry.id}")
                                                ) {
                                                    Text("Insert", style = MaterialTheme.typography.labelSmall)
                                                }
                                                Spacer(Modifier.width(6.dp))
                                                Button(
                                                    onClick = {
                                                        if (entry.requiresArgs) {
                                                            activeArgEntry = entry
                                                            argInput = ""
                                                        } else {
                                                            onExecuteCommand(entry.command, entry.requiresApproval)
                                                        }
                                                    },
                                                    enabled = canTap,
                                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                                    modifier = Modifier
                                                        .heightIn(min = 40.dp)
                                                        .testTag("terminal_palette_run_${entry.id}")
                                                ) {
                                                    Icon(Icons.Default.PlayArrow, contentDescription = null, modifier = Modifier.size(14.dp))
                                                    Spacer(Modifier.width(4.dp))
                                                    Text(if (entry.requiresArgs) "Args" else "Run", style = MaterialTheme.typography.labelSmall)
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        // Resize handle bar in bottom-right corner
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "${filtered.size} command(s)",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Surface(
                                shape = RoundedCornerShape(8.dp),
                                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                                modifier = Modifier
                                    .pointerInput(minW, maxW, minH, maxH) {
                                        detectDragGestures { change, dragAmount ->
                                            change.consume()
                                            val dxDp = dragAmount.x / density.density
                                            val dyDp = dragAmount.y / density.density
                                            widthDp = (widthDp + dxDp).coerceIn(minW.value, maxW.value)
                                            heightDp = (heightDp + dyDp).coerceIn(minH.value, maxH.value)
                                        }
                                    }
                                    .testTag("terminal_command_palette_resize")
                            ) {
                                Text(
                                    text = "Drag to Resize",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}
