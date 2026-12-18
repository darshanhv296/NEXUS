package com.example.ui.screens

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.ui.components.BadgeTone
import com.example.ui.components.DestructiveConfirmDialog
import com.example.ui.components.SectionHeader
import com.example.ui.components.StatusPill
import com.example.ui.components.TechCard
import com.example.ui.components.formatTimestamp
import com.example.ui.theme.NexusIcons
import com.example.viewmodel.Remote296UiState

@Composable
fun ActivityScreen(
    uiState: Remote296UiState,
    onClearLogs: () -> Unit
) {
    val filterItems = listOf(
        "ALL" to "All",
        "CONNECTION" to "Connections",
        "DEVICE" to "Computers",
        "AUTH" to "Access",
        "SECURITY" to "Security",
        "CONTROL" to "Desktop",
        "TERMINAL" to "Console",
        "FILES" to "Files"
    )
    var selectedCategory by remember { mutableStateOf("ALL") }
    var showClearConfirm by remember { mutableStateOf(false) }

    val filteredLogs = remember(uiState.activityLogs, selectedCategory) {
        if (selectedCategory == "ALL") uiState.activityLogs
        else uiState.activityLogs.filter { it.category.equals(selectedCategory, ignoreCase = true) }
    }

    if (showClearConfirm) {
        DestructiveConfirmDialog(
            title = "Clear Activity History?",
            message = "This permanently removes saved local activity entries from this device.",
            confirmLabel = "Clear",
            onConfirm = {
                onClearLogs()
                showClearConfirm = false
            },
            onDismiss = { showClearConfirm = false }
        )
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("activity_screen"),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            SectionHeader(
                title = "Recent Activity",
                subtitle = "${filteredLogs.size} events",
                trailing = {
                    if (uiState.activityLogs.isNotEmpty()) {
                        IconButton(onClick = { showClearConfirm = true }) {
                            Icon(NexusIcons.DeleteSweep, contentDescription = stringResource(id = R.string.cd_clear_logs))
                        }
                    }
                }
            )
        }

        item {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                filterItems.forEach { (key, label) ->
                    FilterChip(
                        selected = selectedCategory == key,
                        onClick = { selectedCategory = key },
                        label = { Text(label) }
                    )
                }
            }
        }

        if (filteredLogs.isEmpty()) {
            item {
                TechCard {
                    Text("No activity recorded", style = MaterialTheme.typography.titleMedium)
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "Connections, computer detections, access checks, and remote desktop activity appear here.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        } else {
            items(filteredLogs, key = { it.id }) { log ->
                val tone = when (log.severity.uppercase()) {
                    "SUCCESS" -> BadgeTone.SUCCESS
                    "WARNING" -> BadgeTone.WARNING
                    "ERROR" -> BadgeTone.ERROR
                    else -> BadgeTone.INFO
                }
                val categoryLabel = filterItems.find { it.first.equals(log.category, ignoreCase = true) }?.second ?: "General"

                TechCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(log.title, style = MaterialTheme.typography.titleSmall)
                            Text(
                                text = formatTimestamp(log.timestampMs),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        StatusPill(label = categoryLabel, tone = tone, showDot = false)
                    }
                    if (log.detail.isNotBlank()) {
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = log.detail,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }
}
