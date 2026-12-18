package com.example.service

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import androidx.core.content.ContextCompat

/**
 * Abstraction for background foreground-service & partial wake-lock lifecycle management.
 * Keeps [com.example.data.Remote296Repository] cleanly decoupled and deterministically testable.
 */
interface BackgroundConnectionBridge {
    val isBackgroundServiceActive: Boolean
    val isPartialWakeLockRequested: Boolean
    val activeNotificationStatus: String?

    fun onAppForegroundStateChanged(inForeground: Boolean) {}
    fun ensureActiveForSession(pcName: String, statusText: String = "Connected • Encrypted session active")
    fun updateReconnecting(pcName: String, statusText: String = "Reconnecting to PC...")
    fun refreshWakeLockLease()
    fun stopService()
}

/**
 * Production Android implementation driving [NexusConnectionService].
 *
 * - Idempotent: never spawns duplicate foreground services or duplicate wake locks.
 * - Safe on Android 8–16: NEVER calls [Context.startService] from background heartbeats,
 *   background status updates, or service teardown.
 * - Uses in-process service updates ([NexusConnectionService.updateNotificationInPlace],
 *   [NexusConnectionService.refreshWakeLockInPlace], [NexusConnectionService.stopInPlace])
 *   whenever the foreground service is already active.
 * - Immediately stops service & releases wake lock on [stopService].
 */
class AndroidBackgroundConnectionBridge(
    private val context: Context?
) : BackgroundConnectionBridge {

    @Volatile
    private var active: Boolean = false
    @Volatile
    private var wakeLockRequested: Boolean = false
    @Volatile
    private var appInForeground: Boolean = true
    @Volatile
    private var lastPcName: String? = null
    @Volatile
    private var lastStatus: String? = null

    override val isBackgroundServiceActive: Boolean
        get() = active

    override val isPartialWakeLockRequested: Boolean
        get() = wakeLockRequested

    override val activeNotificationStatus: String?
        get() = lastStatus

    override fun onAppForegroundStateChanged(inForeground: Boolean) {
        appInForeground = inForeground
    }

    @Synchronized
    override fun ensureActiveForSession(pcName: String, statusText: String) {
        val cleanName = pcName.ifBlank { "Remote PC" }
        if (active && lastPcName == cleanName && lastStatus == statusText && wakeLockRequested) {
            return
        }
        val ctx = context
        if (ctx != null && NexusConnectionService.updateNotificationInPlace(cleanName, statusText, holdWakeLock = true)) {
            active = true
            wakeLockRequested = true
            lastPcName = cleanName
            lastStatus = statusText
            return
        }
        if (ctx == null) {
            active = true
            wakeLockRequested = true
            lastPcName = cleanName
            lastStatus = statusText
            return
        }
        // Only start a new foreground service while in a valid foreground state (Android 12+ restriction)
        if (!appInForeground && !NexusConnectionService.isServiceRunning()) {
            return
        }
        val intent = Intent(ctx, NexusConnectionService::class.java).apply {
            action = NexusConnectionService.ACTION_START_OR_UPDATE
            putExtra(NexusConnectionService.EXTRA_PC_NAME, cleanName)
            putExtra(NexusConnectionService.EXTRA_STATUS_TEXT, statusText)
            putExtra(NexusConnectionService.EXTRA_HOLD_WAKELOCK, true)
        }
        if (startForegroundServiceSafely(ctx, intent)) {
            active = true
            wakeLockRequested = true
            lastPcName = cleanName
            lastStatus = statusText
        }
    }

    @Synchronized
    override fun updateReconnecting(pcName: String, statusText: String) {
        val cleanName = pcName.ifBlank { lastPcName ?: "Remote PC" }
        if (active && lastPcName == cleanName && lastStatus == statusText) {
            return
        }
        val ctx = context
        if (ctx != null && NexusConnectionService.updateNotificationInPlace(cleanName, statusText, holdWakeLock = true)) {
            active = true
            wakeLockRequested = true
            lastPcName = cleanName
            lastStatus = statusText
            return
        }
        if (ctx == null) {
            active = true
            wakeLockRequested = true
            lastPcName = cleanName
            lastStatus = statusText
            return
        }
        // Do not attempt prohibited background FGS start if service was not already running
        if (!appInForeground && !NexusConnectionService.isServiceRunning()) {
            return
        }
        val intent = Intent(ctx, NexusConnectionService::class.java).apply {
            action = NexusConnectionService.ACTION_START_OR_UPDATE
            putExtra(NexusConnectionService.EXTRA_PC_NAME, cleanName)
            putExtra(NexusConnectionService.EXTRA_STATUS_TEXT, statusText)
            putExtra(NexusConnectionService.EXTRA_HOLD_WAKELOCK, true)
        }
        if (startForegroundServiceSafely(ctx, intent)) {
            active = true
            wakeLockRequested = true
            lastPcName = cleanName
            lastStatus = statusText
        }
    }

    @Synchronized
    override fun refreshWakeLockLease() {
        if (!active || !wakeLockRequested) return
        // Always refresh in-place on the live service instance; NEVER call ctx.startService() from background!
        NexusConnectionService.refreshWakeLockInPlace()
    }

    @Synchronized
    override fun stopService() {
        val wasActive = active || wakeLockRequested || NexusConnectionService.isServiceRunning()
        active = false
        wakeLockRequested = false
        lastPcName = null
        lastStatus = null
        if (!wasActive) return
        // Stop in-place and call Context.stopService() directly; NEVER call Context.startService() to stop!
        NexusConnectionService.stopInPlace()
        val ctx = context ?: return
        runCatching {
            ctx.stopService(Intent(ctx, NexusConnectionService::class.java))
        }
    }

    private fun startForegroundServiceSafely(ctx: Context, intent: Intent): Boolean {
        return runCatching {
            ContextCompat.startForegroundService(ctx, intent)
            true
        }.getOrDefault(false)
    }
}

/**
 * Policy-compliant user-facing helper for checking and opening Android Battery Optimization
 * settings. Never attempts silent bypasses or hidden exemptions.
 */
object BatteryOptimizationHelper {

    fun isIgnoringBatteryOptimizations(context: Context): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return true
        return runCatching {
            val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
            pm?.isIgnoringBatteryOptimizations(context.packageName) ?: false
        }.getOrDefault(false)
    }

    fun openBatteryOptimizationSettings(context: Context): Boolean {
        val primary = Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        val startedPrimary = runCatching {
            context.startActivity(primary)
            true
        }.getOrDefault(false)
        if (startedPrimary) return true

        val fallback = Intent(
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.fromParts("package", context.packageName, null)
        ).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return runCatching {
            context.startActivity(fallback)
            true
        }.getOrDefault(false)
    }
}
