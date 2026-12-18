package com.example.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.example.MainActivity
import com.example.R
import com.example.Remote296App
import java.lang.ref.WeakReference
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Foreground service keeping the authenticated NEXUS 296 remote-control session
 * and relay heartbeat alive when the Android screen turns off or the app moves
 * to the background.
 *
 * Lifecycle guarantees:
 * - Started ONLY during an active authenticated PC session (or its immediate reconnect window).
 * - Updates notification in-place on repeated starts (never creates duplicate services/sockets).
 * - Holds a bounded [PowerManager.PARTIAL_WAKE_LOCK] ONLY while connected/reconnecting, and
 *   NEVER holds a screen wake lock.
 * - Releases the wake lock and stops itself immediately on explicit disconnect, session end,
 *   revocation, or [onDestroy].
 */
class NexusConnectionService : Service() {

    private var wakeLock: PowerManager.WakeLock? = null
    private val mainHandler = Handler(Looper.getMainLooper())

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        activeInstanceRef = WeakReference(this)
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                shutdownService()
                return START_NOT_STICKY
            }
            ACTION_DISCONNECT_FROM_NOTIFICATION -> {
                runCatching {
                    (application as? Remote296App)?.repository?.disconnectFromComputer("notification_disconnect")
                }
                shutdownService()
                return START_NOT_STICKY
            }
            ACTION_REFRESH_WAKELOCK -> {
                if (runningFlag.get()) {
                    acquireOrRefreshPartialWakeLock()
                }
                return START_NOT_STICKY
            }
            else -> {
                val pcName = intent?.getStringExtra(EXTRA_PC_NAME)?.takeIf { it.isNotBlank() } ?: "Remote PC"
                val statusText = intent?.getStringExtra(EXTRA_STATUS_TEXT)?.takeIf { it.isNotBlank() }
                    ?: "Encrypted session active"
                val holdWakeLock = intent?.getBooleanExtra(EXTRA_HOLD_WAKELOCK, true) ?: true

                currentPcName = pcName
                currentStatusText = statusText
                val notification = buildNotification(pcName, statusText)
                val startedForeground = startForegroundSafely(notification)
                if (!startedForeground) {
                    shutdownService()
                    return START_NOT_STICKY
                }
                runningFlag.set(true)
                if (holdWakeLock) {
                    acquireOrRefreshPartialWakeLock()
                } else {
                    releasePartialWakeLock()
                }
                return START_NOT_STICKY
            }
        }
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        // Android 15+ dataSync FGS time limit safety callback: clean shutdown instead of OS crash
        shutdownService()
    }

    override fun onDestroy() {
        if (activeInstanceRef?.get() === this) {
            activeInstanceRef = null
        }
        runningFlag.set(false)
        currentPcName = null
        currentStatusText = null
        releasePartialWakeLock()
        super.onDestroy()
    }

    private fun shutdownService() {
        if (activeInstanceRef?.get() === this) {
            activeInstanceRef = null
        }
        runningFlag.set(false)
        currentPcName = null
        currentStatusText = null
        releasePartialWakeLock()
        runCatching {
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        }
        stopSelf()
    }

    private fun applyInPlaceUpdate(pcName: String, statusText: String, holdWakeLock: Boolean) {
        if (!runningFlag.get()) return
        currentPcName = pcName
        currentStatusText = statusText
        runCatching {
            val mgr = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
            mgr?.notify(NOTIFICATION_ID, buildNotification(pcName, statusText))
        }
        if (holdWakeLock) {
            acquireOrRefreshPartialWakeLock()
        } else {
            releasePartialWakeLock()
        }
    }

    private fun runOnMainOrDirect(block: () -> Unit) {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            block()
        } else {
            mainHandler.post(block)
        }
    }

    private fun startForegroundSafely(notification: Notification): Boolean {
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                ServiceCompat.startForeground(
                    this,
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
                )
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
            true
        }.getOrDefault(false)
    }

    private fun acquireOrRefreshPartialWakeLock() {
        runCatching {
            val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return
            val existing = wakeLock
            val lock = existing ?: pm.newWakeLock(
                PowerManager.PARTIAL_WAKE_LOCK,
                WAKELOCK_TAG
            ).apply {
                setReferenceCounted(false)
                wakeLock = this
            }
            lock.acquire(WAKELOCK_LEASE_MS)
            wakeLockHeldFlag.set(true)
        }
    }

    private fun releasePartialWakeLock() {
        runCatching {
            wakeLock?.let { lock ->
                if (lock.isHeld) {
                    lock.release()
                }
            }
        }
        wakeLock = null
        wakeLockHeldFlag.set(false)
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val mgr = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
            val existing = mgr.getNotificationChannel(CHANNEL_ID)
            if (existing == null) {
                val channel = NotificationChannel(
                    CHANNEL_ID,
                    "NEXUS 296 Active Connection",
                    NotificationManager.IMPORTANCE_LOW
                ).apply {
                    description = "Keeps your encrypted NEXUS 296 remote PC session active while the screen is off."
                    setShowBadge(false)
                }
                mgr.createNotificationChannel(channel)
            }
        }
    }

    private fun buildNotification(pcName: String, statusText: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPendingIntent = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val disconnectIntent = Intent(this, NexusConnectionService::class.java).apply {
            action = ACTION_DISCONNECT_FROM_NOTIFICATION
        }
        val disconnectPendingIntent = PendingIntent.getService(
            this,
            1,
            disconnectIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle("NEXUS 296 • $pcName")
            .setContentText(statusText)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setContentIntent(openPendingIntent)
            .addAction(0, "Disconnect", disconnectPendingIntent)
            .build()
    }

    companion object {
        const val CHANNEL_ID = "nexus_296_connection"
        const val NOTIFICATION_ID = 2961
        const val ACTION_START_OR_UPDATE = "com.example.service.ACTION_START_OR_UPDATE"
        const val ACTION_STOP = "com.example.service.ACTION_STOP"
        const val ACTION_REFRESH_WAKELOCK = "com.example.service.ACTION_REFRESH_WAKELOCK"
        const val ACTION_DISCONNECT_FROM_NOTIFICATION = "com.example.service.ACTION_DISCONNECT_FROM_NOTIFICATION"
        const val EXTRA_PC_NAME = "extra_pc_name"
        const val EXTRA_STATUS_TEXT = "extra_status_text"
        const val EXTRA_HOLD_WAKELOCK = "extra_hold_wakelock"

        private const val WAKELOCK_TAG = "nexus296:ActiveSessionWakeLock"
        private const val WAKELOCK_LEASE_MS = 10L * 60L * 1000L // Bounded 10-minute lease refreshed on heartbeat

        private val runningFlag = AtomicBoolean(false)
        private val wakeLockHeldFlag = AtomicBoolean(false)
        @Volatile private var activeInstanceRef: WeakReference<NexusConnectionService>? = null
        @Volatile var currentPcName: String? = null
            private set
        @Volatile var currentStatusText: String? = null
            private set

        fun isServiceRunning(): Boolean = runningFlag.get()
        fun isWakeLockHeld(): Boolean = wakeLockHeldFlag.get()

        /**
         * Refreshes the bounded partial wake lock directly on the running service instance
         * without invoking [Context.startService] (prohibited from background on Android 8+/12+).
         */
        fun refreshWakeLockInPlace(): Boolean {
            val service = activeInstanceRef?.get() ?: return false
            if (!runningFlag.get()) return false
            service.acquireOrRefreshPartialWakeLock()
            return true
        }

        /**
         * Updates the ongoing foreground notification and wake-lock state directly on the
         * already-running service instance without triggering a background service start.
         */
        fun updateNotificationInPlace(pcName: String, statusText: String, holdWakeLock: Boolean): Boolean {
            val service = activeInstanceRef?.get() ?: return false
            if (!runningFlag.get()) return false
            service.runOnMainOrDirect {
                service.applyInPlaceUpdate(pcName, statusText, holdWakeLock)
            }
            return true
        }

        /**
         * Cleanly stops the running foreground service and releases its wake lock in-place
         * without invoking [Context.startService].
         */
        fun stopInPlace(): Boolean {
            val service = activeInstanceRef?.get() ?: return false
            service.runOnMainOrDirect {
                service.shutdownService()
            }
            return true
        }

        internal fun resetStateForTests() {
            activeInstanceRef = null
            runningFlag.set(false)
            wakeLockHeldFlag.set(false)
            currentPcName = null
            currentStatusText = null
        }
    }
}
