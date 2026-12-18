package com.example.control

import com.example.protocol.ProtocolConfig
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.abs
import kotlin.math.roundToInt

sealed class PendingPointerUpdate {
    data class Relative(val dx: Float, val dy: Float) : PendingPointerUpdate()
    data class Absolute(val x: Int, val y: Int, val monitorId: String) : PendingPointerUpdate()
}

data class InputMetricsSnapshot(
    val configuredHz: Int = ProtocolConfig.DEFAULT_MOUSE_UPDATE_HZ,
    val measuredFlushHz: Double = 0.0,
    val enqueuedMoves: Long = 0L,
    val flushedMoves: Long = 0L,
    val deferredMoves: Long = 0L
)

/**
 * High-performance input coalescer & held-state safety manager aligned with REMOTE296 v2.0
 * PC agent actions (`gateway/local_adapter.py`):
 * - `mouse.move`, `mouse.move_relative`, `mouse.click`, `mouse.double_click`,
 *   `mouse.press`, `mouse.release`, `mouse.scroll`, `mouse.drag`, `mouse.release_all`
 * - `keyboard.type`, `keyboard.press`, `keyboard.release`, `keyboard.shortcut`, `keyboard.release_all`
 */
class RemoteInputController(
    private val scope: CoroutineScope,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val dispatchAction: (action: String, params: Map<String, Any?>) -> Boolean
) {
    private val moveLock = Any()
    private val dispatchLock = Any()
    private var pendingMoveMode: Int = MOVE_NONE
    private var pendingRelDx: Float = 0f
    private var pendingRelDy: Float = 0f
    private var pendingAbsX: Int = 0
    private var pendingAbsY: Int = 0
    private var pendingAbsMonitorId: String = ""

    private val heldMouseButtons = LinkedHashSet<String>()
    private val heldModifiers = LinkedHashSet<String>()

    private val enqueuedMoveCounter = AtomicLong(0L)
    private val flushedMoveCounter = AtomicLong(0L)
    private val deferredMoveCounter = AtomicLong(0L)

    @Volatile
    private var rateWindowStartNs: Long = System.nanoTime()
    private val rateWindowCount = AtomicLong(0L)
    @Volatile
    private var lastMeasuredFlushHz: Double = 0.0

    @Volatile
    private var updateRateHz: Int = ProtocolConfig.DEFAULT_MOUSE_UPDATE_HZ

    @Volatile
    private var flushJob: Job? = null

    @Volatile
    private var lastKeyPressKey: String? = null
    @Volatile
    private var lastKeyPressTimeMs: Long = 0L

    private var scrollAccumX: Float = 0f
    private var scrollAccumY: Float = 0f

    fun setUpdateRateHz(hz: Int) {
        updateRateHz = hz.coerceIn(ProtocolConfig.MIN_MOUSE_UPDATE_HZ, ProtocolConfig.MAX_MOUSE_UPDATE_HZ)
    }

    fun getUpdateRateHz(): Int = updateRateHz

    fun getMetricsSnapshot(): InputMetricsSnapshot = InputMetricsSnapshot(
        configuredHz = updateRateHz,
        measuredFlushHz = lastMeasuredFlushHz,
        enqueuedMoves = enqueuedMoveCounter.get(),
        flushedMoves = flushedMoveCounter.get(),
        deferredMoves = deferredMoveCounter.get()
    )

    fun startMoveCoalescer() {
        if (flushJob?.isActive == true) return
        rateWindowStartNs = System.nanoTime()
        rateWindowCount.set(0L)
        flushJob = scope.launch {
            var nextDeadlineNs = System.nanoTime()
            while (isActive) {
                val hz = updateRateHz.coerceIn(ProtocolConfig.MIN_MOUSE_UPDATE_HZ, ProtocolConfig.MAX_MOUSE_UPDATE_HZ)
                val intervalNs = 1_000_000_000L / hz
                nextDeadlineNs += intervalNs
                val nowNs = System.nanoTime()
                if (nextDeadlineNs < nowNs - intervalNs) {
                    nextDeadlineNs = nowNs + intervalNs
                }
                val waitMs = ((nextDeadlineNs - nowNs) / 1_000_000L).coerceAtLeast(1L)
                delay(waitMs)
                if (isActive) {
                    flushPendingMove()
                }
            }
        }
    }

    fun stopMoveCoalescer() {
        flushJob?.cancel()
        flushJob = null
        synchronized(moveLock) {
            pendingMoveMode = MOVE_NONE
            pendingRelDx = 0f
            pendingRelDy = 0f
        }
    }

    fun enqueueRelativeMove(dx: Float, dy: Float) {
        if (dx == 0f && dy == 0f) return
        enqueuedMoveCounter.incrementAndGet()
        synchronized(moveLock) {
            if (pendingMoveMode == MOVE_RELATIVE) {
                pendingRelDx += dx
                pendingRelDy += dy
            } else {
                pendingMoveMode = MOVE_RELATIVE
                pendingRelDx = dx
                pendingRelDy = dy
            }
        }
        if (flushJob?.isActive != true) {
            startMoveCoalescer()
        }
    }

    fun enqueueAbsoluteMove(x: Int, y: Int, monitorId: String) {
        enqueuedMoveCounter.incrementAndGet()
        synchronized(moveLock) {
            pendingMoveMode = MOVE_ABSOLUTE
            pendingAbsX = x
            pendingAbsY = y
            pendingAbsMonitorId = monitorId
            pendingRelDx = 0f
            pendingRelDy = 0f
        }
        if (flushJob?.isActive != true) {
            startMoveCoalescer()
        }
    }

    fun flushPendingMove(): Boolean = synchronized(dispatchLock) {
        flushPendingMoveLocked()
    }

    private fun flushPendingMoveLocked(): Boolean {
        var mode = MOVE_NONE
        var relDx = 0f
        var relDy = 0f
        var absX = 0
        var absY = 0
        var absMon = ""
        synchronized(moveLock) {
            mode = pendingMoveMode
            if (mode == MOVE_NONE) return false
            if (mode == MOVE_RELATIVE) {
                relDx = pendingRelDx
                relDy = pendingRelDy
                val ix = relDx.roundToInt()
                val iy = relDy.roundToInt()
                if (ix == 0 && iy == 0) {
                    if (abs(relDx) < 0.001f && abs(relDy) < 0.001f) {
                        pendingMoveMode = MOVE_NONE
                        pendingRelDx = 0f
                        pendingRelDy = 0f
                    }
                    return false
                }
                pendingRelDx = relDx - ix
                pendingRelDy = relDy - iy
                if (abs(pendingRelDx) < 0.001f && abs(pendingRelDy) < 0.001f) {
                    pendingMoveMode = MOVE_NONE
                    pendingRelDx = 0f
                    pendingRelDy = 0f
                }
                relDx = ix.toFloat()
                relDy = iy.toFloat()
            } else {
                absX = pendingAbsX
                absY = pendingAbsY
                absMon = pendingAbsMonitorId
                pendingMoveMode = MOVE_NONE
            }
        }

        val ok = when (mode) {
            MOVE_RELATIVE -> {
                val ix = relDx.toInt()
                val iy = relDy.toInt()
                val dispatched = dispatchAction(
                    ProtocolConfig.InnerAction.MOUSE_MOVE_RELATIVE,
                    mapOf("dx" to ix, "dy" to iy)
                )
                if (!dispatched && flushJob?.isActive == true) {
                    deferredMoveCounter.incrementAndGet()
                    synchronized(moveLock) {
                        if (pendingMoveMode == MOVE_NONE || pendingMoveMode == MOVE_RELATIVE) {
                            pendingMoveMode = MOVE_RELATIVE
                            pendingRelDx += ix
                            pendingRelDy += iy
                        }
                    }
                }
                dispatched
            }
            MOVE_ABSOLUTE -> {
                val dispatched = dispatchAction(
                    ProtocolConfig.InnerAction.MOUSE_MOVE,
                    mapOf(
                        "x" to absX,
                        "y" to absY,
                        "screen_id" to parseScreenId(absMon)
                    )
                )
                if (!dispatched && flushJob?.isActive == true) {
                    deferredMoveCounter.incrementAndGet()
                    synchronized(moveLock) {
                        if (pendingMoveMode == MOVE_NONE) {
                            pendingMoveMode = MOVE_ABSOLUTE
                            pendingAbsX = absX
                            pendingAbsY = absY
                            pendingAbsMonitorId = absMon
                        }
                    }
                }
                dispatched
            }
            else -> false
        }

        if (ok) {
            flushedMoveCounter.incrementAndGet()
            recordFlushedRateSample()
        }
        return ok
    }

    private fun recordFlushedRateSample() {
        val count = rateWindowCount.incrementAndGet()
        val nowNs = System.nanoTime()
        val elapsedNs = nowNs - rateWindowStartNs
        if (elapsedNs >= 500_000_000L && count >= 1L) {
            lastMeasuredFlushHz = (count * 1_000_000_000.0) / elapsedNs.toDouble()
            rateWindowStartNs = nowNs
            rateWindowCount.set(0L)
        }
    }

    fun sendClick(
        button: String = "left",
        doubleClick: Boolean = false,
        x: Int? = null,
        y: Int? = null,
        screenId: Int = 0
    ): Boolean = synchronized(dispatchLock) {
        flushPendingMoveLocked()
        val action = if (doubleClick) {
            ProtocolConfig.InnerAction.MOUSE_DOUBLE_CLICK
        } else {
            ProtocolConfig.InnerAction.MOUSE_CLICK
        }
        val params = mutableMapOf<String, Any?>(
            "button" to button.lowercase(),
            "screen_id" to screenId
        )
        if (x != null && y != null) {
            params["x"] = x
            params["y"] = y
        }
        dispatchAction(action, params)
    }

    fun sendMouseButtonDown(button: String = "left", x: Int? = null, y: Int? = null, screenId: Int = 0): Boolean =
        synchronized(dispatchLock) {
            flushPendingMoveLocked()
            val normalizedBtn = button.lowercase()
            if (normalizedBtn in heldMouseButtons) return@synchronized true
            val params = mutableMapOf<String, Any?>(
                "button" to normalizedBtn,
                "screen_id" to screenId
            )
            if (x != null && y != null) {
                params["x"] = x
                params["y"] = y
            }
            val ok = dispatchAction(ProtocolConfig.InnerAction.MOUSE_PRESS, params)
            if (ok) heldMouseButtons.add(normalizedBtn)
            ok
        }

    fun sendMouseButtonUp(button: String = "left", x: Int? = null, y: Int? = null, screenId: Int = 0): Boolean =
        synchronized(dispatchLock) {
            flushPendingMoveLocked()
            val normalizedBtn = button.lowercase()
            heldMouseButtons.remove(normalizedBtn)
            val params = mutableMapOf<String, Any?>(
                "button" to normalizedBtn,
                "screen_id" to screenId
            )
            if (x != null && y != null) {
                params["x"] = x
                params["y"] = y
            }
            dispatchAction(ProtocolConfig.InnerAction.MOUSE_RELEASE, params)
        }

    fun sendDrag(
        startX: Int,
        startY: Int,
        endX: Int,
        endY: Int,
        button: String = "left",
        screenId: Int = 0,
        steps: Int = 10,
        durationSec: Double = 0.15
    ): Boolean = synchronized(dispatchLock) {
        flushPendingMoveLocked()
        dispatchAction(
            ProtocolConfig.InnerAction.MOUSE_DRAG,
            mapOf(
                "start_x" to startX,
                "start_y" to startY,
                "end_x" to endX,
                "end_y" to endY,
                "button" to button.lowercase(),
                "screen_id" to screenId,
                "steps" to steps,
                "duration_sec" to durationSec
            )
        )
    }

    fun sendScroll(dy: Int, dx: Int = 0): Boolean = synchronized(dispatchLock) {
        val clampedY = dy.coerceIn(-ProtocolConfig.MAX_SCROLL_NOTCHES, ProtocolConfig.MAX_SCROLL_NOTCHES)
        val clampedX = dx.coerceIn(-ProtocolConfig.MAX_SCROLL_NOTCHES, ProtocolConfig.MAX_SCROLL_NOTCHES)
        if (clampedY == 0 && clampedX == 0) return@synchronized false
        flushPendingMoveLocked()
        dispatchAction(
            ProtocolConfig.InnerAction.MOUSE_SCROLL,
            mapOf("delta_x" to clampedX, "delta_y" to clampedY)
        )
    }

    /**
     * Converts touchpad pixel movement into PC wheel notches using a fractional accumulator so
     * small gestures never truncate to zero. Applies [naturalScroll] inversion consistently to
     * both horizontal (`delta_x`) and vertical (`delta_y`) axes and clamps each outgoing delta
     * to the PC limit of +/- 50 notches.
     */
    fun sendTouchpadScroll(
        dxPx: Float,
        dyPx: Float,
        naturalScroll: Boolean,
        pixelsPerNotch: Float = ProtocolConfig.SCROLL_PIXELS_PER_NOTCH
    ): Boolean = synchronized(dispatchLock) {
        val step = pixelsPerNotch.coerceAtLeast(1f)
        val dir = if (naturalScroll) 1f else -1f
        scrollAccumX += (dxPx * dir) / step
        scrollAccumY += (dyPx * dir) / step

        val rawNotchesX = scrollAccumX.toInt()
        val rawNotchesY = scrollAccumY.toInt()
        if (rawNotchesX == 0 && rawNotchesY == 0) return@synchronized false

        scrollAccumX -= rawNotchesX
        scrollAccumY -= rawNotchesY

        val clampedX = rawNotchesX.coerceIn(-ProtocolConfig.MAX_SCROLL_NOTCHES, ProtocolConfig.MAX_SCROLL_NOTCHES)
        val clampedY = rawNotchesY.coerceIn(-ProtocolConfig.MAX_SCROLL_NOTCHES, ProtocolConfig.MAX_SCROLL_NOTCHES)
        flushPendingMoveLocked()
        dispatchAction(
            ProtocolConfig.InnerAction.MOUSE_SCROLL,
            mapOf("delta_x" to clampedX, "delta_y" to clampedY)
        )
    }

    /**
     * Sends explicit discrete scroll notches (e.g., scroll strip buttons), applying [naturalScroll]
     * consistently to both axes and clamping to +/- 50 notches (never raw Windows 120-unit wheel values).
     */
    fun sendScrollNotches(
        deltaYNotches: Int,
        deltaXNotches: Int = 0,
        naturalScroll: Boolean = true
    ): Boolean {
        val dir = if (naturalScroll) 1 else -1
        return sendScroll(dy = deltaYNotches * dir, dx = deltaXNotches * dir)
    }

    fun resetScrollAccumulator() = synchronized(dispatchLock) {
        scrollAccumX = 0f
        scrollAccumY = 0f
    }

    fun setModifierState(modifierKey: String, pressed: Boolean): Boolean = synchronized(dispatchLock) {
        val normKey = normalizeKeyName(modifierKey)
        if (normKey.isEmpty()) return@synchronized false
        if (pressed) {
            if (heldModifiers.add(normKey)) {
                flushPendingMoveLocked()
                dispatchAction(
                    ProtocolConfig.InnerAction.KEYBOARD_PRESS,
                    mapOf("key" to normKey, "hold" to true)
                )
            } else true
        } else {
            if (heldModifiers.remove(normKey)) {
                flushPendingMoveLocked()
                dispatchAction(
                    ProtocolConfig.InnerAction.KEYBOARD_RELEASE,
                    mapOf("key" to normKey)
                )
            } else true
        }
    }

    fun getHeldModifiers(): Set<String> = synchronized(dispatchLock) { heldModifiers.toSet() }

    fun getHeldMouseButtons(): Set<String> = synchronized(dispatchLock) { heldMouseButtons.toSet() }

    fun sendKeyPress(key: String, allowRapidRepeat: Boolean = false): Boolean = synchronized(dispatchLock) {
        val normKey = normalizeKeyName(key)
        if (normKey.isEmpty()) return@synchronized false
        val now = clockMs()
        if (!allowRapidRepeat && normKey == lastKeyPressKey && (now - lastKeyPressTimeMs) in 0L..KEY_BOUNCE_WINDOW_MS) {
            return@synchronized false
        }
        lastKeyPressKey = normKey
        lastKeyPressTimeMs = now
        flushPendingMoveLocked()
        val mods = heldModifiers.toList()
        if (mods.isNotEmpty()) {
            dispatchAction(
                ProtocolConfig.InnerAction.KEYBOARD_SHORTCUT,
                mapOf("keys" to (mods + normKey))
            )
        } else {
            dispatchAction(
                ProtocolConfig.InnerAction.KEYBOARD_PRESS,
                mapOf("key" to normKey, "hold" to false)
            )
        }
    }

    fun sendText(text: String): Boolean = synchronized(dispatchLock) {
        if (text.isEmpty()) return@synchronized false
        flushPendingMoveLocked()
        dispatchAction(
            ProtocolConfig.InnerAction.KEYBOARD_TYPE,
            mapOf("text" to text, "interval_sec" to 0.0)
        )
    }

    fun sendShortcut(combo: String): Boolean = synchronized(dispatchLock) {
        val keys = combo.split("+")
            .map { normalizeKeyName(it) }
            .filter { it.isNotEmpty() }
        if (keys.isEmpty()) return@synchronized false
        flushPendingMoveLocked()
        dispatchAction(
            ProtocolConfig.InnerAction.KEYBOARD_SHORTCUT,
            mapOf("keys" to keys)
        )
    }

    fun releaseAllHeldInputs(clearPendingMoves: Boolean = true) = synchronized(dispatchLock) {
        if (clearPendingMoves) {
            synchronized(moveLock) {
                pendingMoveMode = MOVE_NONE
                pendingRelDx = 0f
                pendingRelDy = 0f
            }
        }
        scrollAccumX = 0f
        scrollAccumY = 0f
        val buttonsToRelease = heldMouseButtons.toList()
        heldMouseButtons.clear()
        buttonsToRelease.forEach { button ->
            dispatchAction(ProtocolConfig.InnerAction.MOUSE_RELEASE, mapOf("button" to button))
        }
        if (buttonsToRelease.isNotEmpty()) {
            dispatchAction(ProtocolConfig.InnerAction.MOUSE_RELEASE_ALL, emptyMap())
        }
        val modsToRelease = heldModifiers.toList()
        heldModifiers.clear()
        modsToRelease.forEach { mod ->
            dispatchAction(ProtocolConfig.InnerAction.KEYBOARD_RELEASE, mapOf("key" to mod))
        }
        if (modsToRelease.isNotEmpty()) {
            dispatchAction(ProtocolConfig.InnerAction.KEYBOARD_RELEASE_ALL, emptyMap())
        }
    }

    private fun parseScreenId(monitorId: String): Int {
        return monitorId.trim().toIntOrNull()
            ?: Regex("""(\d+)""").find(monitorId)?.groupValues?.getOrNull(1)?.toIntOrNull()
            ?: 0
    }

    internal fun normalizeKeyName(raw: String): String {
        val trimmed = raw.trim().lowercase()
        return when (trimmed) {
            "control", "ctrl_l", "ctrl_r" -> "ctrl"
            "alt_l", "alt_r", "option" -> "alt"
            "shift_l", "shift_r" -> "shift"
            "return", "enter_key", "kp_enter" -> "enter"
            "escape" -> "esc"
            "bksp", "back", "backspace", "back_space" -> "backspace"
            "del", "delete", "forward_delete", "fwd_delete" -> "delete"
            "windows", "super", "meta", "win_l", "win_r" -> "win"
            "spacebar" -> "space"
            "pgup" -> "pageup"
            "pgdn" -> "pagedown"
            "ins" -> "insert"
            else -> trimmed
        }
    }

    companion object {
        const val KEY_BOUNCE_WINDOW_MS = 25L
        private const val MOVE_NONE = 0
        private const val MOVE_RELATIVE = 1
        private const val MOVE_ABSOLUTE = 2
    }
}
