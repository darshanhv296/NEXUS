package com.example.control

import kotlin.math.abs
import kotlin.math.hypot

/**
 * Callbacks invoked by [TouchpadGestureEngine] for laptop-grade touchpad gestures.
 */
interface TouchpadGestureListener {
    fun onMove(dx: Float, dy: Float, pointerX: Float, pointerY: Float)
    fun onLeftClick(x: Float, y: Float)
    fun onDoubleClick(x: Float, y: Float)
    fun onRightClick(x: Float, y: Float)
    fun onDragStart(x: Float, y: Float)
    fun onDragMove(dx: Float, dy: Float, x: Float, y: Float)
    fun onDragEnd(x: Float, y: Float)
    fun onScroll(dx: Float, dy: Float)
}

/**
 * Deterministic laptop-style touchpad gesture recognizer supporting:
 * - Single tap -> left click (deferred briefly when [doubleTapEnabled] is true so double-tap never sends duplicate left clicks)
 * - Double tap -> double click
 * - One-finger movement -> smooth linear cursor movement
 * - Two-finger vertical movement -> vertical scroll
 * - Two-finger horizontal movement -> horizontal scroll
 * - Two-finger tap -> right-click
 * - Long press (stationary) -> right-click
 * - Long press + drag movement -> drag and drop (left button down -> move -> guaranteed left button up)
 *
 * Designed as a pure Kotlin state machine so Compose pointer loops and JVM unit tests share identical behavior.
 */
class TouchpadGestureEngine(
    private val listener: TouchpadGestureListener,
    private val tapSlopPx: Float = 14f,
    private val doubleTapWindowMs: Long = 230L,
    private val doubleTapSlopPx: Float = 48f,
    private val longPressTimeoutMs: Long = 450L,
    private val twoFingerTapMaxMs: Long = 280L,
    private val scrollDeadzonePx: Float = 4f
) {
    private enum class Mode {
        IDLE,
        ONE_FINGER_DOWN,
        ONE_FINGER_MOVE,
        LONG_PRESS_READY,
        LONG_PRESS_DRAG,
        TWO_FINGER_DOWN,
        TWO_FINGER_SCROLL
    }

    private var mode: Mode = Mode.IDLE
    private var downTimeMs: Long = 0L
    private var downX: Float = 0f
    private var downY: Float = 0f
    private var lastX: Float = 0f
    private var lastY: Float = 0f
    private var twoFingerStartCentroidX: Float = 0f
    private var twoFingerStartCentroidY: Float = 0f
    private var twoFingerLastCentroidX: Float = 0f
    private var twoFingerLastCentroidY: Float = 0f

    // Pending single-tap disambiguation so double-tap never emits an accidental single-click first
    private var pendingTapActive: Boolean = false
    private var pendingTapTimeMs: Long = 0L
    private var pendingTapX: Float = 0f
    private var pendingTapY: Float = 0f

    var tapToClickEnabled: Boolean = true
    var isDragging: Boolean = false
        private set

    fun hasPendingSingleTap(): Boolean = pendingTapActive

    fun isLongPressActive(): Boolean = mode == Mode.LONG_PRESS_READY || mode == Mode.LONG_PRESS_DRAG

    /**
     * Call when the first pointer touches down.
     */
    fun onPrimaryDown(x: Float, y: Float, nowMs: Long) {
        if (pendingTapActive) {
            val dt = nowMs - pendingTapTimeMs
            val dist = hypot((x - pendingTapX).toDouble(), (y - pendingTapY).toDouble()).toFloat()
            if (dt > doubleTapWindowMs || dist > doubleTapSlopPx) {
                flushPendingSingleTap()
            }
        }
        mode = Mode.ONE_FINGER_DOWN
        downTimeMs = nowMs
        downX = x
        downY = y
        lastX = x
        lastY = y
    }

    /**
     * Call when a second pointer touches down (transitions cleanly to two-finger gesture).
     */
    fun onSecondaryDown(centroidX: Float, centroidY: Float, nowMs: Long) {
        if (isDragging) {
            finishDrag(lastX, lastY)
        }
        // Cancel pending single tap if user immediately placed two fingers
        pendingTapActive = false
        mode = Mode.TWO_FINGER_DOWN
        downTimeMs = nowMs
        twoFingerStartCentroidX = centroidX
        twoFingerStartCentroidY = centroidY
        twoFingerLastCentroidX = centroidX
        twoFingerLastCentroidY = centroidY
    }

    /**
     * Call when the long-press timer fires while 1 finger is still stationary.
     */
    fun onLongPressTimerFired(nowMs: Long): Boolean {
        if (mode == Mode.ONE_FINGER_DOWN && (nowMs - downTimeMs) >= longPressTimeoutMs) {
            pendingTapActive = false
            mode = Mode.LONG_PRESS_READY
            return true
        }
        return false
    }

    /**
     * Call on one-finger pointer movement.
     */
    fun onPrimaryMove(x: Float, y: Float, nowMs: Long) {
        val dx = x - lastX
        val dy = y - lastY
        val distFromDown = hypot((x - downX).toDouble(), (y - downY).toDouble()).toFloat()

        when (mode) {
            Mode.ONE_FINGER_DOWN -> {
                if (distFromDown >= tapSlopPx) {
                    if (pendingTapActive) {
                        flushPendingSingleTap()
                    }
                    mode = Mode.ONE_FINGER_MOVE
                    listener.onMove(x - downX, y - downY, x, y)
                }
            }
            Mode.ONE_FINGER_MOVE -> {
                if (dx != 0f || dy != 0f) {
                    listener.onMove(dx, dy, x, y)
                }
            }
            Mode.LONG_PRESS_READY -> {
                if (distFromDown >= tapSlopPx) {
                    mode = Mode.LONG_PRESS_DRAG
                    isDragging = true
                    listener.onDragStart(downX, downY)
                    listener.onDragMove(x - downX, y - downY, x, y)
                }
            }
            Mode.LONG_PRESS_DRAG -> {
                if (dx != 0f || dy != 0f) {
                    listener.onDragMove(dx, dy, x, y)
                }
            }
            else -> Unit
        }
        lastX = x
        lastY = y
    }

    /**
     * Call on two-finger centroid movement (vertical or horizontal scroll).
     */
    fun onTwoFingerMove(centroidX: Float, centroidY: Float) {
        if (mode != Mode.TWO_FINGER_DOWN && mode != Mode.TWO_FINGER_SCROLL) return
        val totalDx = centroidX - twoFingerStartCentroidX
        val totalDy = centroidY - twoFingerStartCentroidY
        val dx = centroidX - twoFingerLastCentroidX
        val dy = centroidY - twoFingerLastCentroidY

        if (mode == Mode.TWO_FINGER_DOWN) {
            if (hypot(totalDx.toDouble(), totalDy.toDouble()).toFloat() >= tapSlopPx) {
                mode = Mode.TWO_FINGER_SCROLL
            }
        }
        if (mode == Mode.TWO_FINGER_SCROLL) {
            val emitDx = if (abs(dx) >= scrollDeadzonePx || abs(totalDx) > abs(totalDy) * 1.4f) dx else 0f
            val emitDy = if (abs(dy) >= scrollDeadzonePx || abs(totalDy) >= abs(totalDx)) dy else 0f
            if (emitDx != 0f || emitDy != 0f) {
                listener.onScroll(emitDx, emitDy)
            }
        }
        twoFingerLastCentroidX = centroidX
        twoFingerLastCentroidY = centroidY
    }

    /**
     * Call when all pointers lift cleanly.
     */
    fun onAllPointersUp(x: Float, y: Float, nowMs: Long) {
        when (mode) {
            Mode.ONE_FINGER_DOWN -> {
                val heldDuration = nowMs - downTimeMs
                if (heldDuration >= longPressTimeoutMs) {
                    pendingTapActive = false
                    listener.onRightClick(x, y)
                } else if (tapToClickEnabled) {
                    if (pendingTapActive) {
                        val dt = nowMs - pendingTapTimeMs
                        val dist = hypot((x - pendingTapX).toDouble(), (y - pendingTapY).toDouble()).toFloat()
                        if (dt <= doubleTapWindowMs && dist <= doubleTapSlopPx) {
                            pendingTapActive = false
                            listener.onDoubleClick(x, y)
                        } else {
                            flushPendingSingleTap()
                            armPendingSingleTap(x, y, nowMs)
                        }
                    } else {
                        armPendingSingleTap(x, y, nowMs)
                    }
                }
            }
            Mode.LONG_PRESS_READY -> {
                listener.onRightClick(x, y)
            }
            Mode.LONG_PRESS_DRAG -> {
                finishDrag(x, y)
            }
            Mode.TWO_FINGER_DOWN -> {
                val duration = nowMs - downTimeMs
                if (duration <= twoFingerTapMaxMs) {
                    listener.onRightClick(twoFingerStartCentroidX, twoFingerStartCentroidY)
                }
            }
            else -> Unit
        }
        mode = Mode.IDLE
    }

    /**
     * Call when the double-tap disambiguation window expires without a second tap.
     */
    fun onDoubleTapWindowExpired(nowMs: Long): Boolean {
        if (pendingTapActive && (nowMs - pendingTapTimeMs) >= doubleTapWindowMs) {
            flushPendingSingleTap()
            return true
        }
        return false
    }

    /**
     * Call on pointer cancellation, screen exit, focus loss, or disconnect.
     * Guarantees drag-end (button-up) is emitted if a drag was in progress.
     */
    fun cancelAndRelease() {
        pendingTapActive = false
        if (isDragging) {
            finishDrag(lastX, lastY)
        }
        mode = Mode.IDLE
    }

    private fun armPendingSingleTap(x: Float, y: Float, nowMs: Long) {
        pendingTapActive = true
        pendingTapTimeMs = nowMs
        pendingTapX = x
        pendingTapY = y
    }

    private fun flushPendingSingleTap() {
        if (!pendingTapActive) return
        val tx = pendingTapX
        val ty = pendingTapY
        pendingTapActive = false
        listener.onLeftClick(tx, ty)
    }

    private fun finishDrag(x: Float, y: Float) {
        isDragging = false
        listener.onDragEnd(x, y)
    }
}
