package com.example.control

import com.example.protocol.MonitorInfo
import kotlin.math.roundToInt

data class PcPoint(val x: Int, val y: Int)

/**
 * Maps Android viewport touch coordinates to exact physical Windows monitor coordinates.
 *
 * Accounts for:
 * - Fitted aspect-ratio letterboxing (`ContentScale.Fit`)
 * - Interactive pinch zoom (`zoom >= 1.0f`) centered on viewport
 * - Interactive pan offset (`panX`, `panY`) in viewport pixels
 * - Target monitor physical dimensions (`widthPx`, `heightPx`)
 * - Multi-monitor virtual desktop offsets including negative coordinates (`originX`, `originY`)
 */
object DesktopCoordinateMapper {

    fun mapTouchToPc(
        touchX: Float,
        touchY: Float,
        viewportWidth: Float,
        viewportHeight: Float,
        monitor: MonitorInfo,
        zoom: Float = 1.0f,
        panX: Float = 0f,
        panY: Float = 0f
    ): PcPoint? {
        if (viewportWidth <= 0f || viewportHeight <= 0f || monitor.widthPx <= 0 || monitor.heightPx <= 0) {
            return null
        }

        val safeZoom = zoom.coerceAtLeast(1.0f)

        // Compute the base letterboxed rectangle (at zoom = 1.0) inside the viewport
        val monitorAspect = monitor.widthPx.toFloat() / monitor.heightPx.toFloat()
        val viewportAspect = viewportWidth / viewportHeight

        val fittedWidth: Float
        val fittedHeight: Float
        if (viewportAspect > monitorAspect) {
            // Pillarbox (bars on left/right)
            fittedHeight = viewportHeight
            fittedWidth = fittedHeight * monitorAspect
        } else {
            // Letterbox (bars on top/bottom)
            fittedWidth = viewportWidth
            fittedHeight = fittedWidth / monitorAspect
        }

        val baseLeft = (viewportWidth - fittedWidth) / 2f
        val baseTop = (viewportHeight - fittedHeight) / 2f

        // Undo zoom (centered on viewport center) and pan transform:
        // screenPos = center + (basePos - center) * zoom + pan
        // => basePos = center + (screenPos - pan - center) / zoom
        val centerX = viewportWidth / 2f
        val centerY = viewportHeight / 2f

        val unzoomedX = centerX + (touchX - panX - centerX) / safeZoom
        val unzoomedY = centerY + (touchY - panY - centerY) / safeZoom

        val normX = ((unzoomedX - baseLeft) / fittedWidth).coerceIn(0f, 1f)
        val normY = ((unzoomedY - baseTop) / fittedHeight).coerceIn(0f, 1f)

        val maxX = monitor.originX + monitor.widthPx - 1
        val maxY = monitor.originY + monitor.heightPx - 1

        val pcX = (monitor.originX + normX * (monitor.widthPx - 1)).roundToInt()
            .coerceIn(monitor.originX, maxX)
        val pcY = (monitor.originY + normY * (monitor.heightPx - 1)).roundToInt()
            .coerceIn(monitor.originY, maxY)

        return PcPoint(pcX, pcY)
    }

    /**
     * Inverse mapping from physical PC monitor coordinates to Android viewport coordinates,
     * accounting for letterboxing/pillarboxing, zoom, and pan.
     */
    fun mapPcToViewport(
        pcX: Int,
        pcY: Int,
        viewportWidth: Float,
        viewportHeight: Float,
        monitor: MonitorInfo,
        zoom: Float = 1.0f,
        panX: Float = 0f,
        panY: Float = 0f
    ): Pair<Float, Float>? {
        if (viewportWidth <= 0f || viewportHeight <= 0f || monitor.widthPx <= 0 || monitor.heightPx <= 0) {
            return null
        }
        val safeZoom = zoom.coerceAtLeast(1.0f)
        val monitorAspect = monitor.widthPx.toFloat() / monitor.heightPx.toFloat()
        val viewportAspect = viewportWidth / viewportHeight

        val fittedWidth: Float
        val fittedHeight: Float
        if (viewportAspect > monitorAspect) {
            fittedHeight = viewportHeight
            fittedWidth = fittedHeight * monitorAspect
        } else {
            fittedWidth = viewportWidth
            fittedHeight = fittedWidth / monitorAspect
        }

        val baseLeft = (viewportWidth - fittedWidth) / 2f
        val baseTop = (viewportHeight - fittedHeight) / 2f

        val denomX = (monitor.widthPx - 1).coerceAtLeast(1).toFloat()
        val denomY = (monitor.heightPx - 1).coerceAtLeast(1).toFloat()
        val normX = ((pcX - monitor.originX) / denomX).coerceIn(0f, 1f)
        val normY = ((pcY - monitor.originY) / denomY).coerceIn(0f, 1f)

        val baseX = baseLeft + normX * fittedWidth
        val baseY = baseTop + normY * fittedHeight

        val centerX = viewportWidth / 2f
        val centerY = viewportHeight / 2f
        val screenX = centerX + (baseX - centerX) * safeZoom + panX
        val screenY = centerY + (baseY - centerY) * safeZoom + panY
        return screenX to screenY
    }

    /**
     * Clamps pan offsets so the zoomed desktop cannot be panned completely off-screen.
     */
    fun clampPan(
        panX: Float,
        panY: Float,
        viewportWidth: Float,
        viewportHeight: Float,
        zoom: Float
    ): Pair<Float, Float> {
        val safeZoom = zoom.coerceAtLeast(1.0f)
        val maxPanX = (viewportWidth * (safeZoom - 1f)) / 2f
        val maxPanY = (viewportHeight * (safeZoom - 1f)) / 2f
        return panX.coerceIn(-maxPanX, maxPanX) to panY.coerceIn(-maxPanY, maxPanY)
    }

    /**
     * Maps an Android touch coordinate inside an Application Mode live window viewport
     * (rendered with `ContentScale.Fit` plus optional zoom/pan) into exact target-window
     * coordinates and, when `windowLeft`/`windowTop` metadata is provided by the PC Agent,
     * into absolute Windows virtual-desktop coordinates (`screenX`, `screenY`).
     *
     * Returns `null` when the touch falls outside the displayed image rectangle (i.e. inside
     * letterbox/pillarbox bars) or when image/viewport dimensions are invalid.
     */
    fun mapTouchToWindow(
        touchX: Float,
        touchY: Float,
        viewportWidth: Float,
        viewportHeight: Float,
        imageWidth: Int,
        imageHeight: Int,
        windowLeft: Int? = null,
        windowTop: Int? = null,
        windowWidth: Int? = null,
        windowHeight: Int? = null,
        zoom: Float = 1.0f,
        panX: Float = 0f,
        panY: Float = 0f
    ): WindowTouchMapping? {
        val srcW = imageWidth.takeIf { it > 0 } ?: windowWidth?.takeIf { it > 0 } ?: return null
        val srcH = imageHeight.takeIf { it > 0 } ?: windowHeight?.takeIf { it > 0 } ?: return null
        if (viewportWidth <= 0f || viewportHeight <= 0f) return null

        val safeZoom = zoom.coerceAtLeast(1.0f)
        val imageAspect = srcW.toFloat() / srcH.toFloat()
        val viewportAspect = viewportWidth / viewportHeight

        val fittedWidth: Float
        val fittedHeight: Float
        if (viewportAspect > imageAspect) {
            // Pillarbox (bars left/right)
            fittedHeight = viewportHeight
            fittedWidth = fittedHeight * imageAspect
        } else {
            // Letterbox (bars top/bottom)
            fittedWidth = viewportWidth
            fittedHeight = fittedWidth / imageAspect
        }

        val baseLeft = (viewportWidth - fittedWidth) / 2f
        val baseTop = (viewportHeight - fittedHeight) / 2f

        val centerX = viewportWidth / 2f
        val centerY = viewportHeight / 2f
        val unzoomedX = centerX + (touchX - panX - centerX) / safeZoom
        val unzoomedY = centerY + (touchY - panY - centerY) / safeZoom

        // Reject touches strictly outside the displayed application image (black letterbox/pillarbox areas)
        if (unzoomedX < baseLeft || unzoomedX > baseLeft + fittedWidth ||
            unzoomedY < baseTop || unzoomedY > baseTop + fittedHeight
        ) {
            return null
        }

        val normX = ((unzoomedX - baseLeft) / fittedWidth).coerceIn(0f, 1f)
        val normY = ((unzoomedY - baseTop) / fittedHeight).coerceIn(0f, 1f)

        val targetW = windowWidth?.takeIf { it > 0 } ?: srcW
        val targetH = windowHeight?.takeIf { it > 0 } ?: srcH
        val maxWinX = (targetW - 1).coerceAtLeast(0)
        val maxWinY = (targetH - 1).coerceAtLeast(0)

        val winX = (normX * maxWinX).roundToInt().coerceIn(0, maxWinX)
        val winY = (normY * maxWinY).roundToInt().coerceAtLeast(0).coerceAtMost(maxWinY)

        val hasOrigin = windowLeft != null && windowTop != null
        val screenX = if (windowLeft != null && windowTop != null) windowLeft + winX else null
        val screenY = if (windowLeft != null && windowTop != null) windowTop + winY else null

        return WindowTouchMapping(
            windowX = winX,
            windowY = winY,
            screenX = screenX,
            screenY = screenY,
            hasWindowOrigin = hasOrigin,
            normalizedX = normX,
            normalizedY = normY
        )
    }
}

data class WindowTouchMapping(
    val windowX: Int,
    val windowY: Int,
    val screenX: Int?,
    val screenY: Int?,
    val hasWindowOrigin: Boolean,
    val normalizedX: Float,
    val normalizedY: Float
)
