package com.example.ui.components

import android.graphics.SurfaceTexture
import android.view.Surface
import android.view.TextureView
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.viewinterop.AndroidView
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Hardware-backed video rendering surface backed by Android `TextureView` + `SurfaceTexture`
 * -> `Surface` -> `MediaCodec` (`video/avc`).
 *
 * Uses `ContentScale.Fit` letterbox geometry matching `DesktopCoordinateMapper` and applies
 * Compose `graphicsLayer` zoom/pan cleanly inside `clipToBounds()` so hardware video never
 * bleeds outside floating toolbars or docked keyboards.
 */
@Composable
fun H264VideoSurface(
    videoWidth: Int,
    videoHeight: Int,
    zoom: Float,
    panX: Float,
    panY: Float,
    onSurfaceAvailable: (Surface) -> Unit,
    onSurfaceDestroyed: () -> Unit,
    modifier: Modifier = Modifier,
    testTag: String = "h264_video_surface"
) {
    val latestAvailable by rememberUpdatedState(onSurfaceAvailable)
    val latestDestroyed by rememberUpdatedState(onSurfaceDestroyed)
    val destroyDispatched = remember { AtomicBoolean(true) }

    fun dispatchDestroyOnce() {
        if (destroyDispatched.compareAndSet(false, true)) {
            latestDestroyed()
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            dispatchDestroyOnce()
        }
    }

    val safeW = videoWidth.takeIf { it > 0 } ?: 1280
    val safeH = videoHeight.takeIf { it > 0 } ?: 720
    val videoAspect = safeW.toFloat() / safeH.toFloat()

    BoxWithConstraints(
        contentAlignment = Alignment.Center,
        modifier = modifier
            .fillMaxSize()
            .clipToBounds()
    ) {
        val availW = maxWidth
        val availH = maxHeight
        val viewportAspect = if (availH.value > 0f) availW.value / availH.value else videoAspect
        val (fittedW, fittedH) = if (viewportAspect > videoAspect) {
            val h = availH
            val w = h * videoAspect
            w to h
        } else {
            val w = availW
            val h = w / videoAspect
            w to h
        }

        Box(
            modifier = Modifier
                .size(fittedW, fittedH)
                .graphicsLayer {
                    val z = zoom.coerceAtLeast(1f)
                    scaleX = z
                    scaleY = z
                    translationX = panX
                    translationY = panY
                }
        ) {
            AndroidView(
                modifier = Modifier
                    .fillMaxSize()
                    .testTag(testTag),
                factory = { ctx ->
                    TextureView(ctx).apply {
                        isOpaque = false
                        var boundSurface: Surface? = null
                        surfaceTextureListener = object : TextureView.SurfaceTextureListener {
                            override fun onSurfaceTextureAvailable(
                                surfaceTexture: SurfaceTexture,
                                width: Int,
                                height: Int
                            ) {
                                boundSurface?.release()
                                val s = Surface(surfaceTexture)
                                boundSurface = s
                                destroyDispatched.set(false)
                                latestAvailable(s)
                            }

                            override fun onSurfaceTextureSizeChanged(
                                surfaceTexture: SurfaceTexture,
                                width: Int,
                                height: Int
                            ) = Unit

                            override fun onSurfaceTextureDestroyed(surfaceTexture: SurfaceTexture): Boolean {
                                dispatchDestroyOnce()
                                boundSurface?.release()
                                boundSurface = null
                                return true
                            }

                            override fun onSurfaceTextureUpdated(surfaceTexture: SurfaceTexture) = Unit
                        }
                    }
                }
            )
        }
    }
}
