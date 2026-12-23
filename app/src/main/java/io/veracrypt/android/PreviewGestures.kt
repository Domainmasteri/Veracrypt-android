package io.veracrypt.android

import android.view.GestureDetector
import android.view.MotionEvent
import android.view.ScaleGestureDetector
import android.view.ViewConfiguration
import android.widget.ImageView
import kotlin.math.abs
import kotlin.math.min

/** The parent clips the scaled image. Unzoomed horizontal gestures change the item. */
internal class PreviewGestures(private val image: ImageView, private val step: (Int) -> Unit) {
    private var zoom = 1f
    private var x = 0f
    private var y = 0f
    private var multiTouch = false
    private var startX = 0f
    private var startY = 0f

    fun reset() {
        zoom = 1f
        x = 0f
        y = 0f
        draw()
    }

    private fun draw() {
        val bitmap = image.drawable
        if (bitmap != null && bitmap.intrinsicWidth > 0 && bitmap.intrinsicHeight > 0) {
            val fit = min(image.width.toFloat() / bitmap.intrinsicWidth,
                image.height.toFloat() / bitmap.intrinsicHeight)
            val limitX = ((bitmap.intrinsicWidth * fit * zoom - image.width) / 2).coerceAtLeast(0f)
            val limitY = ((bitmap.intrinsicHeight * fit * zoom - image.height) / 2).coerceAtLeast(0f)
            x = x.coerceIn(-limitX, limitX)
            y = y.coerceIn(-limitY, limitY)
        }
        image.scaleX = zoom
        image.scaleY = zoom
        image.translationX = x
        image.translationY = y
    }

    private fun magnify(factor: Float, focusX: Float, focusY: Float) {
        val old = zoom
        zoom = (zoom * factor).coerceIn(1f, 6f)
        x += (focusX - image.width / 2f - x) * (1 - zoom / old)
        y += (focusY - image.height / 2f - y) * (1 - zoom / old)
        draw()
    }

    private val scale = ScaleGestureDetector(image.context,
        object : ScaleGestureDetector.SimpleOnScaleGestureListener() {
            override fun onScale(detector: ScaleGestureDetector): Boolean {
                magnify(detector.scaleFactor, detector.focusX, detector.focusY)
                return true
            }
        }).apply { isQuickScaleEnabled = false }

    private val gestures = GestureDetector(image.context,
        object : GestureDetector.SimpleOnGestureListener() {
            override fun onDown(event: MotionEvent) = true
            override fun onDoubleTap(e: MotionEvent): Boolean {
                multiTouch = true
                if (zoom > 1f) reset() else magnify(2.5f, e.x, e.y)
                return true
            }
            override fun onScroll(e1: MotionEvent?, e2: MotionEvent, dx: Float, dy: Float): Boolean {
                if (!scale.isInProgress && zoom > 1f) {
                    x -= dx
                    y -= dy
                    draw()
                }
                return true
            }
        })

    init {
        // Listen on the stationary frame, keeping gesture coordinates stable while zoomed.
        val frame = image.parent as android.view.View
        val slop = ViewConfiguration.get(image.context).scaledTouchSlop
        frame.setOnTouchListener { _, event ->
            if (event.actionMasked == MotionEvent.ACTION_DOWN) {
                startX = event.x
                startY = event.y
                multiTouch = zoom > 1f
            }
            if (event.pointerCount > 1) multiTouch = true
            scale.onTouchEvent(event)
            gestures.onTouchEvent(event)
            if (event.actionMasked == MotionEvent.ACTION_UP && !multiTouch) {
                val dx = event.x - startX
                val dy = event.y - startY
                if (abs(dx) > maxOf(slop * 4f, frame.width * 0.13f) && abs(dx) > abs(dy) * 1.5f) {
                    step(if (dx < 0) 1 else -1)
                } else if (abs(dx) < slop && abs(dy) < slop) frame.performClick()
            }
            true
        }
    }
}
