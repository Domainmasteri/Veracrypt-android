package io.veracrypt.android

import android.graphics.Rect
import android.os.Build
import android.view.ContextThemeWrapper
import android.view.LayoutInflater
import android.view.View
import androidx.core.graphics.Insets
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.veracrypt.android.databinding.ActivityFileExplorerBinding
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ExplorerInsetsTest {
    @Test
    fun browserAndPreviewStayInsideSystemBarsAndCutoutsAfterRotation() {
        // Independent, synthetic inset types require the API 30 platform builder.
        assumeTrue(Build.VERSION.SDK_INT >= 30)
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        instrumentation.runOnMainSync {
            val context = ContextThemeWrapper(
                instrumentation.targetContext, R.style.Theme_VeraCryptAndroid_Explorer
            )
            val screen = ActivityFileExplorerBinding.inflate(LayoutInflater.from(context))
            val root = screen.root
            root.applyExplorerInsets()
            screen.tvCurrentPath.text = "/NESTED"
            fun dp(value: Int) = (value * context.resources.displayMetrics.density).toInt()
            fun checkLayout(width: Int, height: Int, cutout: Insets, nav: Insets, safe: Insets) {
                val bars = WindowInsetsCompat.Builder()
                    .setInsets(WindowInsetsCompat.Type.statusBars(), Insets.of(0, dp(24), 0, 0))
                    .setInsets(WindowInsetsCompat.Type.navigationBars(), nav)
                    .setInsets(WindowInsetsCompat.Type.displayCutout(), cutout)
                    .build()
                val area = Rect(safe.left, safe.top, width - safe.right, height - safe.bottom)
                fun assertInside(view: View) {
                    val bounds = Rect(0, 0, view.width, view.height)
                    root.offsetDescendantRectToMyCoords(view, bounds)
                    assertTrue("Expected $bounds inside $area", !bounds.isEmpty && area.contains(bounds))
                }
                for (preview in listOf(false, true)) {
                    screen.browser.visibility = if (preview) View.GONE else View.VISIBLE
                    screen.previewPanel.visibility = if (preview) View.VISIBLE else View.GONE
                    ViewCompat.dispatchApplyWindowInsets(root, bars)
                    assertEquals(safe, Insets.of(root.paddingLeft, root.paddingTop,
                        root.paddingRight, root.paddingBottom))
                    root.measure(View.MeasureSpec.makeMeasureSpec(width, View.MeasureSpec.EXACTLY),
                        View.MeasureSpec.makeMeasureSpec(height, View.MeasureSpec.EXACTLY))
                    root.layout(0, 0, width, height)
                    if (preview) {
                        assertInside(screen.previewName)
                        assertInside(screen.previewClose)
                    } else {
                        assertInside(screen.btnUp)
                        assertInside(screen.tvCurrentPath)
                        assertInside(screen.lockNow)
                    }
                }
            }
            checkLayout(dp(360), dp(800), Insets.of(0, dp(46), 0, 0),
                Insets.of(0, 0, 0, dp(24)), Insets.of(0, dp(46), 0, dp(24)))
            checkLayout(dp(800), dp(360), Insets.of(dp(42), 0, 0, 0),
                Insets.of(0, 0, dp(48), 0), Insets.of(dp(42), dp(24), dp(48), 0))
            checkLayout(dp(360), dp(800), Insets.NONE, Insets.NONE, Insets.of(0, dp(24), 0, 0))
        }
    }
}
