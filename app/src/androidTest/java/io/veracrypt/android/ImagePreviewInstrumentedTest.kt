package io.veracrypt.android

import android.graphics.Bitmap
import android.graphics.Color
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.ByteArrayOutputStream

@RunWith(AndroidJUnit4::class)
class ImagePreviewInstrumentedTest {
    @Suppress("DEPRECATION") // WEBP is also available on API 26–29.
    @Test
    fun decodesJpegAndWebpAndRejectsRenamedFiles() {
        val source = Bitmap.createBitmap(32, 16, Bitmap.Config.ARGB_8888)
        try {
            source.eraseColor(Color.GREEN)
            for ((format, mime) in listOf(
                Bitmap.CompressFormat.JPEG to "image/jpeg",
                Bitmap.CompressFormat.WEBP to "image/webp"
            )) {
                val stream = ByteArrayOutputStream()
                assertTrue(source.compress(format, 95, stream))
                val bytes = stream.toByteArray()
                val bitmap = ImagePreview.decode(bytes, mime)
                try {
                    assertEquals(32, bitmap.width)
                    assertEquals(16, bitmap.height)
                    assertTrue(Color.green(bitmap.getPixel(8, 8)) > 240)
                    val wrongType = runCatching { ImagePreview.decode(bytes, "image/png") }
                    assertTrue(wrongType.exceptionOrNull() is IllegalArgumentException)
                } finally {
                    bitmap.recycle()
                    bytes.fill(0)
                }
            }
        } finally {
            source.recycle()
        }
    }
}
