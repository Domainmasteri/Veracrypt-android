package io.veracrypt.android

import android.app.Service
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.pdf.PdfRenderer
import android.os.Handler
import android.os.HandlerThread
import android.os.Message
import android.os.Messenger
import android.os.ParcelFileDescriptor
import java.io.DataOutputStream
import java.nio.ByteBuffer

/** Runs in an isolated UID with access to one read-only document descriptor. */
class PdfPageService : Service() {
    private val worker = HandlerThread("pdf-render")
    private lateinit var messenger: Messenger

    override fun onCreate() {
        super.onCreate()
        worker.start()
        messenger = Messenger(Handler(worker.looper) { request ->
            try {
                render(request)
            } catch (_: Exception) {
                // A failed request closes the pipe. The client treats a short reply as an error.
            } catch (_: OutOfMemoryError) {
                // Do not retry a page that exceeds the process memory budget.
            }
            true
        })
    }

    override fun onBind(intent: Intent) = messenger.binder
    override fun onDestroy() {
        worker.quitSafely()
        super.onDestroy()
    }

    @Suppress("DEPRECATION")
    private fun render(message: Message) {
        val out = message.data.getParcelable<ParcelFileDescriptor>("out") ?: return
        DataOutputStream(ParcelFileDescriptor.AutoCloseOutputStream(out)).use { output ->
            val input = message.data.getParcelable<ParcelFileDescriptor>("in") ?: return
            input.use {
                PdfRenderer(input).use { renderer ->
                    val count = renderer.pageCount
                    require(count in 1..10000 && message.arg1 in 0 until count)
                    renderer.openPage(message.arg1).use { page ->
                        val (width, height) = pageSize(page.width, page.height)
                        val bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
                        try {
                            bitmap.eraseColor(Color.WHITE)
                            page.render(bitmap, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
                            output.writeInt(count)
                            output.writeInt(width)
                            output.writeInt(height)
                            val buffer = ByteBuffer.allocate(bitmap.byteCount)
                            try {
                                bitmap.copyPixelsToBuffer(buffer)
                                output.write(buffer.array())
                            } finally {
                                buffer.array().fill(0)
                            }
                        } finally {
                            bitmap.recycle()
                        }
                    }
                }
            }
        }
    }

    companion object {
        const val EDGE = 1600
        fun pageSize(w: Int, h: Int): Pair<Int, Int> {
            require(w > 0 && h > 0)
            val limit = maxOf(w, h).toLong()
            return maxOf(1, (w.toLong() * EDGE / limit).toInt()) to
                maxOf(1, (h.toLong() * EDGE / limit).toInt())
        }
    }
}
