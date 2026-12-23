package io.veracrypt.android

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.graphics.Bitmap
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.ParcelFileDescriptor
import android.os.ProxyFileDescriptorCallback
import android.os.storage.StorageManager
import android.system.ErrnoException
import android.system.OsConstants
import io.veracrypt.android.coreapi.VolumeEntry
import io.veracrypt.android.corenative.ContainerSession
import java.io.Closeable
import java.io.DataInputStream
import java.nio.ByteBuffer

/** Give PdfRenderer random access without placing decrypted documents on disk. */
internal class PdfPageClient(
    private val context: Context,
    private val session: ContainerSession,
    private val entry: VolumeEntry,
    private val page: Int,
    private val done: (Bitmap?, Int) -> Unit
) : ServiceConnection, Closeable {
    private val main = Handler(Looper.getMainLooper())
    private var bound = false
    @Volatile private var closed = false
    private var reader: ParcelFileDescriptor? = null
    private val io = HandlerThread("pdf-source")
    private val timeout = Runnable { complete(null, 0) }

    fun start() {
        require(entry.sizeBytes in 1..Documents.PDF_LIMIT)
        bound = runCatching {
            context.bindService(Intent(context, PdfPageService::class.java), this, Context.BIND_AUTO_CREATE)
        }.getOrDefault(false)
        if (!bound) complete(null, 0) else main.postDelayed(timeout, 30000)
    }

    override fun onServiceConnected(name: ComponentName, binder: IBinder) {
        if (closed) return
        try {
            io.start()
            val (readEnd, writeEnd) = ParcelFileDescriptor.createReliablePipe()
            reader = readEnd
            writeEnd.use {
                val manager = requireNotNull(context.getSystemService(StorageManager::class.java))
                manager.openProxyFileDescriptor(ParcelFileDescriptor.MODE_READ_ONLY, source,
                    Handler(io.looper)).use { input ->
                    Messenger(binder).send(Message.obtain().apply {
                        arg1 = page
                        data.putParcelable("in", input)
                        data.putParcelable("out", writeEnd)
                    })
                }
            }
            Thread { receive(readEnd) }.start()
        } catch (_: Exception) {
            complete(null, 0)
        }
    }

    private val source = object : ProxyFileDescriptorCallback() {
        override fun onGetSize() = entry.sizeBytes
        override fun onRead(offset: Long, size: Int, data: ByteArray): Int {
            try {
                check(!closed && session.isOpen && offset >= 0)
                if (offset >= entry.sizeBytes) return 0
                val count = minOf(size.toLong(), entry.sizeBytes - offset, 512L * 1024).toInt()
                val bytes = requireNotNull(session.read(entry.path, offset, count))
                try {
                    check(!closed && bytes.size == count)
                    bytes.copyInto(data)
                    return count
                } finally {
                    bytes.fill(0)
                }
            } catch (_: Exception) {
                throw ErrnoException("read", OsConstants.EIO)
            }
        }
        override fun onRelease() = Unit
    }

    private fun receive(fd: ParcelFileDescriptor) {
        var count = 0
        val bitmap = try {
            DataInputStream(ParcelFileDescriptor.AutoCloseInputStream(fd)).use { input ->
                count = input.readInt()
                val width = input.readInt()
                val height = input.readInt()
                require(count in 1..10000 && page in 0 until count)
                require(width in 1..PdfPageService.EDGE && height in 1..PdfPageService.EDGE)
                val bytes = ByteArray(width * height * 4)
                try {
                    input.readFully(bytes)
                    check(!closed && session.isOpen)
                    Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888).apply {
                        copyPixelsFromBuffer(ByteBuffer.wrap(bytes))
                    }
                } finally {
                    bytes.fill(0)
                }
            }
        } catch (_: Exception) { null } catch (_: OutOfMemoryError) { null }
        main.post { complete(bitmap, count) }
    }

    private fun complete(bitmap: Bitmap?, count: Int) {
        if (closed) {
            bitmap?.recycle()
            return
        }
        close()
        done(bitmap, count)
    }

    override fun onServiceDisconnected(name: ComponentName) = complete(null, 0)
    override fun onBindingDied(name: ComponentName) = complete(null, 0)
    override fun onNullBinding(name: ComponentName) = complete(null, 0)

    override fun close() {
        if (closed) return
        closed = true
        main.removeCallbacks(timeout)
        runCatching { reader?.close() }
        if (bound) context.unbindService(this)
        if (io.isAlive) io.quitSafely()
    }
}
