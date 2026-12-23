package io.veracrypt.android

import android.graphics.Bitmap
import android.os.Handler
import android.os.Looper
import android.util.LruCache
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.BaseAdapter
import android.widget.GridView
import android.widget.ImageView
import android.widget.TextView
import io.veracrypt.android.coreapi.VolumeEntry
import io.veracrypt.android.corenative.ContainerSession
import java.text.DecimalFormat
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/** Only explicitly enabled, visible image rows are decoded. No disk-backed cache. */
internal class BrowserEntries(private val session: () -> ContainerSession?) : BaseAdapter() {
    private val cache = object : LruCache<String, Bitmap>(6 * 1024 * 1024) {
        override fun sizeOf(key: String, value: Bitmap) = value.allocationByteCount
    }
    private val main = Handler(Looper.getMainLooper())
    private val worker = ThreadPoolExecutor(1, 1, 10, TimeUnit.SECONDS,
        ArrayBlockingQueue(48), ThreadPoolExecutor.DiscardOldestPolicy())
    @Volatile private var generation = 0L
    private var entries = emptyList<VolumeEntry>()
    private val sizeFormat = DecimalFormat("#.#")
    var thumbnails = false
        private set

    fun submit(files: List<VolumeEntry>) {
        entries = files
        generation++
        worker.queue.clear()
        notifyDataSetChanged()
    }

    fun enableThumbnails(enabled: Boolean) {
        thumbnails = enabled
        if (!enabled) cache.evictAll()
        submit(entries)
    }

    fun close() {
        generation++
        thumbnails = false
        worker.queue.clear()
        worker.shutdown()
        cache.evictAll()
    }

    fun images() = entries.filter { PreviewData.mime(it) != null }
    override fun getCount() = entries.size
    override fun getItem(position: Int) = entries[position]
    override fun getItemId(position: Int) = position.toLong()

    private class Row(view: View) {
        val icon: ImageView = view.findViewById(R.id.iv_icon)
        val padding = icon.paddingLeft
        val name: TextView = view.findViewById(R.id.tv_name)
        val detail: TextView = view.findViewById(R.id.tv_meta)
    }

    override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
        val grid = parent is GridView
        val view = convertView ?: LayoutInflater.from(parent.context).inflate(
            if (grid) R.layout.item_explorer_tile else R.layout.item_explorer_entry, parent, false
        ).apply { tag = Row(this) }
        val row = view.tag as Row
        val entry = getItem(position)
        val mime = PreviewData.mime(entry)
        row.name.text = entry.name
        row.detail.text = when {
            entry.isDirectory -> view.context.getString(R.string.file_meta_folder)
            grid || mime == null -> format(entry.sizeBytes)
            else -> view.context.getString(R.string.preview_hint, format(entry.sizeBytes))
        }
        row.icon.apply {
            tag = null
            setPadding(row.padding, row.padding, row.padding, row.padding)
            scaleType = ImageView.ScaleType.FIT_CENTER
            setImageResource(when {
                entry.isDirectory -> R.drawable.ic_folder
                mime != null -> R.drawable.ic_photo
                else -> R.drawable.ic_doc
            })
        }
        if (thumbnails && mime != null && entry.sizeBytes in 1..PreviewData.MAX_BYTES.toLong()) {
            request(row.icon, entry, mime)
        }
        return view
    }

    private fun request(icon: ImageView, entry: VolumeEntry, mime: String) {
        val token = Any()
        val version = generation
        icon.tag = token
        fun display(bitmap: Bitmap) {
            icon.setPadding(0, 0, 0, 0)
            icon.scaleType = ImageView.ScaleType.CENTER_CROP
            icon.setImageBitmap(bitmap)
        }
        cache.get(entry.path)?.let { display(it); return }
        main.post {
            if (icon.tag !== token || version != generation || !icon.isShown) return@post
            val owner = session() ?: return@post
            worker.execute {
                fun active() = generation == version && session() === owner
                if (!active()) return@execute
                val result = try {
                    PreviewData.decode(entry.sizeBytes, ::active,
                        { offset, size -> owner.read(entry.path, offset, size) },
                        { ImagePreview.decode(it, mime, 256) })
                } catch (_: Exception) { null } catch (_: OutOfMemoryError) { null }
                if (result != null) {
                    main.post {
                        if (active() && icon.tag === token && icon.isShown) {
                            cache.put(entry.path, result)
                            display(result)
                        } else result.recycle()
                    }
                }
            }
        }
    }

    private fun format(size: Long) = when {
        size < 1024 -> "$size B"
        size < 1048576 -> "${sizeFormat.format(size / 1024.0)} KiB"
        size < 1073741824 -> "${sizeFormat.format(size / 1048576.0)} MiB"
        else -> "${sizeFormat.format(size / 1073741824.0)} GiB"
    }
}
