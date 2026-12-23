package io.veracrypt.android

import io.veracrypt.android.coreapi.VolumeEntry
import java.io.IOException
import java.io.InterruptedIOException

/** Bounds for an explicit, single-image preview. No prefetch or disk cache. */
internal object PreviewData {
    const val MAX_BYTES = 16 * 1024 * 1024
    private const val CHUNK = 512 * 1024
    private const val MAX_EDGE = 2048

    fun mime(entry: VolumeEntry): String? {
        if (entry.isDirectory) return null
        return when (entry.name.substringAfterLast('.', "").lowercase()) {
            "jpg", "jpeg" -> "image/jpeg"
            "png" -> "image/png"
            "webp" -> "image/webp"
            else -> null
        }
    }

    /** Reject unreasonable source sizes before allocating pixels, then request a power-of-two sample. */
    fun sampleSize(width: Int, height: Int): Int {
        require(width in 1..16384 && height in 1..16384 && width.toLong() * height <= 64_000_000L)
        var sample = 1
        while (maxOf(width, height) > MAX_EDGE * sample) sample *= 2
        return sample
    }

    /** [read] hands ownership of each chunk to this method. [decode] must not retain its input. */
    fun <T> decode(
        size: Long,
        active: () -> Boolean,
        read: (Long, Int) -> ByteArray?,
        decode: (ByteArray) -> T
    ): T {
        require(size in 1L..MAX_BYTES.toLong())
        if (!active()) throw InterruptedIOException()
        val data = ByteArray(size.toInt())
        try {
            var offset = 0
            while (offset < data.size) {
                if (!active()) throw InterruptedIOException()
                val count = minOf(CHUNK, data.size - offset)
                val bytes = read(offset.toLong(), count) ?: throw IOException("Image read failed")
                try {
                    if (bytes.size != count) throw IOException("Incomplete image read")
                    bytes.copyInto(data, offset)
                    offset += count
                } finally {
                    bytes.fill(0)
                }
            }
            if (!active()) throw InterruptedIOException()
            return decode(data)
        } finally {
            data.fill(0)
        }
    }
}
