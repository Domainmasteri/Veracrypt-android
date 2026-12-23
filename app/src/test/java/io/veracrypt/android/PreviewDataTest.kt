package io.veracrypt.android

import io.veracrypt.android.coreapi.VolumeEntry
import org.junit.Assert.*
import org.junit.Test
import java.io.IOException
import java.io.InterruptedIOException

class PreviewDataTest {
    @Test fun limitsDecodeAndRejectsBadDimensions() {
        assertEquals(1, PreviewData.sampleSize(1, 2048))
        assertEquals(2, PreviewData.sampleSize(2049, 1))
        assertEquals(4, PreviewData.sampleSize(6000, 8000))
        assertEquals(8, PreviewData.sampleSize(16384, 1000))
        for ((w, h) in listOf(0 to 1, 1 to -1, 8192 to 8192, Int.MAX_VALUE to 1)) {
            assertThrows(IllegalArgumentException::class.java) { PreviewData.sampleSize(w, h) }
        }
    }

    @Test fun onlyLocalImageTypesAreIncluded() {
        fun mime(name: String, directory: Boolean = false) =
            PreviewData.mime(VolumeEntry(name, "/$name", directory, 42, 0))
        assertEquals("image/jpeg", mime("a.b.JPG"))
        assertEquals("image/jpeg", mime("a.JpEg"))
        assertEquals("image/png", mime("holiday.PNG"))
        assertEquals("image/webp", mime("cat.webp"))
        assertNull(mime("image.jpg", true))
        assertNull(mime("page.svg"))
        assertNull(mime("a.png.txt"))
        assertNull(mime("jpg"))
    }

    @Test fun rejectsOversizeAndEmptyBeforeReading() {
        for (size in listOf(0L, -1L, PreviewData.MAX_BYTES + 1L, Long.MAX_VALUE)) {
            assertThrows(IllegalArgumentException::class.java) {
                PreviewData.decode(size, { true }, { _, _ -> error("unexpected read") }) { it.size }
            }
        }
    }

    @Test fun assemblesExactChunksAndClearsBuffersEvenOnDecodeFailure() {
        var offset = 0L
        val chunks = mutableListOf<ByteArray>()
        lateinit var combined: ByteArray
        assertThrows(IOException::class.java) {
            PreviewData.decode<Unit>(1_100_000, { true }, { at, count ->
                assertEquals(offset, at)
                offset += count
                ByteArray(count) { (it + at).toByte() }.also { chunks += it }
            }) { bytes ->
                combined = bytes
                assertTrue(bytes.indices.all { bytes[it] == it.toByte() })
                throw IOException()
            }
        }
        assertEquals(1_100_000L, offset)
        assertTrue(chunks.size > 1)
        assertTrue(chunks.all { data -> data.all { it == 0.toByte() } })
        assertTrue(combined.all { it == 0.toByte() })
    }

    @Test fun refusesShortReadOrExpiredSessionBeforeDecode() {
        val short = byteArrayOf(42)
        assertThrows(IOException::class.java) {
            PreviewData.decode<Unit>(2, { true }, { _, _ -> short }) { fail() }
        }
        assertEquals(0, short.first().toInt())
        var active = true
        assertThrows(InterruptedIOException::class.java) {
            PreviewData.decode<Unit>(1, { active }, { _, _ ->
                active = false
                byteArrayOf(12)
            }) { fail() }
        }
        assertThrows(IOException::class.java) {
            PreviewData.decode<Unit>(1, { true }, { _, _ -> null }) { fail() }
        }
    }
}
