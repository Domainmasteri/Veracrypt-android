package io.veracrypt.android

import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InterruptedIOException
import java.nio.charset.CharacterCodingException

class ReaderToolsTest {
    @Test fun expiredDeadlineCannotBeRevived() {
        var clock = 5000L
        val deadline = IdleDeadline({ clock }, 30000)
        clock += 29999
        assertTrue(deadline.touch())
        clock += 30000
        assertEquals(0L, deadline.remaining())
        assertFalse(deadline.touch(0))
        assertEquals(0L, deadline.remaining())
    }

    @Test fun disabledTimerCanBeEnabled() {
        var clock = 0L
        val deadline = IdleDeadline({ clock }, 0)
        clock = 999999999L
        assertEquals(Long.MAX_VALUE, deadline.remaining())
        assertTrue(deadline.touch(30000))
        clock += 1000
        assertEquals(29000L, deadline.remaining())
    }

    @Test fun textIsPlainBoundedAndStrict() {
        val sample = "Ää å © <b>title</b> 😀"
        assertEquals(sample, Documents.decodeText(("\uFEFF" + sample).toByteArray()))
        assertEquals(sample, Documents.decodeText(sample.toByteArray(Charsets.UTF_16)))
        assertTrue(Documents.isText("read.Me.MD"))
        assertTrue(Documents.isPdf("page.PDF"))
        assertFalse(Documents.isPdf("file.pdf.bak"))
        assertThrows(IllegalArgumentException::class.java) { Documents.decodeText(byteArrayOf(0)) }
        assertThrows(CharacterCodingException::class.java) { Documents.decodeText(byteArrayOf(-1)) }
        assertThrows(IllegalArgumentException::class.java) {
            Documents.decodeText(ByteArray(Documents.TEXT_LIMIT.toInt() + 1))
        }
    }

    @Test fun importRejectsPathComponentsAndDuplicateSpellings() {
        for (invalid in listOf(".", "..", "", "/here", "bad\\name", "\u0000", "a\nb", "  ")) {
            assertFalse(Transfer.validName(invalid))
        }
        assertTrue(Transfer.validName("Hyvä kuva 1.jpg"))
        assertEquals(Transfer.key("Ää.JPG"), Transfer.key("a\u0308ä.jpg"))
    }

    @Test fun copyKeepsExactContentAndRejectsShortOrGrowingInputs() {
        val bytes = ByteArray(300000) { (it * 17).toByte() }
        val out = ByteArrayOutputStream()
        Transfer.copyBytes(ByteArrayInputStream(bytes), out, bytes.size.toLong()) { true }
        assertArrayEquals(bytes, out.toByteArray())
        for (size in listOf(20L, bytes.size + 1L)) {
            assertThrows(IllegalStateException::class.java) {
                Transfer.copyBytes(bytes.inputStream(), ByteArrayOutputStream(), size) { true }
            }
        }
        val empty = ByteArrayOutputStream()
        var calls = 0
        assertThrows(InterruptedIOException::class.java) {
            Transfer.copyBytes(bytes.inputStream(), empty, null) { ++calls == 1 }
        }
        assertEquals(0, empty.size())
    }

    @Test fun pageSizingCapsEvenVeryLongOrWideDocuments() {
        assertEquals(800 to 1600, PdfPageService.pageSize(100, 200))
        assertEquals(1600 to 1, PdfPageService.pageSize(Int.MAX_VALUE, 1))
        assertThrows(IllegalArgumentException::class.java) { PdfPageService.pageSize(1, 0) }
    }
}
