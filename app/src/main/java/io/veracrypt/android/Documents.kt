package io.veracrypt.android

import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets

internal object Documents {
    const val TEXT_LIMIT = 512 * 1024L
    const val PDF_LIMIT = 32 * 1024 * 1024L
    private val textExtensions = setOf("txt", "md", "log", "csv", "tsv", "json", "xml",
        "yaml", "yml", "ini", "conf", "html", "htm", "css", "js", "kt", "java", "py", "srt")

    fun isText(name: String) = name.substringAfterLast('.', "").lowercase() in textExtensions
    fun isPdf(name: String) = name.endsWith(".pdf", ignoreCase = true)

    fun decodeText(bytes: ByteArray): String {
        require(bytes.size <= TEXT_LIMIT)
        val charset = when {
            bytes.size >= 2 && bytes[0] == 0xff.toByte() && bytes[1] == 0xfe.toByte() ||
                bytes.size >= 2 && bytes[0] == 0xfe.toByte() && bytes[1] == 0xff.toByte() ->
                StandardCharsets.UTF_16
            else -> StandardCharsets.UTF_8
        }
        val text = charset.newDecoder().decode(ByteBuffer.wrap(bytes)).toString().removePrefix("\uFEFF")
        require('\u0000' !in text)
        return text
    }
}
