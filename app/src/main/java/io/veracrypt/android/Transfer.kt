package io.veracrypt.android

import android.content.ContentResolver
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import java.io.InputStream
import java.io.InterruptedIOException
import java.io.OutputStream
import java.text.Normalizer
import java.util.Locale

internal data class ImportNode(
    val uri: Uri,
    val name: String,
    val mime: String,
    val size: Long?,
    val children: List<ImportNode>
) {
    val directory get() = mime == Document.MIME_TYPE_DIR
    val files: Int get() = if (directory) children.sumOf { it.files } else 1
}

internal class Transfer(private val resolver: ContentResolver, private val active: () -> Boolean) {
    private val seen = hashSetOf<Pair<String?, String>>()
    private var entries = 0

    private fun checkActive() {
        if (!active()) throw InterruptedIOException()
    }

    private fun children(root: Uri, id: String) =
        DocumentsContract.buildChildDocumentsUriUsingTree(root, id)

    private val projection = arrayOf(Document.COLUMN_DOCUMENT_ID, Document.COLUMN_DISPLAY_NAME,
        Document.COLUMN_MIME_TYPE, Document.COLUMN_SIZE, Document.COLUMN_FLAGS)

    /** Snapshot the source before creating anything. Never follow newly created directories. */
    fun plan(uris: List<Uri>, tree: Boolean, destination: Uri): List<ImportNode> {
        require(uris.isNotEmpty())
        fun read(uri: Uri, list: Boolean, depth: Int): List<ImportNode> {
            checkActive()
            require(depth <= 48 && uri.scheme == "content")
            val result = mutableListOf<ImportNode>()
            requireNotNull(resolver.query(uri, projection, null, null, null)).use { cursor ->
                require(cursor.extras.getBoolean(DocumentsContract.EXTRA_LOADING, false).not())
                val names = mutableSetOf<String>()
                while (cursor.moveToNext()) {
                    checkActive()
                    require(++entries <= 10000)
                    val id = requireNotNull(cursor.getString(0))
                    val name = requireNotNull(cursor.getString(1))
                    require(validName(name) && names.add(key(name)))
                    require(seen.add(uri.authority to id))
                    val doc = if (list) DocumentsContract.buildDocumentUriUsingTree(uri, id) else uri
                    val mime = requireNotNull(cursor.getString(2))
                    val size = if (cursor.isNull(3)) null else cursor.getLong(3).takeIf { it >= 0 }
                    val nested = if (mime == Document.MIME_TYPE_DIR) {
                        require(tree)
                        read(children(doc, id), true, depth + 1)
                    } else emptyList()
                    result += ImportNode(doc, name, mime, size, nested)
                }
            }
            return result
        }
        val roots = uris.map { read(it, false, 0).single() }
        val targetId = DocumentsContract.getDocumentId(destination)
        require(destination.authority to targetId !in seen)
        val rootNames = roots.map { key(it.name) }.toSet()
        require(rootNames.size == roots.size)
        requireNotNull(resolver.query(destination, projection, null, null, null)).use {
            require(it.moveToFirst() && it.getString(2) == Document.MIME_TYPE_DIR &&
                (it.getInt(4) and Document.FLAG_DIR_SUPPORTS_CREATE) != 0)
        }
        requireNotNull(resolver.query(children(destination, targetId),
            arrayOf(Document.COLUMN_DISPLAY_NAME), null, null, null)).use {
            require(!it.extras.getBoolean(DocumentsContract.EXTRA_LOADING, false))
            while (it.moveToNext()) {
                checkActive()
                require(key(it.getString(0)) !in rootNames)
            }
        }
        return roots
    }

    fun copy(roots: List<ImportNode>, destination: Uri, progress: (Int) -> Unit) {
        var count = 0
        fun create(node: ImportNode, parent: Uri) {
            checkActive()
            val created = requireNotNull(DocumentsContract.createDocument(
                resolver, parent, node.mime, node.name))
            require(created.authority == destination.authority)
            val id = DocumentsContract.getDocumentId(created)
            require(id != DocumentsContract.getDocumentId(destination) && seen.add(created.authority to id))
            if (node.directory) {
                for (child in node.children) create(child, created)
            } else {
                try {
                    requireNotNull(resolver.openInputStream(node.uri)).use { source ->
                        requireNotNull(resolver.openOutputStream(created, "w")).use { output ->
                            copyBytes(source, output, node.size, active)
                        }
                    }
                } catch (failure: Exception) {
                    runCatching { DocumentsContract.deleteDocument(resolver, created) }
                    throw failure
                }
                progress(++count)
            }
        }
        for (root in roots) create(root, destination)
    }

    companion object {
        internal fun key(name: String) = Normalizer.normalize(name, Normalizer.Form.NFC).lowercase(Locale.ROOT)
        internal fun validName(name: String) = name.isNotBlank() && name.length <= 255 &&
            name != "." && name != ".." && name.none { it == '/' || it == '\\' || it.isISOControl() }

        internal fun copyBytes(source: InputStream, output: OutputStream, size: Long?, active: () -> Boolean) {
            val buffer = ByteArray(128 * 1024)
            try {
                var total = 0L
                while (true) {
                    if (!active()) throw InterruptedIOException()
                    val n = source.read(buffer)
                    if (n < 0) break
                    check(n > 0 && (size == null || n <= size - total))
                    if (!active()) throw InterruptedIOException()
                    output.write(buffer, 0, n)
                    total += n
                }
                check(size == null || total == size)
                output.flush()
            } finally {
                buffer.fill(0)
            }
        }
    }
}
