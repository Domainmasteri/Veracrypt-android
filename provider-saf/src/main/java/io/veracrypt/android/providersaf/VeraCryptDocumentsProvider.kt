package io.veracrypt.android.providersaf

import android.content.Context
import android.database.Cursor
import android.database.MatrixCursor
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import android.provider.DocumentsContract.Root
import android.provider.DocumentsProvider
import android.util.Log
import android.webkit.MimeTypeMap
import io.veracrypt.android.coreapi.VolumeEntry
import io.veracrypt.android.corenative.ContainerSession
import io.veracrypt.android.corenative.ContainerSessionManager

private const val TAG = "VeraCryptDocsProvider"

/**
 * Storage Access Framework [DocumentsProvider] for VeraCrypt containers.
 *
 * This provider exposes the read-only root directory of an opened VeraCrypt
 * container to Android clients that speak the SAF protocol.
 *
 * ## Lifecycle
 * 1. The host app opens a container through the native session manager.
 * 2. It calls [mount] to activate the opaque session for this provider.
 * 3. Android's document picker discovers the root via [queryRoots].
 * 4. Directory listings flow through [queryChildDocuments] via [ContainerSession].
 * 5. [unmount] closes the session after already accepted operations complete.
 */
class VeraCryptDocumentsProvider : DocumentsProvider() {

    companion object {
        /** MIME type used for files inside the container whose type is unknown. */
        const val MIME_TYPE_VERACRYPT = "application/octet-stream"

        /** Columns returned for each root. */
        private val DEFAULT_ROOT_PROJECTION = arrayOf(
            Root.COLUMN_ROOT_ID,
            Root.COLUMN_MIME_TYPES,
            Root.COLUMN_FLAGS,
            Root.COLUMN_ICON,
            Root.COLUMN_TITLE,
            Root.COLUMN_DOCUMENT_ID
        )

        /** Columns returned for each document (file or directory). */
        private val DEFAULT_DOCUMENT_PROJECTION = arrayOf(
            Document.COLUMN_DOCUMENT_ID,
            Document.COLUMN_MIME_TYPE,
            Document.COLUMN_DISPLAY_NAME,
            Document.COLUMN_LAST_MODIFIED,
            Document.COLUMN_FLAGS,
            Document.COLUMN_SIZE
        )

        /** Synthetic document ID representing the root of the container file system. */
        private const val ROOT_DOCUMENT_ID = "/"
        private const val STREAM_CHUNK_SIZE = 64 * 1024
        private const val AUTHORITY = "io.veracrypt.android.documents"

        @Volatile
        private var applicationContext: Context? = null

        private fun notifyRootsChanged() {
            runCatching {
                applicationContext?.contentResolver?.notifyChange(
                    DocumentsContract.buildRootsUri(AUTHORITY), null
                )
            }
        }

        /**
         * Register a successfully opened native session with this provider.
         */
        fun mount(session: ContainerSession) {
            try {
                ContainerSessionManager.activate(session)
            } finally {
                notifyRootsChanged()
            }
            Log.i(TAG, "Container session mounted")
        }

        /**
         * Unregister and close the current container.
         * Safe to call even when no container is mounted.
         */
        fun unmount(expectedSession: ContainerSession? = null) {
            try {
                // Streams are cancelled by their own session's close callback.
                ContainerSessionManager.unmount(expectedSession)
            } finally {
                notifyRootsChanged()
            }
            Log.i(TAG, "Container unmounted")
        }

        /** Returns true when a container is currently mounted. */
        fun isMounted(): Boolean = ContainerSessionManager.currentOrNull() != null

        /** Returns a stable snapshot of the active session, or null when unmounted. */
        fun mountedSessionOrNull(): ContainerSession? = ContainerSessionManager.currentOrNull()
    }

    override fun onCreate(): Boolean {
        applicationContext = context?.applicationContext
        Log.d(TAG, "VeraCryptDocumentsProvider created")
        return true
    }

    override fun queryRoots(projection: Array<out String>?): Cursor {
        val result = MatrixCursor(projection ?: DEFAULT_ROOT_PROJECTION)
        val session = mountedSessionOrNull() ?: return result

        result.newRow().apply {
            add(Root.COLUMN_ROOT_ID,      session.accessId)
            add(Root.COLUMN_FLAGS,        Root.FLAG_SUPPORTS_IS_CHILD)
            add(Root.COLUMN_TITLE,        "VeraCrypt Container")
            add(Root.COLUMN_DOCUMENT_ID,  documentId(session, ROOT_DOCUMENT_ID))
            add(Root.COLUMN_MIME_TYPES,   "*/*")
            add(Root.COLUMN_ICON,         android.R.drawable.ic_menu_more)
        }

        return result
    }

    override fun queryDocument(documentId: String, projection: Array<out String>?): Cursor {
        val result = MatrixCursor(projection ?: DEFAULT_DOCUMENT_PROJECTION)
        val session = mountedSessionOrNull()
            ?: throw java.io.FileNotFoundException("The mounted container session has expired")
        val normalizedId = resolveDocumentId(session, documentId)
        if (normalizedId == ROOT_DOCUMENT_ID) {
            addDocumentRow(result, session, normalizedId)
        } else {
            val entry = lookupEntry(session, normalizedId)
                ?: throw java.io.FileNotFoundException("Unknown document")
            addEntryRow(result, session, entry)
        }
        return result
    }

    override fun queryChildDocuments(
        parentDocumentId: String,
        projection: Array<out String>?,
        sortOrder: String?
    ): Cursor {
        val result = MatrixCursor(projection ?: DEFAULT_DOCUMENT_PROJECTION)
        val session = mountedSessionOrNull()
            ?: throw java.io.FileNotFoundException("The mounted container session has expired")
        val normalizedParent = resolveDocumentId(session, parentDocumentId)
        if (normalizedParent != ROOT_DOCUMENT_ID) {
            val parent = lookupEntry(session, normalizedParent)
                ?: throw java.io.FileNotFoundException("Unknown parent document")
            if (!parent.isDirectory) throw java.io.FileNotFoundException("Parent is not a directory")
        }
        val entries = runCatching { session.list(normalizedParent) }.getOrNull()
            ?: throw java.io.FileNotFoundException("Directory could not be read")
        for (entry in entries) {
            addEntryRow(result, session, entry)
        }

        return result
    }

    override fun openDocument(
        documentId: String,
        mode: String,
        signal: CancellationSignal?
    ): ParcelFileDescriptor {
        if (mode != "r") {
            throw UnsupportedOperationException("Write is not supported")
        }
        signal?.throwIfCanceled()
        val session = mountedSessionOrNull()
        if (session == null) {
            throw java.io.FileNotFoundException("No VeraCrypt container is currently mounted")
        }

        // Resolve metadata from the same session used for the stream.
        val normalizedId = resolveDocumentId(session, documentId)
        val entry = lookupEntry(session, normalizedId)
            ?: throw java.io.FileNotFoundException("Unknown document")
        if (entry.isDirectory) {
            throw java.io.FileNotFoundException("Directories cannot be opened as files")
        }
        val fileSize = entry.sizeBytes

        val pipes = ParcelFileDescriptor.createReliablePipe()
        val readEnd   = pipes[0]
        val writeEnd  = pipes[1]

        lateinit var thread: Thread
        lateinit var sessionCancellation: java.io.Closeable
        thread = Thread {
            try {
                val out = java.io.FileOutputStream(writeEnd.fileDescriptor)
                try {
                    var offset = 0L
                    while (true) {
                        if (signal?.isCanceled == true || Thread.currentThread().isInterrupted) {
                            throw java.io.InterruptedIOException("Read cancelled")
                        }

                        val toRead = minOf(STREAM_CHUNK_SIZE.toLong(), fileSize - offset).toInt()
                        if (toRead <= 0) break

                        val chunk = session.read(normalizedId, offset, toRead)
                            ?: throw java.io.IOException("Container read failed")
                        try {
                            if (chunk.size != toRead) {
                                throw java.io.IOException("Incomplete container read")
                            }
                            if (signal?.isCanceled == true || Thread.currentThread().isInterrupted ||
                                !session.isOpen) {
                                throw java.io.InterruptedIOException("Read cancelled")
                            }
                            out.write(chunk)
                            offset += chunk.size
                        } finally {
                            chunk.fill(0)
                        }

                    }
                    out.flush()
                    writeEnd.close()
                } catch (error: Exception) {
                    runCatching { writeEnd.closeWithError(error.message ?: "Container read failed") }
                    throw error
                }
            } catch (e: Exception) {
                Log.w(TAG, "Document stream ended with an error")
            } finally {
                signal?.setOnCancelListener(null)
                sessionCancellation.close()
            }
        }
        thread.isDaemon = true
        thread.name = "veracrypt-document-stream"
        sessionCancellation = session.onClose {
            runCatching { writeEnd.closeWithError("Container unmounted") }
            thread.interrupt()
        }
        signal?.setOnCancelListener {
            runCatching { writeEnd.closeWithError("Read cancelled") }
            thread.interrupt()
        }
        thread.start()

        return readEnd
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    /** Add a row built from a cached [VolumeEntry]. */
    private fun addEntryRow(cursor: MatrixCursor, session: ContainerSession, entry: VolumeEntry) {
        cursor.newRow().apply {
            add(Document.COLUMN_DOCUMENT_ID,   documentId(session, entry.path))
            add(Document.COLUMN_MIME_TYPE,
                if (entry.isDirectory) Document.MIME_TYPE_DIR else mimeTypeFor(entry.name))
            add(Document.COLUMN_DISPLAY_NAME,  entry.name)
            add(Document.COLUMN_LAST_MODIFIED, entry.lastModifiedMs.takeIf { it > 0L })
            add(
                Document.COLUMN_FLAGS,
                0
            )
            add(Document.COLUMN_SIZE,
                if (entry.isDirectory) null else entry.sizeBytes)
        }
    }

    /** Fallback row for documents not yet in the cache (e.g. the root itself). */
    private fun addDocumentRow(cursor: MatrixCursor, session: ContainerSession, path: String) {
        val isRoot = path == ROOT_DOCUMENT_ID
        cursor.newRow().apply {
            add(Document.COLUMN_DOCUMENT_ID,  documentId(session, path))
            add(Document.COLUMN_MIME_TYPE,
                if (isRoot) Document.MIME_TYPE_DIR else MIME_TYPE_VERACRYPT)
            add(Document.COLUMN_DISPLAY_NAME,
                if (isRoot) "VeraCrypt Container" else path.substringAfterLast('/'))
            add(Document.COLUMN_LAST_MODIFIED, null)
            add(Document.COLUMN_FLAGS,         0)
            add(Document.COLUMN_SIZE,          null)
        }
    }

    private fun lookupEntry(session: ContainerSession, documentId: String): VolumeEntry? {
        if (documentId == ROOT_DOCUMENT_ID) return null
        val parent = documentId.substringBeforeLast('/', "").ifEmpty { "/" }
        return runCatching { session.list(parent) }.getOrNull()
            ?.firstOrNull { it.path == documentId }
    }

    private fun documentId(session: ContainerSession, path: String): String =
        session.accessId + ":" + path

    private fun resolveDocumentId(session: ContainerSession, documentId: String): String {
        val prefix = session.accessId + ":"
        if (!documentId.startsWith(prefix)) {
            throw java.io.FileNotFoundException("Expired or unknown document ID")
        }
        return normalizeDocumentId(documentId.substring(prefix.length))
    }

    override fun isChildDocument(parentDocumentId: String, documentId: String): Boolean {
        val session = mountedSessionOrNull() ?: return false
        return runCatching {
            val parent = resolveDocumentId(session, parentDocumentId)
            val child = resolveDocumentId(session, documentId)
            val prefix = if (parent == ROOT_DOCUMENT_ID) "/" else parent + "/"
            child != parent && child.startsWith(prefix) &&
                (parent == ROOT_DOCUMENT_ID || lookupEntry(session, parent)?.isDirectory == true) &&
                lookupEntry(session, child) != null
        }.getOrDefault(false)
    }

    private fun normalizeDocumentId(documentId: String): String {
        if (documentId == ROOT_DOCUMENT_ID) return documentId
        if (!documentId.startsWith('/') || documentId.endsWith('/') ||
            documentId.length > 4096) {
            throw java.io.FileNotFoundException("Malformed document ID")
        }
        val parts = documentId.substring(1).split('/')
        if (parts.any { it.isEmpty() || it == "." || it == ".." }) {
            throw java.io.FileNotFoundException("Malformed document ID")
        }
        return "/" + parts.joinToString("/")
    }

    private fun mimeTypeFor(name: String): String {
        val extension = name.substringAfterLast('.', "").lowercase()
        return MimeTypeMap.getSingleton().getMimeTypeFromExtension(extension)
            ?: MIME_TYPE_VERACRYPT
    }

}
