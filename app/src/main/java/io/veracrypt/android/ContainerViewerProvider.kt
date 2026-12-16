package io.veracrypt.android

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import android.util.Log
import android.webkit.MimeTypeMap
import io.veracrypt.android.providersaf.VeraCryptDocumentsProvider
import java.io.FileNotFoundException

private const val TAG = "ContainerViewerProvider"

class ContainerViewerProvider : ContentProvider() {

    companion object {
        const val AUTHORITY = "io.veracrypt.android.viewer"
        private const val CHUNK_SIZE = 64 * 1024

        fun buildUri(
            path: String,
            session: io.veracrypt.android.corenative.ContainerSession =
                requireNotNull(VeraCryptDocumentsProvider.mountedSessionOrNull())
        ): Uri =
            Uri.Builder()
                .scheme("content")
                .authority(AUTHORITY)
                .appendPath("entry")
                .appendPath(session.accessId)
                .appendPath(path)
                .build()
    }

    override fun onCreate(): Boolean = true

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?
    ): Cursor {
        val result = MatrixCursor(
            projection ?: arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE)
        )
        val session = VeraCryptDocumentsProvider.mountedSessionOrNull()
            ?: throw FileNotFoundException("No mounted container")
        val requestedPath = requirePath(uri, session)
        val entry = lookupEntry(session, requestedPath)
            ?: throw FileNotFoundException("Unknown container entry")
        if (entry.isDirectory) throw FileNotFoundException("Entry is a directory")
        result.newRow().apply {
            add(OpenableColumns.DISPLAY_NAME, entry.name)
            add(OpenableColumns.SIZE, entry.sizeBytes)
        }
        return result
    }

    override fun getType(uri: Uri): String {
        val session = VeraCryptDocumentsProvider.mountedSessionOrNull()
            ?: throw FileNotFoundException("No mounted container")
        val requestedPath = requirePath(uri, session)
        val entry = lookupEntry(session, requestedPath)
            ?: throw FileNotFoundException("Unknown container entry")
        if (entry.isDirectory) throw FileNotFoundException("Entry is a directory")
        val extension = entry.name.substringAfterLast('.', "").lowercase()
        return MimeTypeMap.getSingleton().getMimeTypeFromExtension(extension)
            ?: "application/octet-stream"
    }

    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor =
        openReadPipe(uri, mode, null)

    override fun openFile(
        uri: Uri,
        mode: String,
        signal: CancellationSignal?
    ): ParcelFileDescriptor = openReadPipe(uri, mode, signal)

    private fun openReadPipe(
        uri: Uri,
        mode: String,
        signal: CancellationSignal?
    ): ParcelFileDescriptor {
        if (mode != "r") {
            throw UnsupportedOperationException("Read-only provider")
        }
        signal?.throwIfCanceled()
        val session = VeraCryptDocumentsProvider.mountedSessionOrNull()
            ?: throw FileNotFoundException("No mounted container")
        val requestedPath = requirePath(uri, session)
        val entry = lookupEntry(session, requestedPath)
            ?: throw FileNotFoundException("Unknown container entry")
        if (entry.isDirectory) throw FileNotFoundException("Entry is a directory")
        val pipes = ParcelFileDescriptor.createReliablePipe()
        val readEnd = pipes[0]
        val writeEnd = pipes[1]
        val expectedSize = entry.sizeBytes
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
                        val remaining = expectedSize.minus(offset)
                        val toRead = if (remaining > 0L) {
                            minOf(CHUNK_SIZE.toLong(), remaining).toInt()
                        } else {
                            0
                        }
                        if (toRead <= 0) break
                        val chunk = session.read(requestedPath, offset, toRead)
                            ?: throw FileNotFoundException("Container read failed")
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
                Log.w(TAG, "Viewer stream ended with an error")
            } finally {
                signal?.setOnCancelListener(null)
                sessionCancellation.close()
            }
        }.apply {
            isDaemon = true
            name = "veracrypt-viewer-stream"
        }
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

    override fun insert(uri: Uri, values: ContentValues?): Uri? =
        throw UnsupportedOperationException("Read-only provider")

    override fun delete(
        uri: Uri,
        selection: String?,
        selectionArgs: Array<out String>?
    ): Int = throw UnsupportedOperationException("Read-only provider")

    override fun update(
        uri: Uri,
        values: ContentValues?,
        selection: String?,
        selectionArgs: Array<out String>?
    ): Int = throw UnsupportedOperationException("Read-only provider")

    private fun requirePath(
        uri: Uri,
        session: io.veracrypt.android.corenative.ContainerSession
    ): String {
        val segments = uri.pathSegments
        if (uri.scheme != "content" || uri.authority != AUTHORITY ||
            uri.query != null || uri.fragment != null || segments.size != 3 ||
            segments[0] != "entry" || segments[1] != session.accessId) {
            throw FileNotFoundException("Expired or malformed viewer URI")
        }
        val path = segments[2]
        if (!path.startsWith('/') || path.endsWith('/') || path.length > 4096 ||
            path.substring(1).split('/').any { it.isEmpty() || it == "." || it == ".." }) {
            throw FileNotFoundException("Malformed container path")
        }
        // Reject noncanonical aliases, including alternate encodings.
        if (uri != buildUri(path, session)) throw FileNotFoundException("Malformed viewer URI")
        return path
    }

    private fun lookupEntry(
        session: io.veracrypt.android.corenative.ContainerSession,
        path: String
    ): io.veracrypt.android.coreapi.VolumeEntry? {
        val parent = parentPath(path)
        val entries = runCatching { session.list(parent) }.getOrNull() ?: return null
        return entries.firstOrNull { it.path == path }
    }

    private fun parentPath(path: String): String {
        if (path == "/") return "/"
        val trimmed = path.trimEnd('/')
        val idx = trimmed.lastIndexOf('/')
        if (idx <= 0) return "/"
        return trimmed.substring(0, idx)
    }
}
