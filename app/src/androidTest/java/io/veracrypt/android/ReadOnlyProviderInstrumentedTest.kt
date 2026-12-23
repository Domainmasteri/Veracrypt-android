package io.veracrypt.android

import android.graphics.Color
import android.graphics.drawable.BitmapDrawable
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.os.CancellationSignal
import android.os.OperationCanceledException
import android.os.SystemClock
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.view.View
import android.widget.EditText
import android.widget.ImageView
import android.widget.ListView
import android.widget.TextView
import androidx.lifecycle.Lifecycle
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import io.veracrypt.android.corenative.ContainerSessionManager
import io.veracrypt.android.corenative.SessionOpenResult
import io.veracrypt.android.providersaf.VeraCryptDocumentsProvider
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.io.FileNotFoundException

@RunWith(AndroidJUnit4::class)
class ReadOnlyProviderInstrumentedTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    @After
    fun unmount() {
        VeraCryptDocumentsProvider.unmount()
    }

    @Test
    fun providerResolvesNestedDocumentsAndRejectsUnknownOrDirectoryOpen() {
        mountAsset("fat32_test.vc")
        val resolver = context.contentResolver
        val rootChildren = DocumentsContract.buildChildDocumentsUri(
            "io.veracrypt.android.documents", safId("/")
        )
        resolver.query(rootChildren, null, null, null, null).use { cursor ->
            assertNotNull(cursor)
            assertEquals(1, cursor!!.count)
        }

        val nestedChildren = DocumentsContract.buildChildDocumentsUri(
            "io.veracrypt.android.documents", safId("/NESTED")
        )
        resolver.query(nestedChildren, null, null, null, null).use { cursor ->
            assertNotNull(cursor)
            assertEquals(1, cursor!!.count)
        }

        val fileUri = DocumentsContract.buildDocumentUri(
            "io.veracrypt.android.documents", safId("/NESTED/hello-long-😀.txt")
        )
        resolver.openInputStream(fileUri).use { input ->
            assertNotNull(input)
            assertEquals(192 * 1024, input!!.readBytes().size)
        }

        val directoryUri = DocumentsContract.buildDocumentUri(
            "io.veracrypt.android.documents", safId("/NESTED")
        )
        expectFileNotFound { resolver.openFileDescriptor(directoryUri, "r")?.close() }
        val unknownUri = DocumentsContract.buildDocumentUri(
            "io.veracrypt.android.documents", safId("/missing.txt")
        )
        // DocumentsProvider converts FileNotFoundException from query into null.
        assertNull(resolver.query(unknownUri, null, null, null, null))
    }

    @Test
    fun externalViewerClientGetsMetadataAndReadOnlyPlaintext() {
        mountAsset("fat32_test.vc")
        val uri = ContainerViewerProvider.buildUri("/NESTED/hello-long-😀.txt")
        context.contentResolver.query(uri, null, null, null, null).use { cursor ->
            assertNotNull(cursor)
            assertTrue(cursor!!.moveToFirst())
            assertEquals("hello-long-😀.txt",
                cursor.getString(cursor.getColumnIndexOrThrow(OpenableColumns.DISPLAY_NAME)))
            assertEquals(192L * 1024L,
                cursor.getLong(cursor.getColumnIndexOrThrow(OpenableColumns.SIZE)))
        }
        context.contentResolver.openInputStream(uri).use { input ->
            assertNotNull(input)
            val prefix = ByteArray(1024)
            java.io.DataInputStream(input!!).readFully(prefix)
            assertEquals(ByteArray(prefix.size) { index -> (index * 17 + 3).toByte() }.toList(),
                prefix.toList())
        }
        try {
            context.contentResolver.openFileDescriptor(uri, "w")?.close()
            fail("Viewer provider accepted write mode")
        } catch (_: UnsupportedOperationException) {
            // Expected read-only behavior.
        }
    }

    @Test
    fun providersRejectInvalidModesBeforeOpeningStreams() {
        // Direct calls also exercise malformed modes rejected by ContentResolver itself.
        val viewer = ContainerViewerProvider()
        val documents = VeraCryptDocumentsProvider()
        val path = "/NESTED/hello-long-😀.txt"
        val uri = Uri.parse("content://io.veracrypt.android.viewer/invalid")
        for (mode in listOf("", "w", "rw", "rwt", "r+", "rt", "ra", "read")) {
            expectUnsupported { viewer.openFile(uri, mode).close() }
            expectUnsupported { documents.openDocument(path, mode, null).close() }
        }
    }

    @Test
    fun providersRejectCancelledRequestsAndExpiredSessions() {
        val viewer = ContainerViewerProvider()
        val documents = VeraCryptDocumentsProvider()
        val path = "/NESTED/hello-long-😀.txt"
        val uri = Uri.parse("content://io.veracrypt.android.viewer/invalid")
        val signal = CancellationSignal().apply { cancel() }
        expectCancelled { viewer.openFile(uri, "r", signal).close() }
        expectCancelled { documents.openDocument(path, "r", signal).close() }
        VeraCryptDocumentsProvider.unmount()
        expectFileNotFound { viewer.openFile(uri, "r").close() }
        expectFileNotFound { documents.openDocument(path, "r", null).close() }
    }

    @Test
    fun viewerRejectsUnknownEntriesAndDirectories() {
        mountAsset("fat32_test.vc")
        val resolver = context.contentResolver
        for (path in listOf("/missing.txt", "/NESTED")) {
            val uri = ContainerViewerProvider.buildUri(path)
            expectFileNotFound { resolver.query(uri, null, null, null, null)?.close() }
            expectFileNotFound { resolver.openFileDescriptor(uri, "r")?.close() }
        }
    }

    @Test
    fun cancellationAndUnmountTerminateActiveStreamAndExpireProviderState() {
        mountAsset("fat32_test.vc")
        val resolver = context.contentResolver
        val uri = DocumentsContract.buildDocumentUri(
            "io.veracrypt.android.documents", safId("/NESTED/hello-long-😀.txt")
        )
        val cancellation = CancellationSignal()
        val descriptor = requireNotNull(resolver.openFileDescriptor(uri, "r", cancellation))
        cancellation.cancel()
        VeraCryptDocumentsProvider.unmount()
        assertFalse(VeraCryptDocumentsProvider.isMounted())

        val readResult = runCatching {
            ParcelFileDescriptor.AutoCloseInputStream(descriptor).use { it.readBytes() }
        }
        assertTrue(
            "Cancelled stream unexpectedly returned the complete plaintext",
            readResult.isFailure || readResult.getOrThrow().size < 192 * 1024
        )

        val rootsUri = DocumentsContract.buildRootsUri("io.veracrypt.android.documents")
        resolver.query(rootsUri, null, null, null, null).use { cursor ->
            assertNotNull(cursor)
            assertEquals(0, cursor!!.count)
        }
        assertNull(resolver.query(uri, null, null, null, null))
    }

    @Test
    fun explorerRestoresNestedPathAfterActivityRecreation() {
        mountAsset("fat32_test.vc")
        ActivityScenario.launch(FileExplorerActivity::class.java).use { scenario ->
            waitForActivity(scenario) { activity ->
                val list = activity.findViewById<ListView>(R.id.list_entries)
                list.adapter?.count == 1 && list.childCount > 0
            }
            scenario.onActivity { activity ->
                val list = activity.findViewById<ListView>(R.id.list_entries)
                list.performItemClick(list.getChildAt(0), 0, list.adapter.getItemId(0))
            }
            waitForActivity(scenario) { activity ->
                activity.findViewById<TextView>(R.id.tv_current_path).text.toString() == "/NESTED"
            }
            scenario.recreate()
            waitForActivity(scenario) { activity ->
                activity.findViewById<TextView>(R.id.tv_current_path).text.toString() == "/NESTED" &&
                    activity.findViewById<ListView>(R.id.list_entries).adapter?.count == 1
            }
        }
    }

    @Test
    fun oldDocumentAndViewerIdsCannotReadReplacementMount() {
        mountAsset("fat32_test.vc")
        val resolver = context.contentResolver
        val authority = "io.veracrypt.android.documents"
        val path = "/NESTED/hello-long-😀.txt"
        val oldRoot = safId("/")
        val oldId = safId(path)
        val oldDocument = DocumentsContract.buildDocumentUri(authority, oldId)
        val oldChildren = DocumentsContract.buildChildDocumentsUri(authority, oldRoot)
        val oldViewer = ContainerViewerProvider.buildUri(path)
        val provider = VeraCryptDocumentsProvider()
        assertTrue(provider.isChildDocument(oldRoot, oldId))
        resolver.openInputStream(oldDocument).use { assertNotNull(it) }

        // Replace the mount directly with another instance of the same fixture.
        // Identical paths must not let an old grant resolve into the new session.
        mountAsset("fat32_test.vc")
        val newId = safId(path)
        val newRoot = safId("/")
        val newDocument = DocumentsContract.buildDocumentUri(authority, newId)
        val newViewer = ContainerViewerProvider.buildUri(path)
        assertTrue(oldId != newId)
        assertTrue(oldViewer != newViewer)
        assertFalse(provider.isChildDocument(oldRoot, newId))
        assertFalse(provider.isChildDocument(newRoot, oldId))
        assertFalse(provider.isChildDocument(oldRoot, oldId))
        expectFileNotFound { provider.queryDocument(oldId, null).close() }
        expectFileNotFound { provider.queryChildDocuments(oldRoot, null, sortOrder = null).close() }
        expectFileNotFound { provider.openDocument(oldId, "r", null).close() }
        assertNull(resolver.query(oldChildren, null, null, null, null))
        assertNull(resolver.query(oldDocument, null, null, null, null))
        val oldTree = DocumentsContract.buildTreeDocumentUri(authority, oldRoot)
        val mixedTree = DocumentsContract.buildDocumentUriUsingTree(oldTree, newId)
        try {
            resolver.openFileDescriptor(mixedTree, "r")?.close()
            fail("Old tree grant accepted a replacement session document")
        } catch (_: SecurityException) {
            // The framework checks isChildDocument for tree URI access.
        }
        expectFileNotFound { resolver.openFileDescriptor(oldDocument, "r")?.close() }
        expectFileNotFound { resolver.openFileDescriptor(oldViewer, "r")?.close() }
        expectFileNotFound { ContainerViewerProvider().getType(oldViewer) }
        expectFileNotFound {
            ContainerViewerProvider().query(oldViewer, null, null, null, null).close()
        }
        expectFileNotFound { provider.openDocument(path, "r", null).close() }
        expectFileNotFound {
            ContainerViewerProvider().openFile(
                Uri.Builder().scheme("content").authority(ContainerViewerProvider.AUTHORITY)
                    .appendPath("entry").appendQueryParameter("path", path).build(), "r"
            ).close()
        }
        assertTrue(provider.isChildDocument(newRoot, newId))
        resolver.openInputStream(newDocument).use { assertNotNull(it) }
        resolver.openInputStream(newViewer).use { assertNotNull(it) }

        VeraCryptDocumentsProvider.unmount()
        mountAsset("fat32_test.vc")
        expectFileNotFound { resolver.openFileDescriptor(newDocument, "r")?.close() }
        expectFileNotFound { resolver.openFileDescriptor(newViewer, "r")?.close() }
    }

    @Test
    fun explicitLockOnlyClosesTheIntendedSession() {
        mountAsset("fat32_test.vc")
        val first = requireNotNull(VeraCryptDocumentsProvider.mountedSessionOrNull())
        mountAsset("fat32_test.vc")
        val second = requireNotNull(VeraCryptDocumentsProvider.mountedSessionOrNull())
        VeraCryptDocumentsProvider.unmount(first)
        assertTrue(second === VeraCryptDocumentsProvider.mountedSessionOrNull())
        assertFalse(first.isOpen)
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                val lock = activity.findViewById<android.view.View>(R.id.btn_lock_container)
                assertTrue(lock.isEnabled)
                lock.performClick()
            }
            repeat(400) {
                var done = false
                scenario.onActivity { activity ->
                    done = !VeraCryptDocumentsProvider.isMounted() &&
                        activity.findViewById<android.view.View>(R.id.btn_open_container).isEnabled
                }
                if (done) return
                SystemClock.sleep(25L)
            }
            fail("Lock did not detach the mounted session")
        }
    }

    @Test
    fun galleryFiltersNavigatesRejectsInvalidImagesAndClearsOnStop() {
        mountAsset("gallery_test.vc")
        ActivityScenario.launch(FileExplorerActivity::class.java).use { scenario ->
            fun list(screen: FileExplorerActivity) = screen.findViewById<ListView>(R.id.list_entries)
            fun image(screen: FileExplorerActivity) = screen.findViewById<ImageView>(R.id.preview_image)
            fun selectFirst() {
                scenario.onActivity { screen ->
                    val files = list(screen)
                    files.performItemClick(files.getChildAt(0), 0, files.adapter.getItemId(0))
                }
            }
            fun expectPixel(color: Int) {
                waitForActivity(scenario) { screen ->
                    val bitmap = (image(screen).drawable as? BitmapDrawable)?.bitmap
                    bitmap != null && bitmap.getPixel(0, 0) == color
                }
            }

            waitForActivity(scenario) { list(it).childCount == 1 }
            selectFirst()
            waitForActivity(scenario) { list(it).childCount == 3 }
            scenario.onActivity { screen ->
                val filter = screen.findViewById<EditText>(R.id.filter_names)
                filter.setText("absent")
                assertEquals(0, list(screen).count)
                filter.setText("pNg")
                assertEquals(2, list(screen).count)
            }
            waitForActivity(scenario) { list(it).childCount == 2 }
            selectFirst()
            expectPixel(Color.BLUE)
            scenario.onActivity {
                assertFalse(it.findViewById<View>(R.id.preview_previous).isEnabled)
                it.findViewById<View>(R.id.preview_next).performClick()
            }
            expectPixel(Color.RED)
            scenario.onActivity {
                assertFalse(it.findViewById<View>(R.id.preview_next).isEnabled)
                it.findViewById<View>(R.id.preview_previous).performClick()
                it.findViewById<View>(R.id.preview_close).performClick()
                assertNull(image(it).drawable)
                it.findViewById<EditText>(R.id.filter_names).setText("wrong")
            }
            waitForActivity(scenario) { list(it).childCount == 1 }
            selectFirst()
            waitForActivity(scenario) {
                it.findViewById<TextView>(R.id.preview_status).text == it.getString(R.string.preview_failed)
            }
            scenario.onActivity {
                assertNull(image(it).drawable)
                it.findViewById<View>(R.id.preview_close).performClick()
                it.findViewById<EditText>(R.id.filter_names).setText("")
            }
            waitForActivity(scenario) { list(it).childCount == 3 }
            selectFirst()
            expectPixel(Color.BLUE)
            scenario.moveToState(Lifecycle.State.CREATED)
            scenario.moveToState(Lifecycle.State.RESUMED)
            scenario.onActivity {
                assertNull(image(it).drawable)
                assertEquals(View.GONE, it.findViewById<View>(R.id.preview_panel).visibility)
                it.findViewById<View>(R.id.lock_now).performClick()
            }
            repeat(200) {
                if (!VeraCryptDocumentsProvider.isMounted()) return
                SystemClock.sleep(25L)
            }
            fail("Explorer lock did not unmount the container")
        }
    }

    private fun safId(path: String): String =
        requireNotNull(VeraCryptDocumentsProvider.mountedSessionOrNull()).accessId + ":" + path

    private fun mountAsset(name: String) {
        val temp = File.createTempFile("veracrypt-fixture-", ".vc", context.cacheDir)
        try {
            InstrumentationRegistry.getInstrumentation().context.assets.open(name).use { source ->
                temp.outputStream().use { destination -> source.copyTo(destination) }
            }
            ParcelFileDescriptor.open(temp, ParcelFileDescriptor.MODE_READ_ONLY).use { pfd ->
                val password = "test".toByteArray()
                val result = try {
                    ContainerSessionManager.open(pfd.fd, password)
                } finally {
                    password.fill(0)
                }
                if (result !is SessionOpenResult.Success) fail("Could not mount test fixture: $result")
                VeraCryptDocumentsProvider.mount((result as SessionOpenResult.Success).session)
            }
        } finally {
            // The active native session owns a duplicate descriptor, not this filename.
            temp.delete()
        }
    }

    private fun expectFileNotFound(block: () -> Unit) {
        try {
            block()
            fail("Expected FileNotFoundException")
        } catch (_: FileNotFoundException) {
            // Expected fail-closed provider behavior.
        }
    }

    private fun expectUnsupported(block: () -> Unit) {
        try {
            block()
            fail("Expected UnsupportedOperationException")
        } catch (_: UnsupportedOperationException) {
            // Invalid and write modes must fail before allocating a stream.
        }
    }

    private fun expectCancelled(block: () -> Unit) {
        try {
            block()
            fail("Expected OperationCanceledException")
        } catch (_: OperationCanceledException) {
            // A request cancelled before opening must fail synchronously.
        }
    }

    private fun waitForActivity(
        scenario: ActivityScenario<FileExplorerActivity>,
        condition: (FileExplorerActivity) -> Boolean
    ) {
        repeat(400) {
            var satisfied = false
            scenario.onActivity { activity -> satisfied = condition(activity) }
            if (satisfied) return
            SystemClock.sleep(25L)
        }
        fail("Timed out waiting for activity state")
    }
}
