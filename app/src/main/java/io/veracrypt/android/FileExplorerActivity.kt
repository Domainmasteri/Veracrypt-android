package io.veracrypt.android

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.DocumentsContract
import android.view.View
import android.view.WindowManager
import android.view.inputmethod.InputMethodManager
import android.webkit.MimeTypeMap
import android.widget.Toast
import androidx.activity.addCallback
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.widget.doAfterTextChanged
import io.veracrypt.android.coreapi.VolumeEntry
import io.veracrypt.android.corenative.ContainerSession
import io.veracrypt.android.databinding.ActivityFileExplorerBinding
import io.veracrypt.android.providersaf.VeraCryptDocumentsProvider
import java.io.Closeable
import java.io.IOException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

private const val KEY_PENDING_EXPORT_PATH = "pending_export_folder_path"
private const val KEY_CURRENT_PATH = "current_path"
private const val KEY_SESSION_ID = "container_session_id"

class FileExplorerActivity : AppCompatActivity() {

    private lateinit var binding: ActivityFileExplorerBinding
    private val adapter = BrowserEntries { activeExplorerSession() }
    private val preferences by lazy { getSharedPreferences("browser", MODE_PRIVATE) }
    private var grid = false
    private var selected: VolumeEntry? = null
    private lateinit var gestures: PreviewGestures
    private var pageClient: PdfPageClient? = null
    private var page = 0
    private var pageCount = 0
    private val worker: ExecutorService = Executors.newSingleThreadExecutor()
    private var closeRegistration: Closeable? = null
    private var folderEntries = emptyList<VolumeEntry>()
    private var images = emptyList<VolumeEntry>()
    private var imageIndex = -1
    @Volatile private var previewGeneration = 0L
    private var currentPath: String = "/"
    private var explorerSession: ContainerSession? = null

    private fun activeExplorerSession(): ContainerSession? =
        explorerSession?.takeIf { it === VeraCryptDocumentsProvider.mountedSessionOrNull() }

    /** Holds the container path of the folder to be exported, across configuration changes. */
    private var pendingExportFolderPath: String? = null

    private val exportFolderLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
            val path = pendingExportFolderPath
            pendingExportFolderPath = null
            if (uri != null && path != null) exportFolderToUri(path, uri)
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()
        binding = ActivityFileExplorerBinding.inflate(layoutInflater)
        binding.root.applyExplorerInsets()
        setContentView(binding.root)

        binding.filterNames.doAfterTextChanged { filterEntries() }
        binding.previewClose.setOnClickListener { closePreview() }
        gestures = PreviewGestures(binding.previewImage, ::step)
        binding.previewPrevious.setOnClickListener { step(-1) }
        binding.previewNext.setOnClickListener { step(1) }
        binding.openExternal.setOnClickListener {
            selected?.let { entry ->
                closePreview()
                openFile(entry)
            }
        }
        grid = preferences.getBoolean("grid", false)
        binding.viewMode.setOnClickListener {
            grid = !grid
            preferences.edit().putBoolean("grid", grid).apply()
            renderBrowser()
        }
        binding.thumbnails.setOnClickListener {
            adapter.enableThumbnails(!adapter.thumbnails)
            if (adapter.thumbnails) {
                Toast.makeText(this, R.string.thumb_notice, Toast.LENGTH_SHORT).show()
            }
            renderBrowser()
        }
        binding.lockNow.setOnClickListener {
            val session = activeExplorerSession() ?: return@setOnClickListener
            binding.lockNow.isEnabled = false
            binding.browser.visibility = View.INVISIBLE
            Thread {
                val result = runCatching { VeraCryptDocumentsProvider.unmount(session) }
                runOnUiThread {
                    if (result.isFailure) {
                        Toast.makeText(applicationContext, R.string.status_error_io, Toast.LENGTH_LONG).show()
                    }
                    if (!isDestroyed) finish()
                }
            }.start()
        }
        binding.btnUp.setOnClickListener { navigateUp() }
        for (files in listOf<android.widget.AbsListView>(binding.listEntries, binding.gridEntries)) {
            files.setOnItemClickListener { _, _, position, _ ->
                val entry = adapter.getItem(position)
                when {
                    entry.isDirectory -> loadPath(entry.path)
                    PreviewData.mime(entry) != null -> {
                        images = adapter.images()
                        showImage(images.indexOf(entry))
                    }
                    Documents.isText(entry.name) || Documents.isPdf(entry.name) -> showDocument(entry)
                    else -> openFile(entry)
                }
            }
            files.setOnItemLongClickListener { _, _, position, _ ->
                val entry = adapter.getItem(position)
                if (entry.isDirectory) showFolderOptions(entry) else openFile(entry)
                true
            }
        }
        renderBrowser()

        onBackPressedDispatcher.addCallback(this) {
            when {
                selected != null -> closePreview()
                !binding.filterNames.text.isNullOrEmpty() -> binding.filterNames.text.clear()
                else -> navigateUp()
            }
        }

        val session = VeraCryptDocumentsProvider.mountedSessionOrNull()
        if (session == null || (savedInstanceState != null &&
                savedInstanceState.getString(KEY_SESSION_ID) != session.accessId)) {
            finish()
            return
        }
        explorerSession = session
        closeRegistration = session.onClose {
            runOnUiThread {
                if (!isDestroyed) {
                    closePreview()
                    binding.browser.visibility = View.INVISIBLE
                    finish()
                }
            }
        }
        pendingExportFolderPath = savedInstanceState?.getString(KEY_PENDING_EXPORT_PATH)
        loadPath(savedInstanceState?.getString(KEY_CURRENT_PATH) ?: "/")
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putString(KEY_CURRENT_PATH, currentPath)
        outState.putString(KEY_SESSION_ID, explorerSession?.accessId)
        pendingExportFolderPath?.let { outState.putString(KEY_PENDING_EXPORT_PATH, it) }
    }

    private fun renderBrowser() {
        val empty = adapter.count == 0
        binding.listEntries.visibility = if (!grid && !empty) View.VISIBLE else View.GONE
        binding.gridEntries.visibility = if (grid && !empty) View.VISIBLE else View.GONE
        binding.tvEmpty.visibility = if (empty) View.VISIBLE else View.GONE
        if (grid) {
            if (binding.listEntries.adapter != null) binding.listEntries.adapter = null
            if (binding.gridEntries.adapter == null) binding.gridEntries.adapter = adapter
        } else {
            if (binding.gridEntries.adapter != null) binding.gridEntries.adapter = null
            if (binding.listEntries.adapter == null) binding.listEntries.adapter = adapter
        }
        binding.viewMode.setImageResource(if (grid) R.drawable.ic_list else R.drawable.ic_grid)
        binding.viewMode.contentDescription = getString(if (grid) R.string.view_list else R.string.view_grid)
        binding.thumbnails.setImageResource(if (adapter.thumbnails) R.drawable.ic_eye_off else R.drawable.ic_eye)
        binding.thumbnails.contentDescription = getString(
            if (adapter.thumbnails) R.string.thumb_off else R.string.thumb_on)
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        SessionTimer.interaction()
    }

    override fun onResume() {
        super.onResume()
        SessionTimer.checkNow()
        if (activeExplorerSession() == null) finish()
    }

    override fun onStop() {
        closePreview()
        if (adapter.thumbnails) {
            adapter.enableThumbnails(false)
            // Drop old rows immediately while the activity is stopped.
            binding.gridEntries.adapter = null
            binding.listEntries.adapter = null
            renderBrowser()
        }
        super.onStop()
    }

    override fun onDestroy() {
        closeRegistration?.close()
        closePreview()
        adapter.close()
        worker.shutdownNow()
        super.onDestroy()
    }

    private fun filterEntries() {
        val query = binding.filterNames.text.toString().trim()
        binding.tvEmpty.setText(if (query.isEmpty()) R.string.explorer_empty else R.string.no_matches)
        adapter.submit(if (query.isEmpty()) folderEntries else
            folderEntries.filter { it.name.contains(query, ignoreCase = true) })
        renderBrowser()
    }

    private fun closePreview() {
        if (selected == null) return
        selected = null
        pageClient?.close()
        pageClient = null
        pageCount = 0
        gestures.reset()
        binding.previewText.text = null
        binding.textScroll.visibility = View.GONE
        previewGeneration++
        imageIndex = -1
        images = emptyList()
        binding.previewImage.setImageDrawable(null)
        binding.previewName.text = null
        binding.previewStatus.text = null
        binding.previewPanel.visibility = View.GONE
        binding.browser.visibility = View.VISIBLE
        if (adapter.thumbnails) adapter.notifyDataSetChanged()
    }

    private fun step(delta: Int) {
        val entry = selected ?: return
        if (imageIndex >= 0) showImage(imageIndex + delta)
        else if (page + delta in 0 until pageCount) showDocument(entry, page + delta)
    }

    private fun prepare(entry: VolumeEntry, previous: Boolean, next: Boolean): Long {
        val generation = ++previewGeneration
        selected = entry
        gestures.reset()
        binding.filterNames.clearFocus()
        getSystemService(InputMethodManager::class.java)
            ?.hideSoftInputFromWindow(binding.root.windowToken, 0)
        binding.browser.visibility = View.GONE
        binding.previewPanel.visibility = View.VISIBLE
        binding.previewImage.setImageDrawable(null)
        binding.previewName.text = entry.name
        binding.previewPrevious.isEnabled = previous
        binding.previewNext.isEnabled = next
        binding.previewStatus.setText(R.string.preview_loading)
        return generation
    }

    private fun showDocument(entry: VolumeEntry, index: Int = 0) {
        val session = activeExplorerSession() ?: return finish()
        val generation = prepare(entry, false, false)
        val pdf = Documents.isPdf(entry.name)
        binding.previewPrevious.contentDescription = getString(R.string.prev_page)
        binding.previewNext.contentDescription = getString(R.string.next_page)
        fun current() = generation == previewGeneration && activeExplorerSession() === session
        if (entry.sizeBytes !in 0L..(if (pdf) Documents.PDF_LIMIT else Documents.TEXT_LIMIT)) {
            binding.previewStatus.setText(R.string.doc_limit)
            return
        }
        if (pdf) {
            if (entry.sizeBytes == 0L) {
                binding.previewStatus.setText(R.string.doc_failure)
                return
            }
            pageClient?.close()
            page = index
            pageCount = 0
            pageClient = PdfPageClient(this, session, entry, index) { bitmap, count ->
                if (!current() || isFinishing || isDestroyed) {
                    bitmap?.recycle()
                } else if (bitmap == null) {
                    binding.previewStatus.setText(R.string.doc_failure)
                } else {
                    pageCount = count
                    binding.previewName.text = getString(R.string.page_number, page + 1, count) + " · " + entry.name
                    binding.previewStatus.text = null
                    binding.previewPrevious.isEnabled = page > 0
                    binding.previewNext.isEnabled = page + 1 < count
                    binding.previewImage.setImageBitmap(bitmap)
                }
            }.also { it.start() }
        } else {
            worker.execute {
                val text = try {
                    if (entry.sizeBytes == 0L) "" else PreviewData.decode(entry.sizeBytes, ::current,
                        { offset, size -> session.read(entry.path, offset, size) }, Documents::decodeText)
                } catch (_: Exception) { null }
                runOnUiThread {
                    if (!current() || isFinishing || isDestroyed) return@runOnUiThread
                    if (text == null) {
                        binding.previewStatus.setText(R.string.doc_failure)
                    } else {
                        binding.previewStatus.text = null
                        binding.previewText.text = text
                        binding.textScroll.visibility = View.VISIBLE
                        binding.textScroll.scrollTo(0, 0)
                    }
                }
            }
        }
    }

    private fun showImage(index: Int) {
        val session = activeExplorerSession() ?: return finish()
        val entry = images.getOrNull(index) ?: return
        val mime = PreviewData.mime(entry) ?: return
        imageIndex = index
        val generation = prepare(entry, index > 0, index < images.lastIndex)
        binding.previewName.text = getString(R.string.preview_heading, index + 1, images.size, entry.name)
        binding.previewPrevious.contentDescription = getString(R.string.preview_previous)
        binding.previewNext.contentDescription = getString(R.string.preview_next)
        if (entry.sizeBytes > PreviewData.MAX_BYTES) {
            binding.previewStatus.setText(R.string.preview_size_limit)
            return
        }
        binding.previewStatus.setText(R.string.preview_loading)
        // Do not interrupt a native read halfway through returning a plaintext chunk.
        // Cancellation is cooperative between reads, before decode and on UI delivery.
        worker.execute {
            fun current() = generation == previewGeneration && activeExplorerSession() === session
            if (!current()) return@execute
            val bitmap = try {
                PreviewData.decode(entry.sizeBytes, ::current,
                    { offset, count -> session.read(entry.path, offset, count) },
                    { ImagePreview.decode(it, mime) })
            } catch (_: Exception) {
                null
            } catch (_: OutOfMemoryError) {
                null
            }
            runOnUiThread {
                if (!current() || isFinishing || isDestroyed) {
                    bitmap?.recycle()
                    return@runOnUiThread
                }
                if (bitmap == null) {
                    binding.previewStatus.setText(R.string.preview_failed)
                } else {
                    binding.previewStatus.text = null
                    binding.previewImage.setImageBitmap(bitmap)
                }
            }
        }
    }

    private fun navigateUp() {
        if (currentPath == "/") {
            finish()
            return
        }
        loadPath(parentPath(currentPath))
    }

    private fun loadPath(path: String) {
        val session = activeExplorerSession() ?: run {
            finish()
            return
        }
        binding.progress.visibility = View.VISIBLE
        binding.listEntries.isEnabled = false
        binding.gridEntries.isEnabled = false
        binding.btnUp.isEnabled = false
        worker.execute {
            try {
                val listed = session.list(path)
                    ?.sortedWith(compareBy<VolumeEntry> { !it.isDirectory }.thenBy { it.name.lowercase() })
                    ?: throw IllegalStateException("nativeListDir returned null for $path")

                runOnUiThread {
                    if (activeExplorerSession() !== session || isFinishing || isDestroyed) {
                        finish()
                        return@runOnUiThread
                    }
                    currentPath = path
                    binding.tvCurrentPath.text = path
                    binding.btnUp.isEnabled = path != "/"
                    binding.listEntries.isEnabled = true
                    binding.gridEntries.isEnabled = true
                    folderEntries = listed
                    if (binding.filterNames.text.isEmpty()) filterEntries()
                    else binding.filterNames.text.clear()
                    binding.listEntries.setSelection(0)
                    binding.gridEntries.setSelection(0)
                    binding.progress.visibility = View.GONE
                }
            } catch (e: Exception) {
                runOnUiThread {
                    if (activeExplorerSession() !== session || isFinishing || isDestroyed) return@runOnUiThread
                    binding.progress.visibility = View.GONE
                    binding.btnUp.isEnabled = currentPath != "/"
                    binding.listEntries.isEnabled = true
                    binding.gridEntries.isEnabled = true
                    Toast.makeText(this, R.string.list_failed, Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    private fun showFolderOptions(entry: VolumeEntry) {
        AlertDialog.Builder(this)
            .setTitle(entry.name)
            .setItems(arrayOf(getString(R.string.explorer_export_folder))) { _, _ ->
                AlertDialog.Builder(this)
                    .setTitle(R.string.export_plaintext_title)
                    .setMessage(R.string.export_plaintext_warning)
                    .setPositiveButton(R.string.export_plaintext_continue) { _, _ ->
                        pendingExportFolderPath = entry.path
                        exportFolderLauncher.launch(null)
                    }
                    .setNegativeButton(android.R.string.cancel, null)
                    .show()
            }
            .show()
    }

    /**
     * Export [containerFolderPath] (and all its contents) from the container to [destTreeUri],
     * preserving the directory structure inside the destination.
     */
    private fun exportFolderToUri(containerFolderPath: String, destTreeUri: Uri) {
        val session = activeExplorerSession() ?: run {
            finish()
            return
        }

        binding.progress.visibility = View.VISIBLE
        Toast.makeText(this, getString(R.string.explorer_exporting_folder), Toast.LENGTH_SHORT).show()

        worker.execute {
            val counts = IntArray(3) // exported, failed, incomplete plaintext cleanup failures
            try {
                val rootDocId = DocumentsContract.getTreeDocumentId(destTreeUri)
                val rootDestUri = DocumentsContract.buildDocumentUriUsingTree(destTreeUri, rootDocId)
                exportContainerDirectory(session, containerFolderPath, rootDestUri, counts)

                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    binding.progress.visibility = View.GONE
                    val msg = if (counts[1] == 0) {
                        getString(R.string.explorer_export_folder_done, counts[0])
                    } else {
                        getString(R.string.explorer_export_folder_partial, counts[0], counts[1])
                    }
                    val summary = if (counts[2] == 0) msg else
                        msg + "\n" + getString(R.string.export_cleanup_warning)
                    Toast.makeText(this, summary, Toast.LENGTH_LONG).show()
                }
            } catch (e: Exception) {
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    binding.progress.visibility = View.GONE
                    val message = getString(R.string.export_failed) +
                        (if (counts[2] == 0) "" else "\n" + getString(R.string.export_cleanup_warning))
                    Toast.makeText(this, message, Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    /**
     * Recursively export all entries under [containerPath] into [destDirUri] on the device,
     * recreating the directory hierarchy via [DocumentsContract.createDocument].
     */
    private fun exportContainerDirectory(
        session: ContainerSession,
        containerPath: String,
        destDirUri: Uri,
        counts: IntArray,
        depth: Int = 0
    ) {
        if (depth > 64) throw IOException("Directory nesting limit exceeded")
        checkExportActive(session)
        val entries = session.list(containerPath) ?: throw IOException("Could not list container directory")
        for (entry in entries) {
            checkExportActive(session)
            if (entry.isDirectory) {
                val subDirUri = try {
                    DocumentsContract.createDocument(
                        contentResolver,
                        destDirUri,
                        DocumentsContract.Document.MIME_TYPE_DIR,
                        entry.name
                    )
                } catch (_: Exception) {
                    null
                }
                if (subDirUri == null) {
                    counts[1]++
                    continue
                }
                exportContainerDirectory(session, entry.path, subDirUri, counts, depth + 1)
            } else {
                var createdFile: Uri? = null
                try {
                    val mime = resolveMime(entry.path)
                    val fileUri = DocumentsContract.createDocument(
                        contentResolver,
                        destDirUri,
                        mime,
                        entry.name
                    ) ?: throw IOException("Could not create document for ${entry.name}")

                    createdFile = fileUri
                    contentResolver.openOutputStream(fileUri)?.use { output ->
                        val chunkSize = 4 * 1024 * 1024 // native cap is 4 MiB
                        var offset = 0L
                        while (offset < entry.sizeBytes) {
                            checkExportActive(session)
                            val toRead = (entry.sizeBytes - offset).coerceAtMost(chunkSize.toLong()).toInt()
                            val chunk = session.read(entry.path, offset, toRead)
                                ?: throw IOException("nativeReadFile returned null for ${entry.path}")
                            try {
                                if (chunk.size != toRead) throw IOException("Incomplete container read")
                                checkExportActive(session)
                                output.write(chunk)
                                offset += chunk.size
                            } finally {
                                chunk.fill(0)
                            }
                        }
                    } ?: throw IOException("Could not open output stream for ${entry.name}")
                    counts[0]++
                } catch (error: Exception) {
                    counts[1]++
                    createdFile?.let { uri ->
                        if (!runCatching {
                            DocumentsContract.deleteDocument(contentResolver, uri)
                        }.getOrDefault(false)) counts[2]++
                    }
                    if (error is InterruptedException || Thread.currentThread().isInterrupted ||
                        activeExplorerSession() !== session) {
                        throw java.io.InterruptedIOException("Export cancelled; previously exported files remain in the destination")
                    }
                }
            }
        }
    }

    private fun checkExportActive(session: ContainerSession) {
        if (Thread.currentThread().isInterrupted || activeExplorerSession() !== session) {
            throw java.io.InterruptedIOException("Export cancelled; previously exported files remain in the destination")
        }
    }

    private fun openFile(entry: VolumeEntry) {
        val mime = resolveMime(entry.path)
        AlertDialog.Builder(this)
            .setTitle(R.string.preview_plaintext_title)
            .setMessage(R.string.preview_plaintext_warning)
            .setPositiveButton(R.string.preview_plaintext_continue) { _, _ ->
                launchExternalPreview(entry, mime)
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun launchExternalPreview(entry: VolumeEntry, mime: String) {
        val session = activeExplorerSession() ?: run {
            finish()
            return
        }
        val uri: Uri = ContainerViewerProvider.buildUri(entry.path, session)
        val intent = Intent(Intent.ACTION_VIEW)
            .setDataAndType(uri, mime)
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            .addFlags(Intent.FLAG_ACTIVITY_NO_HISTORY)

        try {
            startActivity(Intent.createChooser(intent, getString(R.string.open_elsewhere)).apply {
                putExtra(Intent.EXTRA_EXCLUDE_COMPONENTS,
                    arrayOf(android.content.ComponentName(this@FileExplorerActivity, MainActivity::class.java)))
            })
        } catch (_: ActivityNotFoundException) {
            Toast.makeText(this, getString(R.string.status_no_viewer_app), Toast.LENGTH_SHORT).show()
        }
    }

    private fun resolveMime(path: String): String {
        val ext = path.substringAfterLast('.', "").lowercase()
        return MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) ?: "application/octet-stream"
    }

    private fun parentPath(path: String): String {
        if (path == "/") return "/"
        val trimmed = path.trimEnd('/')
        val index = trimmed.lastIndexOf('/')
        if (index <= 0) return "/"
        return trimmed.substring(0, index)
    }
}

/** Both panels keep their own spacing inside the same system-safe rectangle. */
internal fun View.applyExplorerInsets() {
    ViewCompat.setOnApplyWindowInsetsListener(this) { view, insets ->
        val safe = insets.getInsets(
            WindowInsetsCompat.Type.systemBars() or
                WindowInsetsCompat.Type.displayCutout() or
                WindowInsetsCompat.Type.ime()
        )
        // Use absolute values so rotation and repeated dispatch never accumulate padding.
        view.setPadding(safe.left, safe.top, safe.right, safe.bottom)
        insets
    }
}
