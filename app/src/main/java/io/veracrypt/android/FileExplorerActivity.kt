package io.veracrypt.android

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.DocumentsContract
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.view.inputmethod.InputMethodManager
import android.webkit.MimeTypeMap
import android.widget.BaseAdapter
import android.widget.TextView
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
import io.veracrypt.android.databinding.ItemExplorerEntryBinding
import io.veracrypt.android.providersaf.VeraCryptDocumentsProvider
import java.io.Closeable
import java.io.IOException
import java.text.DecimalFormat
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

private const val KEY_PENDING_EXPORT_PATH = "pending_export_folder_path"
private const val KEY_CURRENT_PATH = "current_path"
private const val KEY_SESSION_ID = "container_session_id"

class FileExplorerActivity : AppCompatActivity() {

    private lateinit var binding: ActivityFileExplorerBinding
    private val adapter = EntryAdapter()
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
        binding.previewPrevious.setOnClickListener { showImage(imageIndex - 1) }
        binding.previewNext.setOnClickListener { showImage(imageIndex + 1) }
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
        binding.listEntries.adapter = adapter
        binding.listEntries.emptyView = binding.tvEmpty
        binding.btnUp.setOnClickListener { navigateUp() }
        binding.listEntries.setOnItemClickListener { _, _, position, _ ->
            val entry = adapter.getItem(position)
            if (entry.isDirectory) {
                loadPath(entry.path)
            } else if (PreviewData.mime(entry) != null) {
                images = adapter.previewableImages()
                showImage(images.indexOf(entry))
            } else {
                openFile(entry)
            }
        }
        binding.listEntries.setOnItemLongClickListener { _, _, position, _ ->
            val entry = adapter.getItem(position)
            if (entry.isDirectory) {
                showFolderOptions(entry)
                true
            } else if (PreviewData.mime(entry) != null) {
                openFile(entry)
                true
            } else {
                false
            }
        }

        onBackPressedDispatcher.addCallback(this) {
            when {
                imageIndex >= 0 -> closePreview()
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

    override fun onResume() {
        super.onResume()
        if (activeExplorerSession() == null) finish()
    }

    override fun onStop() {
        closePreview()
        super.onStop()
    }

    override fun onDestroy() {
        closeRegistration?.close()
        closePreview()
        worker.shutdownNow()
        super.onDestroy()
    }

    private fun filterEntries() {
        val query = binding.filterNames.text.toString().trim()
        binding.tvEmpty.setText(if (query.isEmpty()) R.string.explorer_empty else R.string.no_matches)
        adapter.submit(if (query.isEmpty()) folderEntries else
            folderEntries.filter { it.name.contains(query, ignoreCase = true) })
    }

    private fun closePreview() {
        if (imageIndex < 0) return
        previewGeneration++
        imageIndex = -1
        images = emptyList()
        binding.previewImage.setImageDrawable(null)
        binding.previewName.text = null
        binding.previewStatus.text = null
        binding.previewPanel.visibility = View.GONE
        binding.browser.visibility = View.VISIBLE
    }

    private fun showImage(index: Int) {
        val session = activeExplorerSession() ?: return finish()
        val entry = images.getOrNull(index) ?: return
        val mime = PreviewData.mime(entry) ?: return
        val generation = ++previewGeneration
        imageIndex = index
        binding.filterNames.clearFocus()
        getSystemService(InputMethodManager::class.java)
            ?.hideSoftInputFromWindow(binding.root.windowToken, 0)
        binding.browser.visibility = View.GONE
        binding.previewPanel.visibility = View.VISIBLE
        binding.previewImage.setImageDrawable(null)
        binding.previewName.text = getString(R.string.preview_heading, index + 1, images.size, entry.name)
        binding.previewPrevious.isEnabled = index > 0
        binding.previewNext.isEnabled = index < images.lastIndex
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
                    folderEntries = listed
                    if (binding.filterNames.text.isEmpty()) filterEntries()
                    else binding.filterNames.text.clear()
                    binding.listEntries.setSelection(0)
                    binding.progress.visibility = View.GONE
                }
            } catch (e: Exception) {
                runOnUiThread {
                    if (activeExplorerSession() !== session || isFinishing || isDestroyed) return@runOnUiThread
                    binding.progress.visibility = View.GONE
                    binding.btnUp.isEnabled = currentPath != "/"
                    binding.listEntries.isEnabled = true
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
        val isSupported = mime == "application/pdf" || mime.startsWith("image/") || mime.startsWith("text/")
        if (!isSupported) {
            Toast.makeText(this, getString(R.string.status_unsupported_preview), Toast.LENGTH_SHORT).show()
            return
        }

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
            startActivity(intent)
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

private class EntryAdapter : BaseAdapter() {
    private val entries = mutableListOf<VolumeEntry>()
    private val sizeFormat = DecimalFormat("#.##")

    fun submit(newEntries: List<VolumeEntry>) {
        entries.clear()
        entries.addAll(newEntries)
        notifyDataSetChanged()
    }

    fun previewableImages(): List<VolumeEntry> = entries.filter { PreviewData.mime(it) != null }

    override fun getCount(): Int = entries.size
    override fun getItem(position: Int): VolumeEntry = entries[position]
    override fun getItemId(position: Int): Long = position.toLong()

    override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
        val holder: ItemExplorerEntryBinding
        val root: View
        if (convertView == null) {
            holder = ItemExplorerEntryBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            root = holder.root
            root.tag = holder
        } else {
            root = convertView
            holder = convertView.tag as ItemExplorerEntryBinding
        }

        val entry = getItem(position)
        holder.ivIcon.setImageResource(
            when {
                entry.isDirectory -> android.R.drawable.ic_menu_agenda
                PreviewData.mime(entry) != null -> android.R.drawable.ic_menu_gallery
                else -> android.R.drawable.ic_menu_save
            }
        )
        holder.tvName.text = entry.name
        holder.tvMeta.text = if (entry.isDirectory) {
            holder.root.context.getString(R.string.file_meta_folder)
        } else {
            val size = humanSize(entry.sizeBytes)
            if (PreviewData.mime(entry) != null) holder.root.context.getString(
                R.string.preview_hint, size
            ) else size
        }
        return root
    }

    private fun humanSize(bytes: Long): String {
        if (bytes < 1024) return "$bytes B"
        if (bytes < 1024 * 1024) return "${sizeFormat.format(bytes / 1024.0)} KB"
        if (bytes < 1024L * 1024L * 1024L) return "${sizeFormat.format(bytes / (1024.0 * 1024.0))} MB"
        return "${sizeFormat.format(bytes / (1024.0 * 1024.0 * 1024.0))} GB"
    }
}
