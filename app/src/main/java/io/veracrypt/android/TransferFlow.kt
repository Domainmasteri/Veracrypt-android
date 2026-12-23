package io.veracrypt.android

import android.net.Uri
import android.provider.DocumentsContract
import android.view.WindowManager
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.Lifecycle
import java.util.concurrent.atomic.AtomicBoolean

/** Explicit SAF-to-SAF copies. The destination is mounted and managed outside this reader. */
internal class TransferFlow(
    private val screen: AppCompatActivity,
    private val status: (String) -> Unit,
    private val busy: (Boolean) -> Unit
) {
    private var sources = emptyList<Uri>()
    private var isTree = false
    private var job: AtomicBoolean? = null
    val running get() = job != null

    private val destination = screen.registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
        val files = sources
        sources = emptyList()
        if (uri != null && files.isNotEmpty()) {
            val target = root(uri)
            if (target == null || target.authority == "io.veracrypt.android.documents") {
                status(screen.getString(R.string.transfer_blocked))
            } else prepare(files, isTree, target)
        } else status(screen.getString(R.string.status_idle))
    }
    private val folder = screen.registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) { tree ->
        tree?.let { root(it) }?.let { chooseTarget(listOf(it), true) }
    }
    private val files = screen.registerForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) {
        if (it.isNotEmpty()) chooseTarget(it, false)
    }

    private fun root(uri: Uri): Uri? = runCatching {
        DocumentsContract.buildDocumentUriUsingTree(uri, DocumentsContract.getTreeDocumentId(uri))
    }.getOrNull()

    fun toggle() {
        if (running) return cancel()
        AlertDialog.Builder(screen).setTitle(R.string.transfer)
            .setMessage(R.string.transfer_intro)
            .setPositiveButton(R.string.pick_folder) { _, _ -> folder.launch(null) }
            .setNeutralButton(R.string.pick_files) { _, _ -> files.launch(arrayOf("*/*")) }
            .setNegativeButton(android.R.string.cancel, null).show()
    }

    fun cancel() { job?.set(false) }

    private fun chooseTarget(selected: List<Uri>, tree: Boolean) {
        sources = selected
        isTree = tree
        AlertDialog.Builder(screen).setTitle(R.string.pick_destination)
            .setMessage(R.string.transfer_intro)
            .setPositiveButton(android.R.string.ok) { _, _ -> destination.launch(null) }
            .setNegativeButton(android.R.string.cancel) { _, _ -> sources = emptyList() }.show()
    }

    private fun prepare(source: List<Uri>, tree: Boolean, target: Uri) {
        val token = AtomicBoolean(true)
        job = token
        busy(true)
        status(screen.getString(R.string.transfer_check))
        val transfer = Transfer(screen.contentResolver, token::get)
        Thread {
            val plan = runCatching { transfer.plan(source, tree, target) }.getOrNull()
            screen.runOnUiThread {
                if (screen.isDestroyed || screen.isFinishing) return@runOnUiThread
                job = null
                busy(false)
                if (plan == null || !token.get() ||
                    !screen.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) {
                    status(screen.getString(R.string.transfer_blocked))
                    return@runOnUiThread
                }
                status(screen.getString(R.string.status_idle))
                val total = plan.sumOf { it.files }
                val label = listOf(target.authority, DocumentsContract.getDocumentId(target))
                    .joinToString(" / ").take(256)
                AlertDialog.Builder(screen).setTitle(R.string.transfer)
                    .setMessage(screen.getString(R.string.transfer_confirm, total, label))
                    .setPositiveButton(R.string.transfer_start) { _, _ ->
                        job = token
                        busy(true)
                        status(screen.getString(R.string.transfer_progress, 0, total))
                        Thread {
                            val result = runCatching {
                                transfer.copy(plan, target) { n ->
                                    if (n % 10 == 0 || n == total) screen.runOnUiThread {
                                        if (!screen.isDestroyed) status(
                                            screen.getString(R.string.transfer_progress, n, total))
                                    }
                                }
                            }
                            screen.runOnUiThread finishCopy@{
                                if (screen.isDestroyed) return@finishCopy
                                job = null
                                busy(false)
                                status(if (result.isSuccess) screen.getString(R.string.transfer_done, total)
                                    else screen.getString(R.string.transfer_interrupted))
                            }
                        }.start()
                    }.setNegativeButton(android.R.string.cancel, null).create().apply {
                        window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                        show()
                    }
            }
        }.start()
    }
}
