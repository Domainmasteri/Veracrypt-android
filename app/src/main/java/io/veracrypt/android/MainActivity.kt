package io.veracrypt.android

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.text.InputType
import android.util.Log
import android.view.View
import android.view.WindowManager
import android.view.inputmethod.EditorInfo
import android.widget.EditText
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import io.veracrypt.android.corenative.ContainerSessionManager
import io.veracrypt.android.corenative.SessionOpenResult
import io.veracrypt.android.databinding.ActivityMainBinding
import io.veracrypt.android.providersaf.VeraCryptDocumentsProvider
import java.nio.CharBuffer
import java.nio.charset.StandardCharsets

private const val TAG = "MainActivity"

/**
 * Main entry point of the VeraCrypt Android read-only MVP.
 *
 * Allows the user to pick a VeraCrypt container file via the Storage Access
 * Framework, prompts for the password, then passes the raw file descriptor and
 * password to the native bridge for header decryption.
 *
 * Native code duplicates the selected descriptor into an opaque session. The
 * picker descriptor is then closed and only the session is exposed to UI/SAF.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private var busy = false
    private var showingMounted = false

    private val pickContainer = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            onContainerSelected(uri)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        binding.btnOpenContainer.setOnClickListener {
            pickContainer.launch(arrayOf("*/*"))
        }
        binding.btnBrowseContainer.setOnClickListener {
            if (VeraCryptDocumentsProvider.isMounted()) {
                startActivity(Intent(this, FileExplorerActivity::class.java))
            } else {
                updateControls()
            }
        }
        binding.btnLockContainer.setOnClickListener { lockContainer() }
        updateControls()
    }

    override fun onResume() {
        super.onResume()
        updateControls()
    }

    private fun updateControls() {
        val mounted = VeraCryptDocumentsProvider.isMounted()
        if (!busy && mounted != showingMounted) {
            binding.tvStatus.setText(if (mounted) R.string.status_mounted else R.string.status_idle)
            showingMounted = mounted
        }
        binding.btnOpenContainer.isEnabled = !busy && !mounted
        binding.btnBrowseContainer.isEnabled = !busy && mounted
        binding.btnLockContainer.isEnabled = !busy && mounted
    }

    private fun lockContainer() {
        if (busy) return
        val session = VeraCryptDocumentsProvider.mountedSessionOrNull() ?: return
        busy = true
        binding.tvStatus.text = getString(R.string.status_locking)
        updateControls()
        Thread {
            val result = runCatching { VeraCryptDocumentsProvider.unmount(session) }
            runOnUiThread {
                if (isDestroyed || isFinishing) return@runOnUiThread
                busy = false
                updateControls()
                if (result.isFailure) binding.tvStatus.setText(R.string.status_error_io)
            }
        }.start()
    }

    private fun onContainerSelected(uri: Uri) {
        binding.tvStatus.text = getString(R.string.status_selected, uri.lastPathSegment ?: uri.toString())
        showPasswordDialog(uri)
    }

    private fun showPasswordDialog(uri: Uri) {
        val input = EditText(this).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            hint = getString(R.string.password_hint)
            isSaveEnabled = false
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
            imeOptions = imeOptions or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
        }
        AlertDialog.Builder(this)
            .setTitle(R.string.password_dialog_title)
            .setView(input)
            .setPositiveButton(android.R.string.ok) { _, _ ->
                val password = try {
                    encodePassword(input.text)
                } catch (_: java.nio.charset.CharacterCodingException) {
                    binding.tvStatus.text = getString(R.string.status_error_password_encoding)
                    return@setPositiveButton
                } finally {
                    input.text.clear()
                }
                openContainerWithPassword(uri, password)
            }
            .setNegativeButton(android.R.string.cancel, null)
            .create()
            .apply {
                window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                setOnDismissListener { input.text.clear() }
                show()
            }
    }

    private fun openContainerWithPassword(uri: Uri, password: ByteArray) {
        if (busy || VeraCryptDocumentsProvider.isMounted()) {
            password.fill(0)
            updateControls()
            return
        }
        busy = true
        binding.tvStatus.text = getString(R.string.status_opening)
        updateControls()

        Thread {
            val openResult = try {
                // The current product boundary is strictly read-only. Requesting a
                // writable descriptor would unnecessarily widen the damage surface.
                contentResolver.openFileDescriptor(uri, "r")?.use { pfd ->
                    ContainerSessionManager.open(pfd.fd, password)
                } ?: SessionOpenResult.IoError
            } catch (e: Exception) {
                Log.e(TAG, "Container open failed")
                SessionOpenResult.IoError
            } finally {
                password.fill(0)
            }

            runOnUiThread {
                if (isDestroyed || isFinishing || VeraCryptDocumentsProvider.isMounted()) {
                    if (openResult is SessionOpenResult.Success) {
                        Thread { openResult.session.close() }.start()
                    }
                    if (!isDestroyed && !isFinishing) {
                        busy = false
                        updateControls()
                    }
                    return@runOnUiThread
                }
                busy = false

                when (openResult) {
                    is SessionOpenResult.Success -> {
                        VeraCryptDocumentsProvider.mount(openResult.session)
                        startActivity(Intent(this, FileExplorerActivity::class.java))
                    }
                    SessionOpenResult.WrongPassword ->
                        binding.tvStatus.text = getString(R.string.status_wrong_password)
                    SessionOpenResult.CorruptHeader ->
                        binding.tvStatus.text = getString(R.string.status_corrupt_header)
                    SessionOpenResult.UnsupportedHeader ->
                        binding.tvStatus.text = getString(R.string.status_unsupported_header)
                    SessionOpenResult.UnsupportedFileSystem ->
                        binding.tvStatus.text = getString(R.string.status_unsupported_filesystem)
                    SessionOpenResult.InvalidFormat ->
                        binding.tvStatus.text = getString(R.string.status_error_format)
                    SessionOpenResult.IoError ->
                        binding.tvStatus.text = getString(R.string.status_error_io)
                }
                updateControls()
            }
        }.start()
    }

    private fun encodePassword(characters: CharSequence): ByteArray {
        val encoded = StandardCharsets.UTF_8.newEncoder().encode(CharBuffer.wrap(characters))
        val result = ByteArray(encoded.remaining())
        encoded.get(result)
        if (encoded.hasArray()) encoded.array().fill(0)
        return result
    }

}
