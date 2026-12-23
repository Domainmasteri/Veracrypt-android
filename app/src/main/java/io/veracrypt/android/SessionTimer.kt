package io.veracrypt.android

import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import io.veracrypt.android.corenative.ContainerSession
import io.veracrypt.android.providersaf.VeraCryptDocumentsProvider

/** The deadline is checked on access too, since delayed main-loop messages pause in deep sleep. */
internal class IdleDeadline(private val now: () -> Long, duration: Long) {
    private var timeout = duration
    private var last = now()

    @Synchronized fun remaining(): Long =
        if (timeout == 0L) Long.MAX_VALUE else (timeout - (now() - last)).coerceAtLeast(0L)

    @Synchronized fun touch(duration: Long = timeout): Boolean {
        if (remaining() == 0L) return false
        last = now()
        timeout = duration
        return true
    }
}

internal object SessionTimer {
    val choices = longArrayOf(30, 60, 120, 300, 600, 900, 1800, 0)
    private val handler = Handler(Looper.getMainLooper())
    private var active: Timer? = null
    var timedOut = false
        private set

    fun interval(context: Context): Long =
        context.getSharedPreferences("browser", Context.MODE_PRIVATE)
            .getLong("timeout", 300L).takeIf { it in choices } ?: 300L

    fun label(context: Context, seconds: Long) = when (seconds) {
        0L -> context.getString(R.string.auto_lock_off)
        30L -> context.getString(R.string.auto_lock_seconds)
        else -> context.getString(R.string.auto_lock_minutes, seconds / 60)
    }

    fun set(context: Context, seconds: Long) {
        require(seconds in choices)
        context.getSharedPreferences("browser", Context.MODE_PRIVATE)
            .edit().putLong("timeout", seconds).apply()
        active?.let {
            it.deadline.touch(seconds * 1000)
            it.run()
        }
    }

    fun start(context: Context, session: ContainerSession) {
        timedOut = false
        val timer = Timer(session, interval(context))
        active = timer
        session.restrictAccess { timer.deadline.remaining() > 0 }
        session.onClose {
            handler.post {
                handler.removeCallbacks(timer)
                if (active === timer) active = null
            }
        }
        timer.run()
    }

    fun checkNow() { active?.run() }
    fun interaction() {
        active?.let { if (!it.deadline.touch()) it.run() }
    }

    private class Timer(val session: ContainerSession, seconds: Long) : Runnable {
        val deadline = IdleDeadline(SystemClock::elapsedRealtime, seconds * 1000)

        override fun run() {
            handler.removeCallbacks(this)
            if (active !== this) return
            val left = deadline.remaining()
            if (left == 0L) {
                active = null
                timedOut = true
                Thread { VeraCryptDocumentsProvider.unmount(session) }.start()
            } else if (left != Long.MAX_VALUE) handler.postDelayed(this, left)
        }
    }
}
