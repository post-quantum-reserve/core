package org.continuon.aegis

import android.app.AlertDialog
import android.os.Build
import android.view.MotionEvent
import android.view.Window
import android.view.WindowManager

/** For every window of the app. Android sets both for each window by itself. */
internal fun guardWindow(w: Window) {
    // Keeps the summary and the signing QR out of screenshots, screen
    // recordings and the recent-apps thumbnail.
    w.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
    // Hides what other apps draw over this window.
    if (Build.VERSION.SDK_INT >= 31) w.setHideOverlayWindows(true)
}

/** A dialog has its own window, so it needs its own [guardWindow] and
 * [CoverGuard]. The guard's message goes above the dialog's own: one at the
 * bottom of the screen would be behind the dialog. */
internal class GuardedDialog(activity: MainActivity, private val message: String) : AlertDialog(activity) {
    private val guard = CoverGuard { setMessage(CoverGuard.MESSAGE + "\n\n" + message) }

    init {
        guardWindow(checkNotNull(window))
        setMessage(message)
    }

    override fun dispatchTouchEvent(ev: MotionEvent) = guard.pass(ev) { super.dispatchTouchEvent(it) }
}
