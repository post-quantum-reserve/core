package org.continuon.aegis

import android.app.AlertDialog
import android.view.MotionEvent

/** A dialog has its own window, so it needs its own [CoverGuard]. */
internal class GuardedDialog(activity: MainActivity) : AlertDialog(activity) {
    private val guard = CoverGuard { activity.toast(CoverGuard.MESSAGE) }

    override fun dispatchTouchEvent(ev: MotionEvent) = guard.pass(ev) { super.dispatchTouchEvent(it) }
}
