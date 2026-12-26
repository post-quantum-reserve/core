package org.continuon.aegis

import android.view.MotionEvent

/**
 * Refuses touches while another app's window covers part of this one (§8.1).
 *
 * An app that may "display over other apps" could draw its own text over an
 * address or an amount. From Android 12 the system hides such windows while
 * Aegis is on screen (MainActivity.onCreate). Android 11 cannot do that, and
 * no version hides a picture-in-picture window, so a gesture that starts or
 * continues under one is dropped. The app's own windows, the keyboard and the
 * system bars do not count as covering.
 */
internal class CoverGuard(private val refused: () -> Unit) {
    enum class Touch { PASS, CANCEL, DROP }

    private var dropping = false

    /** What to do with the next touch event. Once dropped, a gesture stays
     * dropped until the finger comes down again. */
    fun judge(down: Boolean, covered: Boolean): Touch {
        if (down) dropping = covered
        else if (dropping) return Touch.DROP
        if (!covered) return Touch.PASS
        dropping = true
        refused()
        // What the finger already pressed must not fire when it lifts.
        return if (down) Touch.DROP else Touch.CANCEL
    }

    fun pass(ev: MotionEvent, next: (MotionEvent) -> Boolean): Boolean {
        val covered = ev.flags and (MotionEvent.FLAG_WINDOW_IS_OBSCURED or MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0
        when (judge(ev.actionMasked == MotionEvent.ACTION_DOWN, covered)) {
            Touch.PASS -> return next(ev)
            Touch.CANCEL -> {
                val cancel = MotionEvent.obtain(ev)
                cancel.action = MotionEvent.ACTION_CANCEL
                next(cancel)
                cancel.recycle()
            }
            Touch.DROP -> {}
        }
        return true
    }

    companion object {
        const val MESSAGE =
            "Another app is showing something on top of Aegis, so taps are ignored. Close it, or turn off \"Display over other apps\" for it in the phone's settings."
    }
}
