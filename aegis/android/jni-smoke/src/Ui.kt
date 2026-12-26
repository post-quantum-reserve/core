package org.continuon.aegis

import org.json.JSONObject

/** Stands in for the app's Ui.kt, which needs Android's views: the same
 * members, but each text is only written down in [said]. */
class Ui {
    val said = mutableListOf<String>()

    fun text(s: CharSequence, size: Float = 16f, bold: Boolean = false, color: Int = 0, mono: Boolean = false) {
        said += s.toString()
    }

    companion object {
        const val RED = 1
        const val AMBER = 2
        fun time(unix: Long) = "at $unix"
        fun sats(v: Long) = satsText(v)
    }
}

// Parts of a summary that no kept record shows, from screens this test does not compile.
internal fun Ui.conflicts(@Suppress("UNUSED_PARAMETER") s: JSONObject): Unit = error("not used here")
internal fun Ui.leftBehind(@Suppress("UNUSED_PARAMETER") s: JSONObject): Unit = error("not used here")
