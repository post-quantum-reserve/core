package org.continuon.aegis

import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.text.InputType
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Small view builders: the debug app draws its screens in code, no layouts. */
class Ui(private val ctx: Context) {
    val root = LinearLayout(ctx).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(16), dp(16), dp(16), dp(16))
    }

    fun scroll(): View = ScrollView(ctx).apply { addView(root) }

    fun dp(v: Int) = (v * ctx.resources.displayMetrics.density).toInt()

    fun title(s: String) = text(s, size = 22f, bold = true)

    fun text(
        s: CharSequence,
        size: Float = 16f,
        bold: Boolean = false,
        color: Int = Color.BLACK,
        mono: Boolean = false,
    ): TextView = TextView(ctx).apply {
        text = s
        textSize = size
        setTextColor(color)
        setTextIsSelectable(true)
        typeface = when {
            mono && bold -> Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
            mono -> Typeface.MONOSPACE
            bold -> Typeface.DEFAULT_BOLD
            else -> Typeface.DEFAULT
        }
        setPadding(0, dp(4), 0, dp(4))
        root.addView(this)
    }

    fun button(s: String, enabled: Boolean = true, onClick: () -> Unit): Button = Button(ctx).apply {
        text = s
        isEnabled = enabled
        isAllCaps = false
        setOnClickListener { onClick() }
        root.addView(this, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
    }

    fun edit(hint: String, value: String = "", number: Boolean = false, lines: Int = 1): EditText = EditText(ctx).apply {
        this.hint = hint
        setText(value)
        inputType = if (number) InputType.TYPE_CLASS_NUMBER else if (lines > 1) {
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        } else {
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        }
        if (lines > 1) minLines = lines
        root.addView(this)
    }

    fun add(v: View, height: Int = ViewGroup.LayoutParams.WRAP_CONTENT) {
        root.addView(v, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, height))
    }

    fun gap() = text("", size = 6f)

    companion object {
        val RED = Color.rgb(0xb0, 0x00, 0x20)
        val AMBER = Color.rgb(0x9a, 0x5b, 0x00)
        val GREEN = Color.rgb(0x1b, 0x6e, 0x20)

        fun time(unix: Long): String =
            SimpleDateFormat("EEE d MMM HH:mm", Locale.getDefault()).format(Date(unix * 1000))

        /** With the year and the zone, for a time that may be far off. */
        fun date(unix: Long): String =
            SimpleDateFormat("d MMMM yyyy, HH:mm z", Locale.getDefault()).format(Date(unix * 1000))

        fun decisionColor(d: String) = when (d) {
            "MATCH" -> GREEN
            "WAIT" -> AMBER
            else -> RED
        }

        fun sats(v: Long): String = "%,d sats (%s BTC)".format(v, "%d.%08d".format(v / 100_000_000, v % 100_000_000))

        /** An amount from Rust as decimal digits: a server's made-up ones can be past a Long. */
        fun sats(v: String): String = v.toLongOrNull()?.let { sats(it) } ?: "$v sats"
    }
}
