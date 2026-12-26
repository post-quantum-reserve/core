package org.continuon.aegis

import org.json.JSONObject

// Limits for one payee (phone-verifier.md §4.2, §5.2) and the address windows
// (§5.3). Rust decides what loosens a limit and when it takes effect.

private val PAYEE_CAPS = listOf(
    Triple("payee_cap", "cap", "Per-payment cap"),
    Triple("payee_day_cap", "day_cap", "24-hour cap"),
    Triple("payee_month_cap", "month_cap", "30-day cap"),
)

/** The smallest window the app offers is the default: §5.3 only raises it. */
private val WINDOW = 20L..1000L

private val WINDOWS = listOf("external" to "Receive window", "internal" to "Change window")

/** One line with the caps in force for the payee [e]. */
internal fun payeeCaps(e: JSONObject): String {
    val set = PAYEE_CAPS.filter { (_, k, _) -> !e.isNull(k) }
    return if (set.isEmpty()) "No limits of its own." else set.joinToString("\n") { (_, k, label) -> "$label: ${Ui.sats(e.getLong(k))}" }
}

internal fun MainActivity.payeeLimits(name: String): Unit = page {
    title("Limits for $name")
    val view = Aegis.view()
    if (view.optString("result") == "error") {
        text("HOLD. Aegis could not read its state: ${view.optString("error")}", color = Ui.RED)
        return@page
    }
    val payees = view.getJSONArray("payees")
    val e = (0 until payees.length()).map { payees.getJSONObject(it) }.firstOrNull { it.getString("name") == name }
    if (e == null) {
        text("$name is no longer in the payee book.")
        return@page
    }
    text("These count only what $name is paid. The caps on the Rules screen count every payment, fees included, and apply as well. A payment above any of them can only start a hold of at least 24 hours.", size = 13f)
    text("Setting or lowering a limit applies at once, also to payments on hold. Raising or removing one needs a chain sync from the last hour and takes effect after 24 hours.", size = 13f)
    for ((kind, key, label) in PAYEE_CAPS) {
        text("$label (sats)", bold = true)
        val field = edit("$label, empty for none", if (e.isNull(key)) "" else e.getLong(key).toString(), number = true)
        button("Save $label (needs unlock)") {
            val typed = field.text.toString().trim()
            val sats = typed.toLongOrNull()
            if (typed.isNotEmpty() && sats == null) return@button toast("Enter a whole number of sats, or leave it empty for no limit.")
            setRule(JSONObject().put("kind", kind).put("payee", name).put("value", sats ?: JSONObject.NULL)) { payeeLimits(name) }
        }
    }
    waiting(view) { it.optString("payee") == name }
}

internal fun MainActivity.windows(): Unit = page {
    title("Address windows")
    val view = Aegis.view()
    if (view.optString("result") == "error") {
        text("HOLD. Aegis could not read its state: ${view.optString("error")}", color = Ui.RED)
        return@page
    }
    text("How many addresses past the last used one Aegis takes for yours. The usual number is ${WINDOW.first}. Raise it only if your wallet skipped more addresses than that.", size = 13f)
    text("A wider window also lets a computer send change further ahead, where another wallet may not find it after a restore. Your wallet's gap limit should be at least as large.", color = Ui.AMBER, size = 13f)
    text("Raising a window needs a chain sync from the last hour and takes effect after 24 hours. Lowering it applies at once, also to payments on hold: one whose change lies past the new limit is then refused as if the computer had changed it.", size = 13f)
    text("Each sync asks your server for every address in the window, one at a time. With 1,000 on both, that is about 2,000 requests: minutes on a slow connection, and a sync stops after 10 minutes.", size = 13f)
    val now = view.getJSONObject("window")
    for ((chain, label) in WINDOWS) {
        text("$label (${WINDOW.first} to ${WINDOW.last} addresses)", bold = true)
        val field = edit(label, now.getLong(chain).toString(), number = true)
        button("Save $label (needs unlock)") {
            val n = field.text.toString().trim().toLongOrNull()
            if (n == null || n !in WINDOW) return@button toast("Enter a number from ${WINDOW.first} to ${WINDOW.last}.")
            setRule(JSONObject().put("kind", "window").put("chain", chain).put("value", n)) { windows() }
        }
    }
    waiting(view) { it.getString("kind") == "window" }
}

/** The changes in [view] that wait to take effect and that [shown] picks. */
internal fun Ui.waiting(view: JSONObject, shown: (JSONObject) -> Boolean = { true }) {
    val pending = view.getJSONArray("pending")
    val some = (0 until pending.length()).map { pending.getJSONObject(it) }.filter { shown(it.getJSONObject("setting")) }
    if (some.isEmpty()) return
    text("Waiting to take effect", bold = true)
    for (p in some) text("${change(p.getJSONObject("setting"))} ${Ui.time(p.getLong("at"))} at the earliest", size = 13f)
    text("To drop a waiting change, save the value now in force again.", size = 13f)
}

private fun change(s: JSONObject): String {
    val kind = s.getString("kind")
    val label = MainActivity.CAPS.firstOrNull { it.first == kind }?.second
        ?: PAYEE_CAPS.firstOrNull { it.first == kind }?.let { "${s.getString("payee")}: ${it.third} (sats)" }
        ?: WINDOWS.firstOrNull { kind == "window" && it.first == s.getString("chain") }?.second
    return when {
        kind == "allow_rbf" -> "Replace-by-fee allowed"
        kind == "cooling_off" -> "${s.getString("payee")}: cooling-off of ${s.getLong("value") / 3600} hours"
        s.isNull("value") -> "$label → no limit"
        else -> "${label ?: kind} → ${s.get("value")}"
    }
}
