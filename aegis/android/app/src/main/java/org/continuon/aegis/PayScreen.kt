package org.continuon.aegis

import org.json.JSONArray
import org.json.JSONObject

// Create a payment on the phone (phone-verifier.md §3.5). Rust builds the PSBT;
// it then goes to the same summary, Confirm and hold as a scanned one.

/** An enrolled address to pay, and the amount a scanned request asked for. */
private class Pay(val payee: String, val script: String, val address: String, val sats: Long?)

internal fun MainActivity.pay(): Unit = page {
    title("Create a payment")
    val v = Aegis.view()
    if (v.optString("result") == "error") {
        text("HOLD. Aegis could not read its state: ${v.optString("error")}", color = Ui.RED)
        return@page
    }
    text("The phone builds the payment and your signer signs it. The computer takes no part.")
    button("Scan a payment request") {
        go {
            scan(MainActivity.Purpose.Text { s ->
                val r = Aegis.payRequest(s)
                replace {
                    if (r.optString("result") != "ok") refusedRequest(errorText(r))
                    else amount(Pay(r.getString("payee"), r.getString("script"), r.getString("address"), if (r.isNull("sats")) null else r.getLong("sats")))
                }
            })
        }
    }
    gap()
    text("Or choose a payee", bold = true)
    val p = v.getJSONArray("payees")
    var any = false
    for (i in 0 until p.length()) {
        val e = p.getJSONObject(i)
        val a = e.getJSONArray("addresses")
        for (j in 0 until a.length()) {
            val x = a.getJSONObject(j)
            if (!x.getBoolean("usable") || x.isNull("address")) continue
            any = true
            text(x.getString("address"), mono = true, size = 13f)
            val to = Pay(e.getString("name"), x.getString("script"), x.getString("address"), null)
            button("Pay ${to.payee}") { go { amount(to) } }
        }
    }
    if (!any) text("Your payee book has no address to pay. Add a payee first, in the payee book.")
}

private fun MainActivity.refusedRequest(why: String): Unit = page {
    title("Cannot pay this request")
    text(why, color = Ui.RED)
}

private fun MainActivity.amount(to: Pay): Unit = page {
    title("Pay ${to.payee}")
    text(to.address, mono = true, bold = true)
    if (to.sats != null) text("The request asks for ${Ui.sats(to.sats)}. Check that this is what you mean to pay.", color = Ui.AMBER)
    val sats = edit("Amount in sats", to.sats?.toString() ?: "", number = true)
    val rate = edit("Fee rate in sat/vB")
    text("Aegis does not estimate fees yet. Look up the current rate. Your fee cap applies to whatever you enter.", size = 13f)
    button("Build the payment") {
        val n = sats.text.toString().trim().toLongOrNull()
        if (n == null || n <= 0) return@button toast("Enter a whole, positive amount in sats.")
        build(
            JSONObject().put("payee", to.payee).put("script", to.script).put("sats", n)
                .put("fee_rate", rate.text.toString().trim()).put("use_committed", false).put("again", false)
        )
    }
}

private fun MainActivity.build(ask: JSONObject): Unit = synced(MainActivity.FRESH, false) {
    val r = Aegis.build(ask)
    when (r.optString("result")) {
        "ok" -> go { summary(unhex(r.getString("psbt")), r.getJSONObject("intended").toString()) }
        "already" -> go { already(ask, r.getJSONArray("payments")) }
        else -> go { notBuilt(ask, r) }
    }
}

private fun JSONObject.with(k: String) = JSONObject(toString()).put(k, true)

/** §3.5: an approval in force already pays this payee this amount. */
private fun MainActivity.already(ask: JSONObject, payments: JSONArray): Unit = page {
    title("You already approved this payment")
    text("${ask.getString("payee")}, ${Ui.sats(ask.getLong("sats"))}. If it never reached the network, continue with it instead of paying twice.", color = Ui.AMBER)
    earlier(payments)
    for (i in 0 until payments.length()) {
        val p = payments.getJSONObject(i)
        if (p.getBoolean("signable")) button("Show the signing QR from ${Ui.time(p.getLong("confirmed_at"))} again") { reshow(p.getString("txid")) }
    }
    button("Payments and holds") { go { approvals() } }
    gap()
    button("Pay a second time") { build(ask.with("again")) }
}

private fun MainActivity.notBuilt(ask: JSONObject, r: JSONObject): Unit = page {
    title("No payment was built")
    text(errorText(r), color = Ui.RED)
    val held = r.optJSONArray("held_by") ?: return@page
    if (held.length() == 0) return@page
    gap()
    text("Coins are held back for:", bold = true)
    earlier(held)
    text("A payment you released keeps its coins held back even if it was never sent. You can use those coins here. Then this payment and the one they were for cannot both go through: whichever confirms first cancels the other.")
    button("Use those coins too") { build(ask.with("use_committed")) }
}

private fun Ui.earlier(payments: JSONArray) {
    for (i in 0 until payments.length()) {
        val p = payments.getJSONObject(i)
        val paid = p.getJSONArray("paid")
        val to = (0 until paid.length()).joinToString { paid.getJSONObject(it).run { "${getString("name")} ${Ui.sats(getLong("sats"))}" } }
        text("${to.ifEmpty { "A transfer to yourself" }}, ${if (p.getString("status") == "held") "on hold" else "released"}, confirmed by you ${Ui.time(p.getLong("confirmed_at"))}")
    }
}

/** The payments in force that this one would cancel, on its summary. */
internal fun Ui.conflicts(s: JSONObject) {
    val c = s.optJSONArray("conflicts") ?: return
    if (c.length() == 0) return
    text("This payment spends the same coins as a payment you approved earlier. Only one of them can go through:", bold = true, color = Ui.AMBER)
    earlier(c)
}
