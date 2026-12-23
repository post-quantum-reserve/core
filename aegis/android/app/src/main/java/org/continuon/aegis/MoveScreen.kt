package org.continuon.aegis

import org.json.JSONArray
import org.json.JSONObject

// Move the coins off an address whose key is public (phone-verifier.md §4.6).
// Rust builds the PSBT; it then goes to the same summary, Confirm and signer
// as any transfer to the owner's own wallet. Nothing here starts by itself.

/** The address to empty, as the exposed-keys view gave it. [rate] keeps what
 * the owner typed, for Back. */
private class From(val script: String, val address: String, val confirmed: String) {
    var rate = ""
}

/** The way to a move, under an address in the exposed-keys view. */
internal fun MainActivity.offerMove(ui: Ui, x: JSONObject) {
    // Only confirmed coins can move.
    if (x.getString("confirmed") == "0") return
    val from = From(x.getString("script"), x.getString("address"), x.getString("confirmed"))
    ui.button("Move these coins") { go { move(from) } }
}

private fun MainActivity.move(from: From): Unit = page {
    title("Move coins off this address")
    text(from.address, mono = true, bold = true)
    text("At least ${Ui.sats(from.confirmed)} confirmed")
    text("The phone builds a transfer to a new address of the same account, and your signer signs it. The fee comes out of the amount. Your backup stays the same.")
    gap()
    text("What a move shows to others", bold = true)
    text("Anyone reading the chain can guess that the new address belongs to the same owner. A move never adds coins from another address. Moving several addresses close together in time, or later spending the new coins together, still suggests that they have one owner.")
    text("The phone does not know which addresses a computer wallet gave out. If the new address is one of them, the person who has it sees the moved coins, and a payment to it puts both on one address.")
    text("While the move waits to confirm, it shows the old address's key again.")
    gap()
    val rate = edit("Fee rate in sat/vB", from.rate)
    text("Aegis does not estimate fees yet. Look up the current rate. Your fee cap applies to whatever you enter. The next page shows the fee before you confirm.", size = 13f)
    button("Build the move") {
        from.rate = rate.text.toString()
        build(from, false)
    }
}

private fun MainActivity.build(from: From, useCommitted: Boolean): Unit = synced(MainActivity.FRESH, false) {
    val r = Aegis.build(JSONObject().put("move", from.script).put("fee_rate", from.rate.trim()).put("use_committed", useCommitted))
    val held = r.optJSONArray("held_by") ?: JSONArray()
    val review = { summary(unhex(r.getString("psbt")), r.getJSONObject("intended").toString()) }
    when {
        r.optString("result") != "ok" -> go { heldBack(from, errorText(r), held, null) }
        held.length() > 0 -> go { heldBack(from, null, held, review) }
        else -> go(review)
    }
}

/** No move was built ([why]), or one that leaves coins of earlier payments
 * behind ([review] opens it). [held] lists those payments, if any. */
private fun MainActivity.heldBack(from: From, why: String?, held: JSONArray, review: (() -> Unit)?): Unit = page {
    title(if (review == null) "No move was built" else "Some coins would stay behind")
    if (why != null) text(why, color = Ui.RED)
    if (held.length() == 0) return@page
    gap()
    text("Coins on this address are held back for:", bold = true)
    earlier(held)
    text("If you move those coins too, the move stops the payment they were for only if the move confirms first. If that payment confirms first, it stops the move.", color = Ui.AMBER)
    if (review != null) button("Move only the other coins") { go(review) }
    button("Move those coins too") { build(from, true) }
    button("Payments and holds") { go { approvals() } }
}

/** Where an approved transfer to the owner's own wallet goes, to compare with
 * the signer's screen. A payment has none; [brief] shows its payees. */
internal fun Ui.toSelf(approval: JSONObject?) {
    val a = approval?.optJSONArray("to_self") ?: return
    for (i in 0 until a.length()) {
        val o = a.getJSONObject(i)
        text("To yourself: ${Ui.sats(o.getLong("sats"))}", bold = true)
        if (!o.isNull("address")) text(o.getString("address"), mono = true, size = 13f)
    }
}
