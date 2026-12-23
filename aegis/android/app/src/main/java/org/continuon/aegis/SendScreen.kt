package org.continuon.aegis

import android.widget.Toast
import org.json.JSONObject

// Send a signed payment that this phone built through the owner's own server
// (phone-verifier.md §3.5). What a wallet built goes back to that wallet.

/** One try at sending: it goes on while the phone is turned. */
private class Sending(val txid: String, val returned: ByteArray) {
    var answer: JSONObject? = null
    /** Draws the answer on its page, or tells an owner who has left it. */
    var page: (() -> Unit)? = null
}

/** On the page of the checked result. */
internal fun MainActivity.sendOffer(ui: Ui, txid: String, returned: ByteArray): Unit = ui.run {
    val server = Aegis.server()
    if (server == null) {
        text("To send it from this phone, set your Electrum server on the Chain and server screen, then scan the signer's result again. Or give the transaction below to any wallet to send.")
        return@run
    }
    button("Send it through ${server.endpoint}") { send(txid, returned) }
    text("Your server then sees this payment come from your phone. Or give the transaction below to any wallet to send.", size = 13f)
}

/** Sync and check the signer's result once more, then send it. */
private fun MainActivity.send(txid: String, returned: ByteArray): Unit = synced(MainActivity.RELEASE_FRESH, true) {
    val r = Aegis.checkSigned(txid, returned)
    if (r.getString("decision") != "MATCH" || r.isNull("tx") || !r.optBoolean("built")) {
        // The sync may have shown it spent or replaced: say what the check says.
        return@synced replace { signedResult(txid, returned) }
    }
    // A Trezor session that is over would draw its page over this one.
    TrezorDesk.left()
    val s = Sending(txid, returned)
    ChainSync.send(unhex(r.getString("tx")), mainExecutor) {
        s.answer = it
        s.page?.invoke()
    }
    go { sending(s) }
}

/** A title for the server's answer [r], and what it means. */
private fun outcome(r: JSONObject): Pair<String, String> {
    val why = r.optString("error")
    return if (r.optString("result") == "ok") {
        "The server took the payment" to "That is only its receipt. Payments and holds shows it as confirmed after a sync once it is 6 blocks deep, usually in about an hour."
    } else when (r.optString("code")) {
        "refused" -> "The server refused the payment" to "$why\nIt can also say this when it already has the payment, for example from an earlier try."
        "unsent" -> "This try did not send the payment" to "$why\nIf you tried before, that try may have sent it."
        else -> "It is not known whether the payment was sent" to why
    }
}

private fun MainActivity.sending(s: Sending): Unit = page {
    kept = { sending(s) }
    val at = epoch
    s.page = {
        if (!isDestroyed && epoch == at) replace { sending(s) }
        else Toast.makeText(applicationContext, outcome(s.answer!!).first, Toast.LENGTH_LONG).show()
    }
    val r = s.answer
    if (r == null) {
        title("Sending the payment")
        text("Waiting for your server's answer.")
        return@page
    }
    val (what, more) = outcome(r)
    val ok = r.optString("result") == "ok"
    title(what)
    text(more, color = if (ok) android.graphics.Color.BLACK else Ui.RED)
    if (!ok) {
        text("Sending the same payment again is safe: it can be paid only once. Do not create a new one instead before you know what happened to this one.", color = Ui.AMBER)
        button("Back to the signed transaction") { replace { signedResult(s.txid, s.returned) } }
    }
    button("Payments and holds") { reset { approvals() } }
    button("Home") { resetHome() }
}
