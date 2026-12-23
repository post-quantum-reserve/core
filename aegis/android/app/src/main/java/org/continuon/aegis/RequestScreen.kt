package org.continuon.aegis

import org.json.JSONObject

// Check a wallet's payment against a payment request the phone scanned itself
// (phone-verifier.md §5.2). Rust then wants exactly one payment, of that amount
// to that address.

internal fun MainActivity.scanRequest(psbt: ByteArray): Unit = go {
    scan(MainActivity.Purpose.Text { s ->
        val r = Aegis.payRequest(s)
        replace { if (r.optString("result") == "ok") request(psbt, r) else unusable(errorText(r)) }
    })
}

private fun MainActivity.unusable(why: String): Unit = page {
    title("Not checked against this request")
    text(why, color = Ui.RED)
    text("Do not confirm the payment before you know why.")
    button("Back to the payment") { onBackPressedCompat() }
}

/** The request [r] as read, for the owner to confirm its amount. */
private fun MainActivity.request(psbt: ByteArray, r: JSONObject): Unit = page {
    val payee = r.getString("payee")
    title("Request to pay $payee")
    text(r.getString("address"), mono = true, bold = true)
    text(
        if (r.isNull("sats")) "The request names no amount. Enter the one you mean to pay."
        else "The request asks for ${Ui.sats(r.getLong("sats"))}. Check that this is what you mean to pay.",
        color = Ui.AMBER,
    )
    val sats = edit("Amount in sats", if (r.isNull("sats")) "" else r.getLong("sats").toString(), number = true)
    button("Check the payment against this request") {
        val n = sats.text.toString().trim().toLongOrNull()
        if (n == null || n <= 0) return@button toast("Enter a whole, positive amount in sats.")
        // This page and the summary it came from.
        replace(2) { summary(psbt, JSONObject().put("payee", payee).put("sats", n).put("script", r.getString("script")).toString()) }
    }
}

/** On the summary of a wallet's payment: the request it was checked against. */
internal fun MainActivity.requested(ui: Ui, psbt: ByteArray, intended: JSONObject): Unit = ui.run {
    text("Checked against the request you scanned: ${Ui.sats(intended.getLong("sats"))} to ${intended.getString("payee")}, to the exact address in it.", size = 13f)
    button("Check without this request") {
        replace { summary(psbt, "") }
    }
}
