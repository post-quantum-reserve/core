package org.continuon.aegis

import org.json.JSONObject

// Check a wallet's payment against a payment request the phone scanned itself
// (phone-verifier.md §5.2). Rust then wants exactly one payment, of that amount
// to that address.

internal fun MainActivity.scanRequest(psbt: ByteArray): Unit = go {
    scan(MainActivity.Purpose.Text { s ->
        val r = Aegis.payRequest(s)
        when (r.optString("result")) {
            "ok" -> replace { request(psbt, r) }
            // This page and the summary it came from.
            "not_enrolled" -> replace(2) { notEnrolled(psbt, r) }
            else -> replace { unusable(errorText(r)) }
        }
    })
}

private fun MainActivity.unusable(why: String): Unit = page {
    title("Not checked against this request")
    text(why, color = Ui.RED)
    text("Do not confirm the payment before you know why.")
    button("Back to the payment") { onBackPressedCompat() }
}

/** The request names an address that no payee has (§5.2): no payment passes that. */
private fun MainActivity.notEnrolled(psbt: ByteArray, r: JSONObject): Unit = page {
    title("REJECT")
    text("The request you scanned asks for a payment to an address that is not in your payee book:", color = Ui.RED)
    text(r.getString("address"), mono = true, bold = true)
    text("Add the payee first, after checking the address with them. A payment to a new payee waits at least 24 hours.")
    button("Check without this request") { replace { summary(psbt, "") } }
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
        // `address` and `asked` are only for [requested]; Rust checks the script.
        val i = JSONObject().put("payee", payee).put("sats", n).put("script", r.getString("script")).put("address", r.getString("address"))
        if (!r.isNull("sats")) i.put("asked", r.getLong("sats"))
        replace(2) { summary(psbt, i.toString()) }
    }
}

/** On the summary of a wallet's payment: the request it was checked against. */
internal fun MainActivity.requested(ui: Ui, psbt: ByteArray, intended: JSONObject): Unit = ui.run {
    val sats = intended.getLong("sats")
    val asked = if (intended.has("asked")) intended.getLong("asked") else null
    text("Checked against the request you scanned. It must be paid at this exact address of ${intended.getString("payee")}:", size = 13f)
    text(intended.getString("address"), mono = true, size = 13f)
    if (asked == sats) text("It asks for ${Ui.sats(sats)}.", size = 13f)
    else text((if (asked == null) "It names no amount." else "It asks for ${Ui.sats(asked)}.") + " Checked against the amount you entered: ${Ui.sats(sats)}.", color = Ui.AMBER, size = 13f)
    button("Check without this request") {
        replace { summary(psbt, "") }
    }
}
