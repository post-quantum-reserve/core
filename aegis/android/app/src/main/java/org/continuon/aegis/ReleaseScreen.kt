package org.continuon.aegis

import org.json.JSONArray

// A payment on hold, read again in full (phone-verifier.md §5.6). Rust checks
// the stored bytes again with the hold and the instruction from Confirm.

/** Open the summary of the held payment [txid], on fresh chain data. */
internal fun MainActivity.review(txid: String): Unit = synced(MainActivity.RELEASE_FRESH, false) { go { held(txid) } }

private fun MainActivity.held(txid: String): Unit = page {
    val a = Reminders.findApproval(txid)
    if (a == null || a.getString("status") != "held") {
        title("Payment on hold")
        text("This payment is no longer on hold.")
        button("Payments and holds") { reset { approvals() } }
        return@page
    }
    val s = Aegis.review(txid)
    val decision = s.getString("decision")
    title(if (decision == "MATCH") "Ready to release" else decision)
    val findings = s.optJSONArray("findings") ?: JSONArray()
    for (i in 0 until findings.length()) text(findings.getString(i), color = Ui.decisionColor(decision))
    if (s.optBoolean("tampering")) {
        if (s.optBoolean("built")) {
            text("Something changed since this phone built the payment. Cancel it and build it again.", color = Ui.RED)
        } else {
            text(MainActivity.TAMPERING, color = Ui.RED)
            saveEvidence(unhex(s.getString("proposal")), s, "tampering")
        }
    }
    text("You confirmed this payment ${Ui.time(a.getLong("confirmed_at"))}. Nothing has been shown to the signer.")
    if (decision == "WAIT") {
        text("On hold until ${Ui.time(a.getLong("release_at"))}. Both the phone clock and the chain must pass it.", color = Ui.AMBER)
    }
    if (s.has("outputs")) {
        paid(s)
        details(s)
    }
    gap()
    text("Scammers often push for urgent payments. If anyone is rushing you, cancel.", color = Ui.AMBER)
    // The unlock comes last, so a page left open releases nothing.
    button("Release (needs unlock)", decision == "MATCH" && s.isNull("relay_error")) { release(txid) }
    button("Cancel payment") { cancel(txid) }
}
