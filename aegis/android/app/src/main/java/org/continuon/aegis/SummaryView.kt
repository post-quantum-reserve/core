package org.continuon.aegis

import android.graphics.Color
import org.json.JSONArray
import org.json.JSONObject

// The parts of the payment summary (phone-verifier.md §6) that the owner reads
// both before Confirm and again before the release of a held payment (§5.6).

/** The network, every output, the fee and the total. */
internal fun Ui.paid(s: JSONObject) {
    val net = s.getString("network")
    text("Network: $net", bold = true, color = if (net == "mainnet") Color.BLACK else Ui.AMBER)
    val outs = s.getJSONArray("outputs")
    for (i in 0 until outs.length()) {
        val o = outs.getJSONObject(i)
        val amount = Ui.sats(o.getLong("sats"))
        // optString turns a JSON null (an output with no address) into "null".
        val addr = if (o.isNull("address_grouped")) "(no address)" else o.getString("address_grouped")
        when (o.getString("role")) {
            "payee" -> {
                text("Pay ${o.getString("name")}: $amount", bold = true)
                text(addr, mono = true, bold = true)
            }
            "change" -> text("Change: $amount, returns to your wallet, internal address ${o.getInt("index")}")
            // §5.3: another approved payment's change is on this address already.
            "used_change" -> {
                text("Change: $amount, to an address of yours that is already used", color = Ui.AMBER)
                text(addr, mono = true)
            }
            "self" -> {
                text("To yourself: $amount, receive address ${o.getInt("index")}")
                text(addr, mono = true)
            }
            else -> {
                text("UNKNOWN RECIPIENT: $amount", bold = true, color = Ui.RED)
                text(addr, mono = true, bold = true, color = Ui.RED)
            }
        }
    }
    val fee = if (s.isNull("fee")) "unknown" else "${s.getLong("fee")} sats" +
        (if (s.isNull("fee_rate")) "" else " (${s.getString("fee_rate")} sat/vB)")
    text("Fee: $fee")
    val ins = s.getJSONArray("inputs")
    // §5.1#2: a Taproot signature commits to every input amount.
    if ((0 until ins.length()).any { claimed(ins.getJSONObject(it)) }) {
        text("The fee uses input amounts that your wallet claims and this phone could not check. If one is false, the network refuses the signed payment.", color = Ui.AMBER)
    }
    text("Total leaving the wallet: " + if (s.isNull("debit")) "unknown" else Ui.sats(s.getLong("debit")), bold = true)
}

/** What the payment does to other payments and coins, and its inputs. */
internal fun Ui.details(s: JSONObject) {
    val earlier = s.optJSONArray("earlier") ?: JSONArray()
    for (i in 0 until earlier.length()) {
        val e = earlier.getJSONObject(i)
        text("You already approved ${e.getLong("sats")} sats to ${e.getString("name")} on ${Ui.time(e.getLong("confirmed_at"))}. This is another payment: both can go through.", color = Ui.AMBER)
    }
    conflicts(s)
    leftBehind(s)
    if (!s.isNull("relay_error")) text(s.getString("relay_error"), color = Ui.RED)
    text("Inputs", bold = true)
    val ins = s.getJSONArray("inputs")
    for (i in 0 until ins.length()) {
        val n = ins.getJSONObject(i)
        text("${n.getString("outpoint")} · " + if (n.isNull("sats")) "amount unknown" else "${n.getLong("sats")} sats" + if (claimed(n)) " (not checked)" else "", mono = true, size = 11f)
    }
    text("txid ${s.getString("txid")}", mono = true, size = 11f)
}

internal fun reason(name: String) = when (name.substringAfter('-').substringBefore('.')) {
    "tampering" -> "sign of tampering"
    "signed-return" -> "wrong result from the signer"
    "not-intended" -> "not what you intended"
    "not-intended-compromised" -> "not what you intended, computer may be compromised"
    else -> "refused"
}

/** The kept record [o] of a refused payment (§7 step 4), which an older version
 * of the app may have written: read a newer field only where it is there. The
 * desktop smoke test runs this on such records. [offer] makes the button for
 * the report in the summary. */
internal fun Ui.refused(name: String, o: JSONObject, offer: (JSONObject) -> Unit) {
    val s = o.getJSONObject("summary")
    text("${Ui.time(o.getLong("time"))}: ${reason(name)}", bold = true)
    // A Trezor's result has its reasons one level down.
    val findings = (s.optJSONObject("report")?.optJSONArray("findings") ?: s.optJSONArray("findings")) ?: JSONArray()
    for (i in 0 until findings.length()) text(findings.getString(i), color = Ui.RED)
    if (s.has("outputs")) paid(s)
    if (!s.isNull("txid")) text("txid ${s.getString("txid")}", mono = true, size = 11f)
    val r = s.optJSONObject("report")
    if (r != null && (r.has("default") || r.has("error"))) offer(s)
    else text(if (s.optString("decision") in listOf("MATCH", "WAIT")) "No report to share: the checks found nothing wrong with this payment." else "No report to share was kept with this record.", size = 13f)
}
