package org.continuon.aegis

import org.json.JSONObject

// The coins on addresses whose public key is already public (phone-verifier.md
// §4.6). It must not call any coin quantum-safe.

internal fun MainActivity.exposed() = synced(MainActivity.FRESH, false) { go { exposure() } }

private fun MainActivity.exposure(): Unit = page {
    title("Exposed keys")
    val r = Aegis.exposure()
    if (r.optString("result") != "ok") {
        text(errorText(r), color = Ui.RED)
        return@page
    }
    if (r.getBoolean("old")) text("The last sync is not from the past 24 hours, so this may be out of date.", color = Ui.RED)
    text(r.getString("about"))
    gap()
    if (r.getString("kind") == "p2tr") {
        text("Coins in this account", bold = true)
        amounts(r.getJSONObject("total"))
    } else {
        text("Key already public", bold = true, color = Ui.AMBER)
        amounts(r.getJSONObject("exposed"), "At least ")
        val a = r.getJSONArray("addresses")
        for (i in 0 until a.length()) {
            val x = a.getJSONObject(i)
            gap()
            text("${if (x.getBoolean("change")) "Change" else "Receive"} address ${x.getInt("index")}", size = 13f)
            text(x.getString("address"), mono = true, size = 13f)
            amounts(x, "At least ")
            offerMove(this, x)
        }
        gap()
        text("Key not seen in any transaction the phone knows", bold = true)
        amounts(r.getJSONObject("hidden"))
    }
    gap()
    text(r.getString("single_way"), size = 13f)
    text(r.getString("limits"), size = 13f)
}

private fun Ui.amounts(a: JSONObject, atLeast: String = "") {
    text(atLeast + Ui.sats(a.getString("confirmed")))
    if (a.getString("leaving") != "0") text("and ${Ui.sats(a.getString("leaving"))} being spent by a payment that is not confirmed yet")
    if (a.getString("arriving") != "0") text("and ${Ui.sats(a.getString("arriving"))} arriving, not confirmed yet")
}

/** What the payment leaves on the addresses it spends from. It never changes the decision. */
internal fun Ui.leftBehind(s: JSONObject) {
    val l = s.optJSONObject("left_behind") ?: return
    if (l.has("sats")) {
        text("Left on an address this payment spends from: ${Ui.sats(l.getString("sats"))}", bold = true, color = Ui.AMBER)
        val a = l.getJSONArray("addresses")
        for (i in 0 until a.length()) {
            val x = a.getJSONObject(i)
            text("${x.getString("address")}: ${Ui.sats(x.getString("sats"))}", mono = true, size = 13f)
        }
    }
    text(l.getString("note"), size = 13f)
}
