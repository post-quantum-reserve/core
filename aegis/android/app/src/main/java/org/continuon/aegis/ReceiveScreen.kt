package org.continuon.aegis

import android.content.ClipData
import android.content.ClipboardManager
import android.graphics.Color
import android.widget.ImageView
import org.json.JSONObject

/** An address the owner was given, and whether they compared it with the signer.
 * Its sync is a day old at [old], in [Aegis.uptime], whatever the phone clock says by then. */
internal class Receiving(
    val address: JSONObject, val compared: Boolean,
    val old: Long = Aegis.uptime() + 86_400 - if (address.isNull("synced_at")) 0 else Aegis.now() - address.getLong("synced_at"),
)

// The Receive screen (phone-verifier.md §4.4). Rust picks the address and
// records it before returning it; these screens only show the answer.

internal fun MainActivity.receive(): Unit = page {
    title("Receive")
    text("Get your address here, not from the computer: a compromised computer can show you someone else's address as yours.")
    text("Each new address is kept for one payer, so ask for one only when you need it.", size = 13f)
    button("Show a new address") {
        // The checks this makes are not a payment's: without a sync it still
        // shows an address, with a warning.
        synced(MainActivity.FRESH, false) {
            val r = Aegis.receive()
            go { if (r.optString("result") == "ok") received(Receiving(r, false)) else noAddress(errorText(r)) }
        }
    }
}

private fun MainActivity.noAddress(why: String): Unit = page {
    title("No address")
    text(why, color = Ui.RED)
}

/** Draws [r] again without asking for another address. */
internal fun MainActivity.received(r: Receiving) {
    kept = { received(r) }
    val a = r.address
    page {
        title("Receive address ${a.getInt("index")}")
        val net = a.getString("network")
        text("Network: $net", bold = true, color = if (net == "mainnet") Color.BLACK else Ui.AMBER)
        text(a.getString("address_grouped"), mono = true, bold = true)
        val img = ImageView(this@received)
        img.setImageBitmap(QrDisplay.render(a.getString("address")))
        add(img, dp(300))
        // The answer's note is from when it was given; this screen can stay longer.
        val old = Aegis.uptime() > r.old
        if (!a.isNull("sync_note")) text(a.getString("sync_note"), color = Ui.RED)
        else if (old) text(a.getString("day_old_note"), color = Ui.RED)
        if (!a.isNull("given_before_note")) text(a.getString("given_before_note"), color = Ui.RED)
        if (!a.isNull("synced_at")) text("Chain data synced ${Ui.time(a.getLong("synced_at"))}.", size = 13f)
        if (r.compared) {
            text("You compared this address with the signer.", color = Ui.GREEN)
        } else {
            text(a.getString("signer_note"), color = Ui.AMBER)
            button("The signer shows the same address") { replace { received(Receiving(a, true, r.old)) } }
            button("The signer shows another address") { replace { differs() } }
        }
        text(a.getString("copy_note"), size = 13f)
        button("Copy") {
            getSystemService(ClipboardManager::class.java)!!.setPrimaryClip(ClipData.newPlainText("address", a.getString("address")))
            toast("Copied.")
        }
        button("Home") { resetHome() }
    }
}

private fun MainActivity.differs(): Unit = page {
    title("Do not use this address")
    text("The phone and the signer must show the same address. Do not give it to anyone.", color = Ui.RED)
    text("Check that the signer uses the same wallet, passphrase, account and address number. If they are right and the addresses still differ, the account on this phone is not the signer's. Do not receive with it.")
    button("Home") { resetHome() }
}
