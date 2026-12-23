package org.continuon.aegis

import android.hardware.usb.UsbDevice
import android.os.Handler
import android.os.Looper
import android.view.View
import org.json.JSONObject
import java.io.IOException

// A Trezor connected by USB (phone-verifier.md §3.4). Rust decides what is
// sent and accepted; these screens show its state and pass on the owner's
// answers.

/**
 * The one session with a Trezor. It belongs to the process, not to a screen,
 * so turning the phone does not end it. Main thread only.
 */
internal object TrezorDesk {
    var run: TrezorRun? = null
        private set

    /** Draws the state again, on the screen that is up now. */
    var redraw: () -> Unit = {}

    private var asking = false
    private val main = Handler(Looper.getMainLooper())

    /**
     * Find the Trezor, get the owner's permission to use it and start a
     * session with [begin]. [failed] gets the reason if that does not work,
     * [started] is called once there is a [run].
     */
    fun connect(a: MainActivity, begin: (Long) -> String, failed: (String) -> Unit, started: () -> Unit) {
        if (run != null || asking) return
        if (!TrezorUsb.possible(a)) return failed("This phone cannot be connected to USB devices.")
        val found = TrezorUsb.devices(a)
        if (found.isEmpty()) return failed("No Trezor found. Connect it with a USB cable that carries data, not only power.")
        if (found.size > 1) return failed("More than one Trezor is connected. Leave only the one to use.")
        asking = true
        TrezorUsb.permit(a, found[0]) { granted ->
            asking = false
            when {
                a.isDestroyed || run != null -> {}
                !granted -> failed("Without your permission Aegis cannot use the Trezor.")
                else -> try {
                    start(a, found[0], TrezorUsb.open(a, found[0]), begin)
                    started()
                } catch (e: IOException) {
                    failed(e.message ?: "No connection.")
                }
            }
        }
    }

    private fun start(a: MainActivity, d: UsbDevice, pipe: TrezorPipe, begin: (Long) -> String) {
        val r = TrezorRun(pipe, begin = begin)
        run = r
        val stop = TrezorUsb.onUnplugged(a, d) { r.unplugged() }
        r.start {
            main.post {
                if (r.state.over) stop()
                if (run === r) redraw()
            }
        }
    }

    /** Back on the session's screen cancels it; once it is over, Back leaves. */
    fun back(): Boolean {
        val r = run ?: return false
        if (r.state.over) {
            close()
            return false
        }
        r.cancel()
        return true
    }

    fun close() {
        redraw = {}
        run?.close()
        run = null
    }
}

private const val ONLY_PHONE =
    "Use this Trezor only with this phone. If you unlock it for a computer, that computer can ask it to sign anything, and neither Aegis nor a waiting period can stop it."

/** Which account to read, before the Trezor is asked. */
internal fun MainActivity.trezorEnroll(): Unit = page {
    title("Account from a Trezor")
    val v = Aegis.view()
    if ((v.optJSONArray("payees")?.length() ?: 0) + (v.optJSONArray("approvals")?.length() ?: 0) > 0) {
        text("Another account can be enrolled only with an empty payee book and no approvals.", color = Ui.RED)
        return@page
    }
    text("For a Trezor Safe 3. It has not been tried with a real Trezor yet.", color = Ui.AMBER)
    text(ONLY_PHONE, color = Ui.AMBER)
    // Debug build: no real funds.
    val net = edit("Network: testnet, signet or regtest (no mainnet in this debug build)", network()?.takeIf { it != "mainnet" } ?: "regtest")
    text("Account number, 1 for the first", size = 13f)
    val number = edit("1", "1", number = true)
    fun read(kind: String) {
        val n = net.text.toString().trim()
        if (n !in listOf("testnet", "signet", "regtest")) return toast("Give testnet, signet or regtest.")
        val account = number.text.toString().toIntOrNull()?.takeIf { it >= 1 } ?: return toast("The account number starts at 1.")
        TrezorDesk.connect(this@trezorEnroll, { Native.trezorEnroll(it, n, kind, account - 1) }, ::toast) { go { trezor() } }
    }
    text("Connect the Trezor with a USB cable, then choose the account type.")
    button("Native SegWit (P2WPKH, addresses with …1q)") { read("p2wpkh") }
    button("Taproot (P2TR, addresses with …1p)") { read("p2tr") }
}

/** The running or finished session, drawn from its state. */
internal fun MainActivity.trezor() {
    TrezorDesk.redraw = { if (!isDestroyed) drawTrezor() }
    drawTrezor()
}

private fun MainActivity.drawTrezor() {
    val r = TrezorDesk.run ?: return resetHome()
    val s = r.state
    page {
        title("Trezor")
        s.device?.let { text("${it.getString("model")}, firmware ${it.getString("firmware")}", size = 13f) }
        // On screen from before the Trezor shows it until the owner has answered.
        s.address?.let {
            text("Receive address 0, worked out by this phone:")
            text(it, mono = true, bold = true)
            if (!s.grouped) text("The Trezor shows it without the spaces.", size = 13f)
        }
        when (s.phase) {
            TrezorRun.Phase.WORKING -> text("Waiting for the Trezor…")
            TrezorRun.Phase.LOOK -> {
                text("Follow the Trezor's screen.", bold = true)
                if (s.address != null) text("Compare the address there with this one now, group by group, before you confirm on the Trezor.")
            }
            TrezorRun.Phase.PASSPHRASE -> text("Enter your passphrase on the Trezor, never on a phone or a computer.", bold = true)
            TrezorRun.Phase.COMPARE -> {
                text("Next, the Trezor shows the same address on its own screen. Compare every group.")
                button("Show it on the Trezor") { r.addressOnScreen() }
            }
            TrezorRun.Phase.ASK -> {
                text("Did the Trezor's screen show exactly this address?", bold = true)
                // Yes can overlap where "Show it on the Trezor" was. What stops a double tap
                // from answering is the wait in [TrezorRun.screensMatched]; the order only helps.
                button("No, or I did not see it") { r.screensMatched(false) }
                button("Yes, the same address") { r.screensMatched(true) }
            }
            TrezorRun.Phase.STOPPING -> text("${s.stopping} Waiting for the Trezor to stop…")
            TrezorRun.Phase.ENROLLED -> confirmed(this@drawTrezor, r, s)
            TrezorRun.Phase.ENDED -> failed(this@drawTrezor, s.end!!)
        }
        // The owner is reading the other screen.
        if (!s.over) add(View(this@drawTrezor).apply { keepScreenOn = true }, 1)
        if (!s.over && s.phase != TrezorRun.Phase.STOPPING) button("Cancel") { r.cancel() }
    }
}

private fun Ui.confirmed(a: MainActivity, r: TrezorRun, s: TrezorRun.State) {
    val e = s.enrolled!!
    text("You confirmed that both screens show the same address", bold = true, color = Ui.GREEN)
    text("${e.getString("kind").uppercase()} on ${e.getString("network")}, account ${e.getString("path")}, master fingerprint ${e.getString("fingerprint")}", size = 13f)
    when {
        s.device?.isNull("passphrase") != false -> text("The Trezor did not say whether it uses a passphrase. If you entered one, only that passphrase opens this wallet.", color = Ui.AMBER)
        s.device.getBoolean("passphrase") -> text("The Trezor uses a passphrase. This is the wallet of the passphrase you just entered, and only that one opens it.", color = Ui.AMBER)
    }
    text(ONLY_PHONE, color = Ui.AMBER)
    text("Nothing is stored yet.")
    a.run {
        button("Save this account (needs unlock)") {
            withAuth("Enroll account", { h, sink -> r.save { Native.trezorSave(it, h, sink, Aegis.now()) }
                ?: """{"result": "error", "error": "This account is no longer waiting to be saved."}""" }) { v ->
                if (v.optString("result") == "ok") {
                    TrezorDesk.close()
                    resetHome()
                } else toast(errorText(v))
            }
        }
        button("Do not save") { TrezorDesk.close(); resetHome() }
    }
}

private fun Ui.failed(a: MainActivity, end: JSONObject) {
    text(end.getString("message"), bold = true, color = Ui.RED)
    when (end.getString("reason")) {
        "address_differs" -> text("Do not use this account. The phone, the cable or the Trezor may have been tampered with. Nothing was stored.", color = Ui.RED)
        else -> text("Nothing was stored.")
    }
    button("Home") { TrezorDesk.close(); a.resetHome() }
}
