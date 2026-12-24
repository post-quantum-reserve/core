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

    /** The payment [run] signs, or null when it enrolls an account. */
    var paying: String? = null
        private set

    /** Draws the state again, on the screen that is up now. */
    var redraw: () -> Unit = {}

    private var asking = false
    private val main = Handler(Looper.getMainLooper())

    /** Starts the same operation again, on the activity given. */
    var again: (MainActivity.() -> Unit)? = null
        private set

    /**
     * Find the Trezor, wait for it if there is none, get the owner's
     * permission to use it and start a session with [begin]. If that does not
     * work the owner reads why. [started] is called once there is a [run].
     * [txid] is the payment to sign, if any.
     */
    fun connect(a: MainActivity, txid: String?, begin: (Long) -> String, started: MainActivity.() -> Unit) {
        if (run != null || asking) return
        if (!TrezorUsb.possible(a)) return a.toast("This phone cannot be connected to USB devices.")
        val found = TrezorUsb.devices(a)
        if (found.isEmpty()) return a.go { a.trezorWait { connect(this, txid, begin, started) } }
        if (found.size > 1) return a.toast("More than one Trezor is connected. Leave only the one to use.")
        asking = true
        TrezorUsb.permit(a, found[0]) { granted ->
            asking = false
            when {
                a.isDestroyed || run != null -> {}
                !granted -> a.toast("Without your permission Aegis cannot use the Trezor.")
                else -> try {
                    val pipe = TrezorUsb.open(a, found[0])
                    paying = txid
                    again = { connect(this, txid, begin, started) }
                    start(a, found[0], pipe, begin)
                    a.started()
                } catch (e: IOException) {
                    a.toast(e.message ?: "No connection.")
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

    private var recorded = false

    /** Run [save] once for a session, however often its end is drawn. */
    fun record(save: () -> Unit) {
        if (!recorded) save()
        recorded = true
    }

    /** The owner is on another screen: a session that is over is done with. */
    fun left() {
        if (run?.state?.over == true) close()
    }

    fun close() {
        redraw = {}
        run?.close()
        run = null
        paying = null
        again = null
        recorded = false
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
    // No real funds yet, in either build type.
    val net = edit("Network: testnet, signet or regtest (no mainnet in this build)", network()?.takeIf { it != "mainnet" } ?: "regtest")
    text("Account number, 1 for the first", size = 13f)
    val number = edit("1", "1", number = true)
    fun read(kind: String) {
        val n = net.text.toString().trim()
        if (n !in listOf("testnet", "signet", "regtest")) return toast("Give testnet, signet or regtest.")
        val account = number.text.toString().toIntOrNull()?.takeIf { it >= 1 } ?: return toast("The account number starts at 1.")
        TrezorDesk.connect(this@trezorEnroll, null, { Native.trezorEnroll(it, n, kind, account - 1) }) { go { trezor() } }
    }
    text("Connect the Trezor with a USB cable and enter its PIN on the Trezor, then choose the account type.")
    button("Native SegWit (P2WPKH, addresses with …1q)") { read("p2wpkh") }
    button("Taproot (P2TR, addresses with …1p)") { read("p2tr") }
}

/**
 * Sign a payment the owner confirmed and the phone released. Rust checks it
 * again first, and sends the Trezor nothing about it before the Trezor has
 * proved to hold the enrolled account. The chain data is at most a minute old
 * at the start, so that it is still current for the check after signing.
 */
internal fun MainActivity.trezorSign(txid: String) = synced(60, false) {
    if (Aegis.chainJson() == null) return@synced toast("Sync the chain first.")
    var first = JSONObject()
    TrezorDesk.connect(this, txid, { t ->
        first = Aegis.ledger { h, sink -> Native.trezorSign(t, h, sink, txid, Aegis.chainJson() ?: "", Aegis.now()) }
        first.toString()
    }) {
        if (first.optString("result") == "ok") {
            reset { trezor() }
        } else {
            TrezorDesk.close()
            notShown(first)
        }
    }
}

/**
 * No Trezor is attached. One that is locked shows itself to the phone only
 * once its PIN is entered (brief §2), so wait as long as the owner needs and
 * then go on with [found] by itself.
 */
internal fun MainActivity.trezorWait(found: MainActivity.() -> Unit) {
    kept = { trezorWait(found) }
    page {
        title("Trezor")
        text("Connect your Trezor. If it is already connected, enter the PIN on the Trezor itself.", bold = true)
        text("Aegis goes on by itself once the Trezor is ready.")
        text("If nothing happens after that, try another USB cable. Some carry only power.", size = 13f)
        button("Stop") { onBackPressedCompat() }
    }
    val at = epoch
    val main = Handler(Looper.getMainLooper())
    val look = object : Runnable {
        override fun run() {
            if (isDestroyed || epoch != at) return
            if (!inFront || TrezorUsb.devices(this@trezorWait).isEmpty()) {
                main.postDelayed(this, 500)
            } else {
                onBackPressedCompat()
                found()
            }
        }
    }
    main.postDelayed(look, 500)
}

/** Brief §6. Aegis cannot tell which page of the address the Trezor shows. */
private fun Ui.compareAdvice(pages: Int?) {
    text("Compare every group, to the end. If a small symbol follows the last group on the Trezor, there is another page: press its right button to see the rest.")
    if (pages != null) text("The Trezor says that it shows this address on $pages pages.", size = 13f)
}

/** The running or finished session, drawn from its state. */
internal fun MainActivity.trezor() {
    TrezorDesk.redraw = { if (!isDestroyed) drawTrezor() }
    drawTrezor()
}

private fun MainActivity.drawTrezor() {
    val r = TrezorDesk.run ?: return resetHome()
    val s = r.state
    val txid = TrezorDesk.paying
    if (s.phase == TrezorRun.Phase.SIGNED) {
        // The session changes once more, when its connection closes. The page is final.
        TrezorDesk.redraw = {}
        return signedResult(txid!!, unhex(s.signed!!))
    }
    page {
        title("Trezor")
        s.device?.let { text("${it.getString("model")}, firmware ${it.getString("firmware")}", size = 13f) }
        if (txid != null && !s.over) payment(txid)
        // On screen from before the Trezor shows it until the owner has answered.
        s.address?.let {
            text("Receive address 0, worked out by this phone:")
            text(it, mono = true, bold = true)
            if (!s.grouped) text("The Trezor shows it without the spaces.", size = 13f)
        }
        when (s.phase) {
            TrezorRun.Phase.WORKING -> text("Waiting for the Trezor…")
            TrezorRun.Phase.LOOK -> {
                text(if (s.look == "pin") "Enter the PIN on the Trezor." else "Follow the Trezor's screen.", bold = true)
                if (s.address != null && s.look != "pin") {
                    text("Compare the address there with this one now, before you confirm on the Trezor.")
                    compareAdvice(s.pages)
                }
            }
            TrezorRun.Phase.PASSPHRASE -> text("Enter your passphrase on the Trezor, never on a phone or a computer.", bold = true)
            TrezorRun.Phase.COMPARE -> {
                text("Next, the Trezor shows the same address on its own screen.")
                compareAdvice(null)
                button("Show it on the Trezor") { r.addressOnScreen() }
            }
            TrezorRun.Phase.ASK -> {
                text("Did the Trezor show exactly this address, the whole of it?", bold = true)
                // Yes can overlap where "Show it on the Trezor" was. What stops a double tap
                // from answering is the wait in [TrezorRun.screensMatched]; the order only helps.
                button("No, or I did not see it") { r.screensMatched(false) }
                button("Yes, the same address") { r.screensMatched(true) }
            }
            TrezorRun.Phase.STOPPING -> text("${s.stopping} Waiting for the Trezor to stop…")
            TrezorRun.Phase.ENROLLED -> confirmed(this@drawTrezor, r, s)
            TrezorRun.Phase.SIGNED -> {}
            TrezorRun.Phase.ENDED -> failed(this@drawTrezor, s.end!!, txid)
        }
        // The owner is reading the other screen.
        if (!s.over) add(View(this@drawTrezor).apply { keepScreenOn = true }, 1)
        if (!s.over && s.phase != TrezorRun.Phase.STOPPING) button("Cancel") { r.cancel() }
    }
}

/** What the owner compares with the Trezor's screen (§3.4 step 5). */
private fun Ui.payment(txid: String) {
    val a = Reminders.findApproval(txid) ?: return
    val paid = a.optJSONArray("brief")
    brief(paid)
    if (paid == null || paid.length() == 0) {
        // Only change, or approved by an older build that did not record a transfer to yourself.
        text("This phone has no address to compare for this payment. If the Trezor shows one, reject the payment there.", bold = true)
        return
    }
    text("Approve on the Trezor only if it shows the same address and amount.")
    compareAdvice(null)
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

/** Why a returned transaction was refused (§5.4). */
internal fun Ui.findings(r: JSONObject) {
    val f = r.optJSONArray("findings") ?: return
    for (i in 0 until f.length()) text(f.getString(i), color = Ui.RED)
}

private fun Ui.failed(a: MainActivity, end: JSONObject, txid: String?) {
    text(end.getString("message"), bold = true, color = Ui.RED)
    val signed = end.getBoolean("signature_may_exist")
    when (end.getString("reason")) {
        "bad_transaction" -> {
            val r = end.getJSONObject("report")
            findings(r)
            if (r.getBoolean("tampering")) {
                text("The phone, the cable or the Trezor may have been tampered with.", color = Ui.RED)
                TrezorDesk.record { a.saveEvidence(ByteArray(0), JSONObject(end.toString()).put("txid", txid), "signed-return") }
            }
            text(r.getString("advice"), color = Ui.RED)
        }
        "wrong_wallet" -> text("Nothing about the payment was sent to it. Connect the Trezor this account was enrolled from. If it uses a passphrase, enter the same one.")
        "address_differs" -> text("Do not use this account. The phone, the cable or the Trezor may have been tampered with. Nothing was stored.", color = Ui.RED)
        else -> if (txid == null) text("Nothing was stored.")
    }
    if (txid != null) {
        // Never "not signed" once the Trezor has heard of the payment (§3.4).
        if (signed) text("The Trezor may already have signed this payment. Treat it as sent: its amounts stay reserved.", color = Ui.AMBER)
        else text("The Trezor signed nothing. The payment stays approved.")
    }
    val again = TrezorDesk.again
    if (again != null && end.getString("reason") !in listOf("bad_transaction", "address_differs", "unsupported")) {
        button("Try again") { TrezorDesk.close(); a.onBackPressedCompat(); if (txid != null) a.trezorSign(txid) else a.again() }
    }
    button("Home") { TrezorDesk.close(); a.resetHome() }
}
