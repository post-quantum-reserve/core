import org.continuon.aegis.Native
import org.continuon.aegis.TrezorRun
import org.continuon.aegis.TrezorRun.Phase
import org.json.JSONObject

// The app's own TrezorRun.kt and the Rust session over a software Trezor.

private const val GROUPED = "bcrt 1q6r z28m cfax tmd6 v789 l9rr lrus dprr 9pz3 cppk"

/** Answers as a Safe 3 whose owner approves everything. */
private val honest: SoftTrezor.(Int, ByteArray) -> Unit = { type, body ->
    when (type) {
        0 -> features()
        11 -> publicKey()
        29 -> if (shows(body)) button() else address()
        27 -> address()
        20 -> failure(4)
        else -> error("message $type")
    }
}

private class Session(val device: SoftTrezor, patience: Long = 10_000, settle: Long = 0) {
    val run = TrezorRun(device, patience, settle) { Native.trezorEnroll(it, "regtest", "p2wpkh", 0) }
    init { run.start {} }

    /** Wait for this phase, or fail after five seconds. */
    fun until(p: Phase): TrezorRun.State {
        val stop = System.nanoTime() + 5_000_000_000
        while (run.state.phase != p) {
            if (run.state.over || System.nanoTime() > stop) check(false, "phase $p, but it is ${run.state}")
            Thread.sleep(2)
        }
        return run.state
    }

    fun ended(reason: String, what: String) {
        val e = until(Phase.ENDED).end!!
        check(e.getString("reason") == reason && !e.getBoolean("signature_may_exist"), "$what: ${e.getString("message")}")
        val stop = System.nanoTime() + 1_000_000_000
        while (!device.closed && System.nanoTime() < stop) Thread.sleep(2)
        check(device.closed, "$what: the connection is closed")
        run.close()
    }
}

fun trezorSmoke() {
    closedHandles()
    signing()

    var s = Session(SoftTrezor(honest))
    var st = s.until(Phase.COMPARE)
    check(st.address == GROUPED && st.grouped, "the phone's own address: ${st.address}")
    Thread.sleep(250)
    check(s.device.got == listOf(0, 11, 29), "the Trezor shows nothing before the phone does: ${s.device.got}")
    check(s.run.save { } == null, "nothing to save yet")
    s.run.addressOnScreen()
    s.run.addressOnScreen() // a second tap
    st = s.until(Phase.ASK)
    check(st.address == GROUPED, "the address stays on screen")
    s.run.screensMatched(true)
    s.run.screensMatched(false) // too late to matter
    st = s.until(Phase.ENROLLED)
    check(st.enrolled!!.getString("path") == "m/84'/1'/0'" && s.device.got == listOf(0, 11, 29, 29, 27), "enrolled")
    val h = Native.appOpen(null, null, 1_000, "one")
    val save = { sink: Mem -> JSONObject(s.run.save { Native.trezorSave(it, h, sink, 1_800_000_000) }!!) }
    check(save(Mem(false)).getString("result") == "error", "not stored without the owner's unlock")
    check(save(Mem(true)).getString("result") == "ok", "stored after it")
    check(JSONObject(Native.appView(h, 1_800_000_000, 0)).getJSONObject("enroll").getString("receive0") == GROUPED, "the app holds the account")
    Native.appFree(h)
    s.run.close()
    s.run.close()
    check(s.run.save { } == null, "closed")

    // A device that answers at once: a double tap must not say Yes.
    s = Session(SoftTrezor { t, b -> if (t == 29) address() else honest(t, b) }, settle = 600)
    s.until(Phase.COMPARE); s.run.addressOnScreen(); s.until(Phase.ASK); s.run.screensMatched(true); Thread.sleep(250)
    check(s.run.state.phase == Phase.ASK, "a Yes at once is not an answer")
    Thread.sleep(500); s.run.screensMatched(true); s.until(Phase.ENROLLED); s.run.close()

    s = Session(SoftTrezor(honest), settle = 60_000)
    s.until(Phase.COMPARE); s.run.addressOnScreen(); s.until(Phase.ASK); s.run.screensMatched(false)
    s.ended("address_differs", "a No")

    // The owner declines on the device.
    s = Session(SoftTrezor { t, b -> if (t == 27) failure(4) else honest(t, b) })
    s.until(Phase.COMPARE); s.run.addressOnScreen()
    s.ended("declined", "declined on the Trezor")

    // A Trezor that locked itself asks for its PIN, then shows the address on two pages.
    s = Session(SoftTrezor { t, b -> if (t == 11) button(20) else if (t == 29 && shows(b)) button(10, 2) else if (t != 27) honest(t, b) }, patience = 300)
    s.until(Phase.LOOK); Thread.sleep(500)
    check(s.run.state.look == "pin" && s.run.state.pages == null, "asks for the PIN, without a time limit")
    s.device.publicKey()
    s.until(Phase.COMPARE); s.run.addressOnScreen()
    st = s.until(Phase.LOOK)
    check(st.look == "address" && st.pages == 2, "an address on two pages: $st")
    s.device.address(); s.until(Phase.ASK); s.run.close()

    // Unplugged while the owner looks at the device: noticed by the read, and by Android's broadcast alone.
    val waiting: SoftTrezor.(Int, ByteArray) -> Unit = { t, b -> if (t != 27) honest(t, b) }
    s = Session(SoftTrezor(waiting))
    s.until(Phase.COMPARE); s.run.addressOnScreen(); s.until(Phase.LOOK); s.device.gone = true
    s.ended("disconnected", "unplugged")
    s = Session(SoftTrezor(waiting))
    s.until(Phase.COMPARE); s.run.unplugged()
    s.ended("disconnected", "unplugged, by the broadcast")

    // Silence: a clock runs only while the device owes an answer by itself.
    s = Session(SoftTrezor { _, _ -> }, patience = 300)
    s.ended("disconnected", "never answered")
    // Leftovers of an earlier session do not wind the clock up again.
    s = Session(SoftTrezor { _, _ -> repeat(100) { button() } }, patience = 300)
    s.ended("disconnected", "answered with something else")
    s = Session(SoftTrezor(waiting), patience = 300)
    s.until(Phase.COMPARE); s.run.addressOnScreen(); s.until(Phase.LOOK); Thread.sleep(900)
    check(s.run.state.phase == Phase.LOOK, "the owner may take any time")

    // Cancel: a late answer first, then the Failure; or no answer at all.
    s.run.cancel()
    s.ended("cancelled", "cancelled")
    s = Session(SoftTrezor { t, b -> if (t == 20) { address(); failure(4) } else waiting(t, b) })
    s.until(Phase.COMPARE); s.run.addressOnScreen(); s.until(Phase.LOOK); s.run.cancel()
    s.ended("cancelled", "cancelled with a late answer")
    s = Session(SoftTrezor { t, b -> if (t != 20) waiting(t, b) }, patience = 300)
    s.until(Phase.COMPARE); s.run.addressOnScreen(); s.until(Phase.LOOK); s.run.cancel(); s.until(Phase.STOPPING)
    s.ended("cancelled", "cancelled without an answer")

    // Closing the screen cancels a session that still runs.
    s = Session(SoftTrezor(waiting))
    s.until(Phase.COMPARE); s.run.addressOnScreen(); s.until(Phase.LOOK); s.run.close()
    s.until(Phase.ENDED)
    check(s.device.got.last() == 20, "closed: the Trezor was told to stop")

    // Refused before it starts, and a pipe that breaks in a way of its own.
    val bad = SoftTrezor(honest)
    val r = TrezorRun(bad) { Native.trezorEnroll(it, "regtest", "p2wpkh", -1) }
    r.start {}
    while (!bad.closed) Thread.sleep(2)
    check(r.state.end!!.getString("reason") == "failed" && bad.got.isEmpty(), "a bad account number sends nothing")
    r.close()
    s = Session(SoftTrezor { t, b -> if (t == 11) error("broken") else honest(t, b) })
    s.ended("failed", "an unexpected exception")
}

/** Signing a payment the app confirmed (§3.4). */
private fun signing() {
    val fx = JSONObject(java.io.File(System.getProperty("aegis.trezor")).readText())
    val (chain, txid, now) = Triple(synced(fx, 1_000 + 10 * 86_400).toString(), fx.getString("txid"), fx.getLong("now"))
    val h = Native.appOpen(null, null, 1_000, "one")
    // The payee was added ten days ago.
    val added = now - 10 * 86_400
    val then = synced(fx, 1_000).put("mtp", added).put("synced_at", added).toString()
    fun ok(r: String, what: String, want: String = "ok") = check(JSONObject(r).getString("result") == want, "$what: $r".take(200))
    ok(Native.appEnroll(h, Mem(true), fx.getString("descriptor"), "regtest", now - 40 * 86_400), "enroll")
    ok(Native.appAddPayee(h, Mem(true), "Alice", fx.getString("payee"), "scanned", 86_400, added, then), "payee")
    check(Native.appTick(h, 1_000 + 10 * 86_400), "and by the phone's running time")

    fun start(device: SoftTrezor): Pair<TrezorRun, SoftTrezor> =
        TrezorRun(device, 300) { Native.trezorSign(it, h, Mem(false), txid, chain, now) }.also { it.start {} } to device
    fun TrezorRun.until(p: Phase): TrezorRun.State {
        val stop = System.nanoTime() + 5_000_000_000
        while (state.phase != p) {
            if (state.over || System.nanoTime() > stop) check(false, "phase $p, but it is $state")
            Thread.sleep(2)
        }
        return state
    }
    fun ended(run: TrezorRun, reason: String, signature: Boolean, what: String) {
        val e = run.until(Phase.ENDED).end!!
        check(e.getString("reason") == reason && e.getBoolean("signature_may_exist") == signature, "$what: $e")
        run.close()
    }

    val early = start(SoftTrezor.signer(fx))
    check(early.first.until(Phase.ENDED).end!!.getString("reason") == "failed" && early.second.got.isEmpty(), "nothing is signed before Confirm")
    early.first.close()
    ok(Native.appConfirm(h, Mem(false), unhex(fx.getString("psbt")), chain, now, "", "MATCH"), "confirm", "show")

    var (r, d) = start(SoftTrezor.signer(fx))
    val tx = r.until(Phase.SIGNED).signed!!
    check(d.got == listOf(0, 11, 15, 27, 22), "the messages of a payment: ${d.got}")
    check(JSONObject(Native.appCheckSigned(h, Mem(false), txid, unhex(tx), "", 1_800_000_000)).getString("decision") == "MATCH", "the signed payment checks out")
    r.close()

    // The owner takes their time, then the cable is pulled, or they decline or cancel.
    start(SoftTrezor.signer(fx) {}).let { (r, d) ->
        r.until(Phase.LOOK); Thread.sleep(700)
        check(r.state.phase == Phase.LOOK, "no time limit on the owner")
        d.gone = true
        ended(r, "disconnected", true, "unplugged while signing")
    }
    ended(start(SoftTrezor.signer(fx) { failure(4) }).first, "declined", true, "declined on the Trezor while signing")
    start(SoftTrezor.signer(fx) {}).let { (r, _) -> r.until(Phase.LOOK); r.cancel(); ended(r, "cancelled", true, "cancelled while signing") }

    // Another wallet, or none that answers, hears nothing of the payment.
    val other = SoftTrezor { t, _ -> if (t == 0) features() else publicKey() }
    ended(start(other).first, "wrong_wallet", false, "another wallet")
    check(other.got == listOf(0, 11), "another wallet hears nothing of the payment")
    ended(start(SoftTrezor { _, _ -> }).first, "disconnected", false, "no answer before signing")
    Native.appFree(h)
}

/** Every export answers, and none crashes, on a closed handle. */
private fun closedHandles() {
    val t = Native.trezorNew()
    check(JSONObject(Native.trezorEnroll(t, "nowhere", "p2wpkh", 0)).getString("result") == "error", "unknown network")
    check(JSONObject(Native.trezorEnroll(t, "mainnet", "p2wpkh", 0)).getString("error").contains("test networks"), "mainnet refused")
    check(JSONObject(Native.trezorSave(t, 0L, Mem(true), 0)).getString("result") == "error", "save with a closed app")
    Native.trezorFree(t)
    for (r in listOf(
        Native.trezorEnroll(0L, "regtest", "p2wpkh", 0), Native.trezorReceive(0L, ByteArray(64)), Native.trezorAddressOnScreen(0L),
        Native.trezorScreensMatched(0L, true), Native.trezorCancel(0L), Native.trezorDisconnected(0L), Native.trezorSign(0L, 0L, Mem(true), "", "", 0), Native.trezorSave(0L, 0L, Mem(true), 0),
    )) check(JSONObject(r).getString("result") == "error", "closed Trezor handle is an error")
}

/** The fixture's chain data, as the app stores a sync that began [uptime] seconds after the phone's start. */
private fun synced(fx: JSONObject, uptime: Long) = JSONObject(fx.getJSONObject("chain").toString()).put("began", JSONObject().put("boot", "one").put("uptime", uptime))
