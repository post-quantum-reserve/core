import android.content.Context
import android.content.ContextWrapper
import org.continuon.aegis.Aegis
import org.continuon.aegis.ChainSync
import org.continuon.aegis.Endpoint
import org.continuon.aegis.Native
import org.continuon.aegis.Server
import org.continuon.aegis.Vault
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.security.MessageDigest
import java.util.concurrent.Executor
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

// "Start over from the checkpoint" in the app's own Aegis.kt and ChainSync.kt.

private val here = Executor { it.run() }

private fun use(checkpoint: String, talk: (Socket) -> Unit) {
    val e = Endpoint("127.0.0.1", Listener(null, talk = talk).port, false)
    Aegis.setServer(Aegis.signer(), Server(e, "regtest", checkpoint, 0))
}

private fun sync(startOver: Boolean, maxAge: Long = -1, during: () -> Unit = {}): ChainSync.Result {
    val q = LinkedBlockingQueue<ChainSync.Result>()
    ChainSync.start(maxAge, here, startOver) { q.put(it) }
    during()
    return q.poll(30, TimeUnit.SECONDS) ?: error("the sync did not end")
}

private fun hash(b: ByteArray) = MessageDigest.getInstance("SHA-256").run { digest(digest(b)) }

/** [genesis] and [n] empty blocks on it, at regtest's difficulty (about two tries each). */
private fun longer(genesis: String, n: Int): List<String> {
    val chain = mutableListOf(unhex(genesis))
    repeat(n) {
        val prev = chain.last()
        val h = ByteBuffer.wrap(prev.copyOf()).order(ByteOrder.LITTLE_ENDIAN)
        h.position(4)
        h.put(hash(prev))
        h.putInt(68, h.getInt(68) + 600)
        var nonce = 0
        do h.putInt(76, nonce++) while (hash(h.array())[31] < 0) // regtest's target is 7fffff…
        chain += h.array()
    }
    return chain.map(::hex)
}

/**
 * The phone clock set back to the time of an old snapshot, which then looks
 * just synced: here the clock stands still while [Aegis.uptime] goes on. A
 * record dated on that snapshot would have its waiting period behind it.
 */
private const val BOB = "bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qzf4jry"

private fun clockSetBack(dir: File) {
    val synced = JSONObject(Aegis.chainJson()!!).put("mtp", Aegis.now() - 3600).put("synced_at", Aegis.now())
    var up = 1_000L
    Aegis.uptime = { up }
    check(Aegis.chainStore().put(synced) == null, "a snapshot with a recent tip")
    fun payee(name: String, address: String) = Aegis.addPayee(Aegis.signer(), name, address, "scanned", 86_400)
    fun rule(json: String) = Aegis.setRule(Aegis.signer(), JSONObject(json))
    fun loosens(json: String) = Aegis.loosens(JSONObject(json))
    val older = synced.toString()
    up += 3600
    // BIP 173's P2WPKH and P2WSH programs, encoded for regtest.
    check(payee("Alice", "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080").getString("result") == "ok", "a payee an hour after the sync")
    up += 1
    check(Aegis.chainAge() == 3601L, "the snapshot is as old as the phone's running time says")
    check(payee("Bob", BOB).getString("error").contains("sync from the last hour"), "a payee dated on an old snapshot is refused")
    check(rule("""{"kind":"fee_rate_cap","value":80}""").getString("error").contains("sync from the last hour"), "so is loosening a rule")
    check(Aegis.confirm(ByteArray(1), "", "MATCH").getString("error").contains("sync from the last hour"), "and Confirm")
    val tight = """{"kind":"payment_cap","value":1000}"""
    check(loosens("""{"kind":"fee_rate_cap","value":80}""") && !loosens(tight), "the app knows which of the two needs a sync")
    check(rule(tight).getString("result") == "ok", "tightening a rule needs none")

    // An older sealed snapshot put back after a sync does not get its age.
    val file = File(dir, "chain.sealed")
    val sealed = file.readBytes()
    check(Aegis.chainStore().put(JSONObject(older).put("tip", synced.getLong("tip") + 1)) == null && Aegis.chainUptime() == 0L, "a new sync")
    file.writeBytes(sealed)
    check(payee("Bob", BOB).getString("error").contains("sync from the last hour"), "an older snapshot put back dates nothing")
    // The hour starts at the first request, however long the sync then takes.
    check(Aegis.importChain(synced, up - 3601) == null, "a sync that was paused for an hour")
    check(payee("Bob", BOB).getString("error").contains("sync from the last hour"), "dates nothing")
    check(Aegis.importChain(synced, up - 3600) == null && payee("Bob", BOB).getString("result") == "ok", "one that took just under an hour does")
    up = 5 // the phone restarted
    check(Aegis.chainUptime() == Long.MAX_VALUE && Aegis.chainAge() == Long.MAX_VALUE, "a sync from before a restart does not count")
}

/** A backup check's result and the Backup page agree when a write fails. */
private fun backupFaults(desc: String) {
    fun page() = Aegis.unsavedCheck() ?: Aegis.view().optJSONObject("backup")
    val other = desc.replace("73c5da0a", "73c5da0b")
    try {
        check(Aegis.backupFrame(desc).getBoolean("saved") && page()!!.getBoolean("passed"), "a check is saved")
        Vault.fault = "refused"
        check(!Aegis.backupFrame(other).getBoolean("saved"), "a refused write is not saved")
        check(!page()!!.getBoolean("passed") && Aegis.view().getJSONObject("backup").getBoolean("passed"), "an older pass does not hide an unsaved failure")
        Vault.fault = "landed"
        check(Aegis.backupFrame(other).getBoolean("saved"), "a write that landed is saved, whatever was reported")
        check(Aegis.unsavedCheck() == null && !page()!!.getBoolean("passed"), "and the stored record is the one shown")
        Vault.fault = "unheard"
        check(Aegis.backupFrame(desc).getBoolean("saved"), "so is one whose answer was lost")
        check(Aegis.view().getJSONObject("backup").getBoolean("passed"), "and it is what the app goes on with")
    } finally {
        Vault.fault = null
    }
}

/** An unconfirmed signed spend that carries its key, imported while the ledger cannot
 * be written, is still recorded before the next snapshot, without it, replaces
 * it (§4.6). */
private fun lostRecord() {
    fun le(v: Long, n: Int) = (0 until n).joinToString("") { "%02x".format((v shr (8 * it)) and 255) }
    // Receive address 0 of the BIP 84 test account, and its key.
    val script = "0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2"
    val key = "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c"
    // Its signature of the spend below: without one that verifies, an unconfirmed
    // spend proves nothing and records nothing.
    val signature = "3044022066e5728aedb2612185aa3070a4cdb148a576885b3e664dd2a360687a543829e8" +
        "0220073aff283459f6bebde0660949c13137802d1f13f5a7c8fa27a9530994b821c301"
    fun outputs(sats: Long) = "01" + le(sats, 8) + "16" + script
    val funding = le(2, 4) + "01" + "11".repeat(32) + le(0, 4) + "00" + "fdffffff" + outputs(60_000) + le(0, 4)
    val txid = hex(hash(unhex(funding)))
    val spend = le(2, 4) + "0001" + "01" + txid + le(0, 4) + "00" + "fdffffff" + outputs(59_000) + "0247" + signature + "21" + key + le(0, 4)
    fun chain(pending: List<String>) = JSONObject().put("tip", 200).put("mtp", Aegis.now() - 3600).put("synced_at", Aegis.now())
        .put("highest_used", JSONObject().put("external", 0).put("internal", JSONObject.NULL))
        .put("used", JSONArray().put(script)).put("utxos", JSONArray()).put("confirmations", JSONArray()).put("spends", JSONArray())
        .put("txs", JSONArray().put(funding))
        .put("wallet", JSONObject().put("paths", JSONArray("[[0,0]]")).put("heights", JSONArray("[190]")).put("pending", JSONArray(pending)))
    fun exposed() = Aegis.exposure().getJSONObject("exposed").getString("confirmed")
    try {
        check(Aegis.importChain(chain(emptyList())) == null && exposed() == "0", "no key is public yet")
        Vault.fault = "refused"
        check(Aegis.importChain(chain(listOf(spend))) != null, "a refused record is reported")
    } finally {
        Vault.fault = null
    }
    check(Aegis.importChain(chain(emptyList())) == null && exposed() == "60000", "and made before the next snapshot replaces it")
    check(Aegis.forgetChain(), "forget")
}

fun startOverSmoke() {
    // No Android under this test, so no SystemClock.
    Aegis.uptime = { System.nanoTime() / 1_000_000_000 }
    val dir = Files.createTempDirectory("aegis-smoke").toFile()
    Aegis.boot = { "one" }
    check(Aegis.init(object : ContextWrapper(null) {
        override fun getFilesDir(): File = dir
        override fun getApplicationContext(): Context = this
    }), "the app's Aegis.kt opens")
    val desc = "wpkh([73c5da0a/84h/1h/0h]tpubDCxX2sYFS5bDkSe5GKKYHjBW7tgyN1R3UchpLJvdbf54ohxeGRtd8MbDUe1cguVHe4vnK68DsuD5MXjxi9EXx16rb9EnNsaF5KT99CinaJz)"
    check(Aegis.config(Aegis.signer()) { h, s -> Native.appEnroll(h, s, desc, "regtest", Aegis.now()) }.getString("result") == "ok", "enroll")

    backupFaults(desc)
    lostRecord()

    val f = JSONObject(File(System.getProperty("aegis.fixture")).readText())
    // The wallet is older than the checkpoint, so Rust saves the older blocks
    // before it asks for the tip. That takes a longer chain than the fixture's.
    val headers = longer(f.getJSONObject("servers").getJSONObject("A").getJSONArray("headers").getString(0), 170)
    val state = JSONObject().put("headers", JSONArray(headers)).put("history", JSONObject())
    val checkpoint = "160:" + hex(hash(unhex(headers[160])).reversedArray())
    val good = electrum(state, AtomicInteger())
    val blocks = File(dir, "headers.sealed")
    fun held() = Aegis.chainJson() == null && Aegis.chainAge() == Long.MAX_VALUE &&
        Aegis.check(ByteArray(1), "").getJSONArray("findings").getString(0).startsWith("No chain state")

    use(checkpoint, good)
    check(sync(false).ok && !held(), "a first sync")
    val stored = blocks.readBytes()

    use(checkpoint) { }
    check(!sync(false).ok && !held() && blocks.readBytes().contentEquals(stored), "a failed sync changes nothing")
    use(checkpoint, electrum(state, AtomicInteger(), drop = "blockchain.headers.subscribe"))
    check(!sync(true).ok && held() && blocks.readBytes().contentEquals(stored), "a failed start over holds payments and keeps the blocks")

    use(checkpoint, good)
    check(sync(false).ok && !held(), "an ordinary sync works after it")
    val before = blocks.readBytes()

    // A connection test to a silent server keeps the worker busy.
    val silent = Listener(null) { Thread.sleep(60_000) }
    var probe: String? = null
    ChainSync.probe(Endpoint("127.0.0.1", silent.port, true), here) { probe = it.exceptionOrNull()?.message }
    val r = sync(true) {
        check(held(), "a start over still waiting its turn holds payments")
        ChainSync.cancel()
    }
    check(!r.ok && r.message == "Cancelled." && held() && blocks.readBytes().contentEquals(before), "a start over stopped before its turn: ${r.message}")
    check(probe == "Cancelled.", "and the connection test stops too: $probe")

    check(sync(true).ok && !held() && !blocks.readBytes().contentEquals(before), "a start over that works replaces the blocks")

    // A snapshot from a build that did not record unconfirmed payments: checks
    // wait for a sync, so the app must not call it up to date.
    check(Aegis.chainStore().put(JSONObject(Aegis.chainJson()!!).apply { remove("unconfirmed") }) == null, "an older build's snapshot")
    check(Aegis.chainAge() == Long.MAX_VALUE && Aegis.chainSummary().startsWith("Chain data out of date"), "an older build's snapshot reads as never synced")
    check(sync(false, 600).let { it.ok && it.message == "Synced to block 170." }, "and the app syncs without being asked")
    check(sync(false, 600).message == "Up to date.", "once")

    // Stored: 170 blocks. A server with 165 is refused, unless starting over.
    use(checkpoint, electrum(JSONObject().put("headers", JSONArray(headers.take(166))).put("history", JSONObject()), AtomicInteger()))
    check(!sync(false).ok, "a server with less work is refused")
    check(sync(true).let { it.ok && it.message == "Synced to block 165." }, "a start over takes it")

    // The age counts from before the first request: here the server answers an hour later.
    var boot = 0L
    Aegis.uptime = { boot }
    use(checkpoint) { c -> boot += 3601; good(c) }
    check(sync(false).ok && Aegis.chainUptime() == 3601L, "a sync that slept for an hour is an hour old")

    clockSetBack(dir)

    // An ordinary sync that ends after the tap must not bring a snapshot back.
    val gate = java.util.concurrent.CountDownLatch(1)
    val first = java.util.concurrent.atomic.AtomicBoolean(true)
    val ends = LinkedBlockingQueue<ChainSync.Result>()
    use(checkpoint) { c -> if (first.getAndSet(false)) { gate.await(); good(c) } }
    ChainSync.start(-1, here) { ends.put(it) }
    val late = sync(true) { gate.countDown() }
    check(ends.poll()!!.ok && !late.ok && held(), "a sync that ends after the tap leaves no snapshot")
    dir.deleteRecursively()
}
