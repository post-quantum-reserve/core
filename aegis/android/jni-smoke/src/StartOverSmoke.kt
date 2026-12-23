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
    val e = Endpoint("127.0.0.1", Listener(null, talk).port, false)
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
    } finally {
        Vault.fault = null
    }
}

/** An unconfirmed spend that carries its key, imported while the ledger cannot
 * be written, is still recorded before the next snapshot, without it, replaces
 * it (§4.6). */
private fun lostRecord() {
    fun le(v: Long, n: Int) = (0 until n).joinToString("") { "%02x".format((v shr (8 * it)) and 255) }
    // Receive address 0 of the BIP 84 test account, and its key.
    val script = "0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2"
    val key = "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c"
    fun outputs(sats: Long) = "01" + le(sats, 8) + "16" + script
    val funding = le(2, 4) + "01" + "11".repeat(32) + le(0, 4) + "00" + "fdffffff" + outputs(60_000) + le(0, 4)
    val txid = hex(hash(unhex(funding)))
    val spend = le(2, 4) + "0001" + "01" + txid + le(0, 4) + "00" + "fdffffff" + outputs(59_000) + "020130" + "21" + key + le(0, 4)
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
    val dir = Files.createTempDirectory("aegis-smoke").toFile()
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
    ChainSync.probe(Endpoint("127.0.0.1", silent.port, true), here) {}
    val r = sync(true) {
        check(held(), "a start over still waiting its turn holds payments")
        ChainSync.cancel()
    }
    check(!r.ok && r.message == "Cancelled." && held() && blocks.readBytes().contentEquals(before), "a start over stopped before its turn: ${r.message}")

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
