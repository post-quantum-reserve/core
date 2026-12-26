import org.continuon.aegis.CoverGuard
import org.continuon.aegis.ElectrumLink
import org.continuon.aegis.Endpoint
import org.continuon.aegis.Native
import org.continuon.aegis.SealedFile
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.net.ServerSocket
import java.net.Socket
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Security
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory

// The app's own ElectrumLink.kt and the Rust sync, over real sockets on this
// machine, against the regtest chain of crates/aegis-chain's tests.

private val PASS = "aegis-smoke".toCharArray()
private fun keys(name: String) = KeyStore.getInstance("PKCS12").apply {
    File(System.getProperty("aegis.tls"), "$name.p12").inputStream().use { load(it, PASS) }
}

private fun serving(name: String): SSLContext {
    val k = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(keys(name), PASS) }
    return SSLContext.getInstance("TLS").apply { init(k.keyManagers, null, null) }
}

/** Trusts this certificate as the phone would trust a public authority. */
private fun trusting(name: String): SSLContext {
    val only = KeyStore.getInstance("PKCS12").apply { load(null, null); setCertificateEntry("s", keys(name).getCertificate("s")) }
    val t = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(only) }
    return SSLContext.getInstance("TLS").apply { init(null, t.trustManagers, null) }
}

private fun fingerprint(name: String) = hex(MessageDigest.getInstance("SHA-256").digest(keys(name).getCertificate("s").encoded))

/** A server on 127.0.0.1; [talk] handles each connection on its own thread. */
internal class Listener(tls: SSLContext?, only: String? = null, talk: (Socket) -> Unit) {
    private val s: ServerSocket =
        if (tls == null) ServerSocket(0, 5, java.net.InetAddress.getByName("127.0.0.1"))
        else tls.serverSocketFactory.createServerSocket(0, 5, java.net.InetAddress.getByName("127.0.0.1"))
            .also { x -> if (only != null) (x as SSLServerSocket).enabledProtocols = arrayOf(only) }
    val port get() = s.localPort

    init {
        Thread {
            while (true) {
                val c = s.accept()
                Thread { runCatching { c.use(talk) } }.apply { isDaemon = true }.start()
            }
        }.apply { isDaemon = true }.start()
    }
}

/** Answers Electrum requests from one server state of the fixture, and hangs up when asked for [drop]. */
internal fun electrum(state: JSONObject, requests: AtomicInteger, drop: String? = null): (Socket) -> Unit = { c ->
    val headers = state.getJSONArray("headers")
    val out = c.getOutputStream()
    c.getInputStream().bufferedReader().forEachLine { line ->
        val q = JSONObject(line)
        requests.incrementAndGet()
        if (q.getString("method") == drop) return@forEachLine c.close()
        val p = q.getJSONArray("params")
        val a: Any = when (q.getString("method")) {
            "server.version" -> JSONArray().put("Smoke 1.0").put("1.4")
            "blockchain.headers.subscribe" ->
                JSONObject().put("height", headers.length() - 1).put("hex", headers.getString(headers.length() - 1))
            "blockchain.block.headers" -> {
                val from = p.getInt(0)
                val got = (from until minOf(headers.length(), from + p.getInt(1))).map { headers.getString(it) }
                JSONObject().put("count", got.size).put("hex", got.joinToString("")).put("max", 2016)
            }
            "blockchain.scripthash.get_history" -> state.getJSONObject("history").optJSONArray(p.getString(0)) ?: JSONArray()
            "blockchain.transaction.get" -> state.getJSONObject("txs").getString(p.getString(0))
            // The txid of a transaction this server knows.
            "blockchain.transaction.broadcast" -> state.getJSONObject("txs").let { t -> t.keys().asSequence().first { t.getString(it) == p.getString(0) } }
            "blockchain.transaction.get_merkle" -> state.getJSONObject("merkle").getJSONObject(p.getString(0))
            else -> error("unexpected request")
        }
        out.write((JSONObject().put("jsonrpc", "2.0").put("id", q.get("id")).put("result", a).toString() + "\n").toByteArray())
        out.flush()
    }
}

private fun fails(what: String, why: String? = null, f: () -> Unit) {
    val e = runCatching(f).exceptionOrNull()
    check(e is IOException && (why == null || e.message == why), "$what: ${e?.message}")
}

/** A gesture that another app's window covers, at its start or later, never reaches the app. */
private fun coverSmoke() {
    var told = 0
    val g = CoverGuard { told++ }
    // Each touch: does the finger come down, and is the window covered?
    fun run(vararg t: Pair<Boolean, Boolean>) = t.map { g.judge(it.first, it.second).name }
    check(run(true to false, false to false) == listOf("PASS", "PASS") && told == 0, "an uncovered gesture passes")
    check(run(true to true, false to true, false to false) == listOf("DROP", "DROP", "DROP") && told == 1, "a covered one is dropped whole")
    check(run(true to false, false to true, false to false) == listOf("PASS", "CANCEL", "DROP") && told == 2, "covered halfway: what was pressed is cancelled")
    check(run(true to false, false to false) == listOf("PASS", "PASS") && told == 2, "the next gesture passes")
}

fun syncSmoke() {
    coverSmoke()
    // Java has switched TLS 1.0 and 1.1 off; Android 11 to 14 have not. Allow
    // them here, so that only ElectrumLink itself can refuse them.
    Security.setProperty("jdk.tls.disabledAlgorithms", "")
    val f = JSONObject(File(System.getProperty("aegis.fixture")).readText())
    val want = f.getJSONObject("expected").getJSONObject("A")
    val now = f.getLong("now_a")
    val asked = AtomicInteger()
    val talk = electrum(f.getJSONObject("servers").getJSONObject("A"), asked)

    check(Endpoint.parse("node.example:50002") == Endpoint("node.example", 50002, true), "no scheme means TLS")
    check(Endpoint.parse(" tcp://10.0.2.2:50001 ") == Endpoint("10.0.2.2", 50001, false), "plain TCP is explicit")
    check(Endpoint.parse("ssl://[::1]:1")!!.let { it.host == "::1" && Endpoint.parse(it.toString()) == it }, "IPv6 address")
    for (bad in listOf("", "node.example", "http://a:1", "a:0", "a:65536", "a b:1", "a:1/x")) check(Endpoint.parse(bad) == null, "refused endpoint '$bad'")

    val h = Native.appOpen(null, null, 1_000)
    val desc = "wpkh([73c5da0a/84h/1h/0h]tpubDCxX2sYFS5bDkSe5GKKYHjBW7tgyN1R3UchpLJvdbf54ohxeGRtd8MbDUe1cguVHe4vnK68DsuD5MXjxi9EXx16rb9EnNsaF5KT99CinaJz)"
    check(JSONObject(Native.appSyncPlan(h)).getString("result") == "error", "no sync before enrollment")
    check(JSONObject(Native.appEnroll(h, Mem(true), desc, "regtest", now)).getString("result") == "ok", "enroll on regtest")
    val plan = JSONObject(Native.appSyncPlan(h)).getString("plan")
    val settings = """{"network":"regtest","checkpoint":null,"birth_height":null}"""

    var store: ByteArray? = null
    fun sync(e: Endpoint, set: String = settings, save: (ByteArray) -> Boolean = { store = it; true }): JSONObject {
        val l = ElectrumLink.open(e, save = save)
        try { return JSONObject(Native.chainSync(plan, set, store, now, l)) } finally { l.close() }
    }

    // TLS with the owner's accepted certificate, then plain TCP from the kept store.
    val tls = Listener(serving("localhost"), talk = talk)
    val pinned = Endpoint("127.0.0.1", tls.port, true, fingerprint("localhost"))
    val r = sync(pinned)
    check(r.getString("result") == "ok" && r.getInt("tip") == want.getInt("tip"), "sync over pinned TLS")
    val chain = r.getJSONObject("chain")
    check(chain.getLong("mtp") == want.getLong("mtp") && chain.getLong("synced_at") == now, "median time past and sync time")
    // The app scans 20 past the last used index, so it also finds the payment
    // to index 13 that gen_regtest.py put beyond the 5 of its own expectations.
    check(chain.getJSONObject("highest_used").getInt("external") == 13, "highest used index")
    check(Native.freshChain(chain.toString(), now), "the synced chain parses")
    check(JSONObject(Native.appObserve(h, Mem(false), chain.toString(), now)).getString("result") == "ok", "the app takes the synced chain")
    val first = asked.get()
    val tcp = Endpoint("127.0.0.1", Listener(null, talk = talk).port, false)
    check(sync(tcp).getString("result") == "ok" && asked.get() - first < first, "second sync over TCP reuses the store")
    check(sync(tcp, save = { false }).getString("code") == "store", "a store that cannot be saved is an error")
    check(sync(tcp, save = { throw IOException("disk") }).getString("code") == "store", "a throwing save is an error, no crash")
    check(sync(tcp, """{"network":"signet"}""").getString("code") == "settings", "a server saved for another network is refused")

    // Sending a payment (§3.5) over the same kind of link.
    val known = f.getJSONObject("servers").getJSONObject("A").getJSONObject("txs").let { unhex(it.getString(it.keys().next())) }
    fun send(tx: ByteArray, set: String = settings): JSONObject {
        val l = ElectrumLink.open(pinned) { false }
        try { return JSONObject(Native.chainBroadcast(plan, set, tx, l)) } finally { l.close() }
    }
    check(send(known).getString("result") == "ok", "a payment sent over pinned TLS")
    check(send(byteArrayOf(2)).getString("code") == "unsent", "bytes that are no transaction are not sent")
    check(send(known, "{").getString("result") == "error", "bad settings are an error")

    // Certificates.
    val before = asked.get()
    val open = pinned.copy(pin = null)
    val unvouched = "No authority this phone knows vouches for the server's certificate and name."
    fails("an unknown certificate is refused", unvouched) { ElectrumLink.open(open) { true } }
    fails("another certificate than the accepted one is refused", "The server's certificate is not the one you accepted.") { ElectrumLink.open(pinned.copy(pin = fingerprint("other"))) { true } }
    check(ElectrumLink.unknownCertificate(open) == fingerprint("localhost"), "the unknown certificate's fingerprint is reported")
    val byName = open.copy(host = "localhost")
    check(ElectrumLink.unknownCertificate(byName, trusting("localhost")) == null, "a certificate from a trusted authority needs no pin")
    val wrong = byName.copy(port = Listener(serving("other"), talk = talk).port)
    fails("a trusted certificate for another host is refused", unvouched) { ElectrumLink.open(wrong, trusting("other")) { true } }
    check(ElectrumLink.unknownCertificate(wrong, trusting("other")) == fingerprint("other"), "and its fingerprint is reported")
    for (old in listOf("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")) {
        val server = Listener(serving("localhost"), old, talk)
        // The server itself works: a client that offers only this version connects.
        (trusting("localhost").socketFactory.createSocket("127.0.0.1", server.port) as SSLSocket).use {
            it.enabledProtocols = arrayOf(old)
            it.startHandshake()
            check(it.session.protocol == old, "the test server speaks $old")
        }
        val link = { ElectrumLink.open(pinned.copy(port = server.port)) { true }.close() }
        if (old < "TLSv1.2") fails("$old is refused", "No encrypted connection to the server. It must offer TLS 1.2 or 1.3 on this port.", link)
        else link()
    }
    fails("TLS to a plain server") { ElectrumLink.open(tcp.copy(tls = true)) { true } }
    check(asked.get() == before, "no request was sent to a refused server")

    // Servers that stall.
    val silent = Listener(null) { Thread.sleep(60_000) }
    fun timed(ms: Long, what: String, f: () -> Unit) {
        val t = System.nanoTime(); f()
        val took = (System.nanoTime() - t) / 1_000_000
        check(took < ms, "$what ended after $took ms")
    }
    timed(5_000, "a silent handshake") {
        fails("TLS handshake deadline") { ElectrumLink.open(Endpoint("127.0.0.1", silent.port, true), requestMs = 500) { true } }
    }
    // One byte every 100 ms: each read succeeds, the request must still end.
    val drip = Listener(null) { c -> while (true) { c.getOutputStream().run { write('1'.code); flush() }; Thread.sleep(100) } }
    timed(5_000, "a dripping reply") {
        val l = ElectrumLink.open(Endpoint("127.0.0.1", drip.port, false), requestMs = 700) { true }
        val d = JSONObject(Native.chainSync(plan, settings, null, now, l))
        check(d.getString("code") == "network" && l.error!!.contains("too long"), "drip deadline: ${l.error}")
    }
    // The phone's own work between requests does not count.
    val idle = ElectrumLink.open(tcp, requestMs = 300) { true }
    Thread.sleep(800)
    check(JSONObject(Native.chainSync(plan, settings, store, now, idle)).getString("result") == "ok", "an idle link stays open")
    idle.close()
    timed(5_000, "the whole-sync deadline") {
        val l = ElectrumLink.open(Endpoint("127.0.0.1", silent.port, false), totalMs = 500) { true }
        check(JSONObject(Native.chainSync(plan, settings, null, now, l)).getString("code") == "network", "total deadline")
    }
    timed(5_000, "a cancelled sync") {
        val l = ElectrumLink.open(Endpoint("127.0.0.1", silent.port, false)) { true }
        Thread { Thread.sleep(300); l.cancel() }.start()
        check(JSONObject(Native.chainSync(plan, settings, null, now, l)).getString("code") == "network" && l.error == "Cancelled.", "cancel")
    }
    // Stop must also work before the connection stands: here during the handshake.
    timed(5_000, "a cancelled handshake") {
        val e = runCatching {
            ElectrumLink.open(Endpoint("127.0.0.1", silent.port, true), started = { l -> Thread { Thread.sleep(300); l.cancel() }.start() }) { true }
        }.exceptionOrNull()
        check(e is IOException && e.message == "Cancelled.", "cancel while connecting: ${e?.message}")
    }
    val seen = asked.get()
    val early = runCatching { ElectrumLink.open(tcp, started = { it.cancel() }) { true } }.exceptionOrNull()
    check(early is IOException && early.message == "Cancelled." && asked.get() == seen, "a link cancelled before it connects never connects")
    val hangup = ElectrumLink.open(Endpoint("127.0.0.1", Listener(null) {}.port, false)) { true }
    check(JSONObject(Native.chainSync(plan, settings, null, now, hangup)).getString("code") == "network", "a closed connection: ${hangup.error}")
    for (t in listOf(-1L, Long.MIN_VALUE))
        check(JSONObject(Native.chainSync(plan, settings, null, t, hangup)).getString("error") == "The phone clock is not set.", "no sync at clock $t")
    check(JSONObject(Native.chainSync("{", settings, null, now, hangup)).getString("result") == "error", "bad plan is an error")
    // The exposed-keys view of the synced wallet: the never-spent addresses 0/2, 0/3, 0/6 and
    // 0/13 (past the window of 5 in the Rust tests, inside the 20 here) and the change on 1/0.
    val exposed = JSONObject(Native.appExposure(h, chain.toString(), now))
    check(exposed.getString("result") == "ok" && exposed.getJSONObject("hidden").getString("confirmed") == "1839000", "exposed keys after a sync")
    // The account tag the app compares with a snapshot's origin.
    check(JSONObject(Native.appSyncPlan(h)).getString("account") == chain.getJSONObject("origin").getString("account"), "the plan names its snapshots' account")
    Native.appFree(h)
    sealedSmoke()
    startOverSmoke()
}

/** The app's SealedFile.kt, with a plain AES key in place of the Keystore one. */
private fun sealedSmoke() {
    val key = SecretKeySpec(ByteArray(32) { 7 }, "AES")
    val data = ByteArray(100_000) { it.toByte() }
    for (d in listOf(ByteArray(0), byteArrayOf(1), data)) {
        check(SealedFile.open(key, "a", SealedFile.seal(key, "a", d)).contentEquals(d), "sealed ${d.size} bytes open again")
    }
    val raw = SealedFile.seal(key, "a", data)
    val other = SealedFile.seal(key, "a", data)
    check(!raw.contentEquals(other), "sealing twice differs")
    fun refused(what: String, k: SecretKeySpec = key, name: String = "a", b: ByteArray) =
        check(runCatching { SealedFile.open(k, name, b) }.isFailure, "sealed file refused: $what")
    refused("another kind", name = "b", b = raw)
    refused("another key", k = SecretKeySpec(ByteArray(32) { 8 }, "AES"), b = raw)
    // 12 + 32 + 16 bytes of wrapped key, then 12 of nonce, the data and a 16-byte tag.
    check(raw.size == 60 + 12 + data.size + 16, "sealed size")
    for (at in listOf(0, 12, 59, 60, 72, raw.size - 1)) {
        refused("byte $at changed", b = raw.copyOf().also { it[at] = (it[at].toInt() xor 1).toByte() })
    }
    for (n in listOf(0, 59, 60, 87, 88, raw.size - 1)) refused("cut to $n bytes", b = raw.copyOf(n))
    refused("one file's key with another's data", b = raw.copyOf(60) + other.copyOfRange(60, other.size))
}
