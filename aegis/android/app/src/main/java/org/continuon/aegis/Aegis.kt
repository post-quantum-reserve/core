package org.continuon.aegis

import android.content.Context
import android.util.AtomicFile
import org.json.JSONObject
import java.io.File
import java.security.Signature

/**
 * The process-wide state: one sealed [Vault] and one Rust app handle, shared
 * by the activity and the reminder receiver. Every call takes this object's
 * lock, so a reminder's Cancel and a screen action never interleave.
 */
object Aegis {
    private var handle = 0L
    private lateinit var vault: Vault
    private lateinit var chain: ChainStore
    lateinit var evidence: File
        private set

    /** Why opening failed, shown instead of any screen. */
    var openError: String? = null
        private set

    @Synchronized
    fun init(context: Context): Boolean {
        if (handle != 0L) return true
        val app = context.applicationContext
        vault = Vault(app)
        chain = ChainStore(app)
        evidence = File(app.filesDir, "evidence").apply { mkdirs() }
        return try {
            val l = vault.load()
            handle = Native.appOpen(l.config, l.ledger)
            if (handle == 0L) openError = "Stored state refused: " + Native.lastError()
            handle != 0L
        } catch (e: Exception) {
            openError = e.message ?: e.javaClass.simpleName
            false
        }
    }

    fun now(): Long = System.currentTimeMillis() / 1000

    fun signer(): Signature = vault.configSigner()

    @Synchronized
    fun view(): JSONObject {
        // Pending rule changes take effect only after both clocks pass.
        val mtp = chain.get()?.let { runCatching { JSONObject(it).getLong("mtp") }.getOrNull() }
        val clock = minOf(now(), (mtp ?: 0L).coerceAtLeast(0L))
        return JSONObject(Native.appView(handle, clock))
    }

    fun chainJson(): String? = chain.get()

    fun chainStore(): ChainStore = chain

    /** Run a ledger-only operation (no authentication). */
    @Synchronized
    fun ledger(op: (Long, Native.Sink) -> String): JSONObject = run(null, op)

    /** Run a config operation with the Signature a BiometricPrompt unlocked. */
    @Synchronized
    fun config(authed: Signature, op: (Long, Native.Sink) -> String): JSONObject = run(authed, op)

    private fun run(authed: Signature?, op: (Long, Native.Sink) -> String): JSONObject {
        val w = vault.Writer(authed)
        val r = JSONObject(op(handle, w))
        w.error?.let { if (r.optString("result") == "error") r.put("error", r.optString("error") + " (" + it + ")") }
        return r
    }

    @Synchronized
    fun check(psbt: ByteArray, intended: String): JSONObject {
        val c = chain.get() ?: return JSONObject().put("decision", "HOLD")
            .put("findings", org.json.JSONArray().put("No chain state yet. Import one on the Chain screen."))
        return JSONObject(Native.appCheck(handle, psbt, c, now(), intended))
    }

    @Synchronized
    fun checkSigned(txid: String, returned: ByteArray): JSONObject =
        JSONObject(Native.appCheckSigned(handle, txid, returned))

    @Synchronized
    fun relayPsbt(txid: String): ByteArray? =
        JSONObject(Native.appRelayPsbt(handle, txid)).optString("relay_psbt", "").takeIf { it.isNotEmpty() }?.let(::unhex)
}

/**
 * Chain state for the checker (§5.5). The debug app has no network: the
 * owner imports a chain-state JSON (see README.md for its format) produced
 * from their own node or the regtest harness. A real chain source with header
 * and Merkle checks is separate work and replaces this store.
 */
class ChainStore(context: Context) {
    private val file = File(context.filesDir, "chain.json")

    fun get(): String? = if (file.exists()) String(AtomicFile(file).readFully()) else null

    /** Validate the shape, then store. Returns an error message or null. */
    fun put(json: String): String? = try {
        val o = JSONObject(json)
        for (k in listOf("tip", "mtp", "synced_at", "highest_used", "used", "utxos", "confirmations", "txs")) {
            require(o.has(k)) { "missing $k" }
        }
        // Atomic, like the sealed file: a kill mid-write keeps the old copy.
        val a = AtomicFile(file)
        val out = a.startWrite()
        try {
            out.write(o.toString().toByteArray())
            a.finishWrite(out)
        } catch (e: Exception) {
            a.failWrite(out)
            throw e
        }
        null
    } catch (e: Exception) {
        e.message ?: "not JSON"
    }

    fun summary(now: Long): String {
        val j = get() ?: return "No chain state imported."
        return try {
            val o = JSONObject(j)
            val age = now - o.getLong("synced_at")
            "Tip ${o.getLong("tip")}, synced ${age / 60} min ago"
        } catch (e: Exception) {
            "Chain state unreadable. Import it again."
        }
    }
}

fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }

fun unhex(s: String): ByteArray {
    require(s.length % 2 == 0) { "odd hex" }
    return ByteArray(s.length / 2) { i -> s.substring(2 * i, 2 * i + 2).toInt(16).toByte() }
}
