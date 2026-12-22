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
        chain = ChainStore(app, vault)
        evidence = File(app.filesDir, "evidence").apply { mkdirs() }
        return reload()
    }

    /** (Re)open the Rust state from the sealed file as it is on disk now. */
    private fun reload(): Boolean {
        if (handle != 0L) Native.appFree(handle)
        handle = 0L
        return try {
            val l = vault.load()
            handle = Native.appOpen(l.config, l.ledger)
            openError = if (handle == 0L) "Stored state refused: " + Native.lastError() else null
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
        if (handle == 0L) return JSONObject().put("result", "error").put("error", openError ?: "Aegis is not open.")
        // After a freeze the in-memory state may not match the file: show nothing from it.
        if (!vault.ready()) return JSONObject().put("result", "error").put("error", RECOVERY)
        // Pending rule changes take effect only after both clocks pass.
        val mtp = chain.get()?.let { runCatching { JSONObject(it).getLong("mtp") }.getOrNull() }
        return JSONObject(Native.appView(handle, now(), (mtp ?: 0L).coerceAtLeast(0L)))
    }

    fun chainJson(): String? = chain.get()

    fun chainStore(): ChainStore = chain

    /** Store an imported snapshot, then record its spends in the ledger at
     * once: the ledger is rollback-protected, the chain file is not, so an
     * older sealed chain copy put back later cannot hide them. */
    @Synchronized
    fun importChain(json: String): String? {
        chain.put(json)?.let { return it }
        // While frozen the ledger cannot be written: recover() records this
        // snapshot's spends before it reports success.
        if (!ready()) return null
        val raw = chain.get() ?: return "The imported chain state does not open."
        val r = ledger { h, s -> Native.appObserve(h, s, raw, now()) }
        return if (r.optString("result") == "ok") null else "Imported, but its spends were not recorded: " + r.optString("error")
    }

    private fun hold(reason: String) = JSONObject().put("decision", "HOLD").put("result", "refused")
        .put("error", reason).put("findings", org.json.JSONArray().put(reason))

    private const val RECOVERY = "HOLD: restore the latest sealed file, restart and authenticate with fresh chain data."

    @Synchronized
    fun ready(): Boolean = handle != 0L && vault.ready()

    @Synchronized
    fun generation(): Long = vault.currentGeneration()

    /** Any intervening write, even Cancel then a new hold for the same
     * txid, invalidates the pending unlock. Read the chain after unlock. */
    @Synchronized
    fun release(txid: String, expected: Long): JSONObject {
        if (!ready()) return hold(RECOVERY)
        if (generation() != expected) return hold("The payment state changed. Review it again.")
        val c = chain.get() ?: return hold("Import fresh chain state first.")
        return ledger { h, s -> Native.appRelease(h, s, txid, c, now()) }
    }

    @Synchronized
    fun recover(authed: Signature) {
        val raw = checkNotNull(chain.reimported) { "Import fresh chain state first." }
        check(raw == chain.get() && Native.freshChain(raw, now())) { "Import a fresh, valid chain snapshot." }
        // The restored file may be ahead of this process's memory. Reopen
        // from it before the freeze is lifted, and keep the import until then.
        vault.recover(authed, raw) { reload() }
        chain.consumeReimport()
        // The import was made while frozen, so its spends are not yet in the
        // rollback-protected ledger. Record them now; an older chain.sealed
        // put back later must not be able to hide them.
        val r = ledger { h, s -> Native.appObserve(h, s, raw, now()) }
        check(r.optString("result") == "ok") {
            "Recovered, but the imported spends were not recorded (" + r.optString("error") + "). Import the chain state again."
        }
    }

    /** Run a ledger-only operation (no authentication). */
    @Synchronized
    fun ledger(op: (Long, Native.Sink) -> String): JSONObject = run(null, op)

    /** Run a config operation with the Signature a BiometricPrompt unlocked. */
    @Synchronized
    fun config(authed: Signature, op: (Long, Native.Sink) -> String): JSONObject = run(authed, op)

    private fun run(authed: Signature?, op: (Long, Native.Sink) -> String): JSONObject {
        if (!ready()) return hold(RECOVERY)
        val before = generation()
        val w = vault.Writer(authed)
        val r = JSONObject(op(handle, w))
        // Finish a publication that landed but failed before its commit marker
        // (Vault.checkedBytes), so the generation check below sees it.
        vault.ready()
        // A commit followed by an error (a spend recorded, then a refusal;
        // or a write JNI could not acknowledge) may leave this handle behind
        // disk. Reload from the sealed file instead of using stale memory.
        if (r.optString("result") == "error" && before != generation()) {
            if (!reload()) return hold(RECOVERY)
        }
        if (!ready()) return hold(RECOVERY)
        w.error?.let { if (r.optString("result") == "error") r.put("error", r.optString("error") + " (" + it + ")") }
        return r
    }

    @Synchronized
    fun check(psbt: ByteArray, intended: String): JSONObject {
        if (!ready()) return hold(RECOVERY)
        val c = chain.get() ?: return JSONObject().put("decision", "HOLD").put("findings", org.json.JSONArray().put(
            if (chain.unreadable) "Chain state unreadable or altered. Import it again on the Chain screen."
            else "No chain state yet. Import one on the Chain screen."))
        return decided(Native.appCheck(handle, psbt, c, now(), intended))
    }

    @Synchronized
    fun checkSigned(txid: String, returned: ByteArray): JSONObject =
        if (ready()) decided(Native.appCheckSigned(handle, txid, returned)) else hold(RECOVERY)

    /** A check result; an answer without a decision (an error) is a HOLD. */
    private fun decided(raw: String): JSONObject {
        val r = JSONObject(raw)
        return if (r.has("decision")) r else hold(r.optString("error", "internal error"))
    }

}

/**
 * Chain state for the checker (§5.5). The debug app has no network: the
 * owner imports a chain-state JSON (see README.md for its format) produced
 * from their own node or the regtest harness. A real chain source with header
 * and Merkle checks is separate work and replaces this store.
 */
class ChainStore(context: Context, private val vault: Vault) {
    // Sealed (see Vault.sealChain): a file-only edit fails to open and reads
    // as no chain state, so every check holds until the owner imports again.
    private val file = File(context.filesDir, "chain.sealed")
    var reimported: String? = null
        private set

    /** Recovery used the import; the next freeze needs a new one. */
    fun consumeReimport() {
        reimported = null
    }

    /** True when a chain file exists but does not open (altered or foreign). */
    var unreadable = false
        private set

    fun get(): String? {
        if (!file.exists()) return null
        return try {
            String(vault.openChain(AtomicFile(file).readFully()), Charsets.UTF_8).also { unreadable = false }
        } catch (e: Exception) {
            unreadable = true
            null
        }
    }

    /** Validate the shape, then store. Returns an error message or null. */
    fun put(json: String): String? = try {
        val o = JSONObject(json)
        for (k in listOf("tip", "mtp", "synced_at", "highest_used", "used", "utxos", "confirmations", "txs")) {
            require(o.has(k)) { "missing $k" }
        }
        // A sync time in the future would never age out of the 24-hour limit.
        require(o.getLong("synced_at") <= Aegis.now()) { "synced_at is in the future" }
        // Atomic, like the sealed file: a kill mid-write keeps the old copy.
        val a = AtomicFile(file)
        val out = a.startWrite()
        try {
            out.write(vault.sealChain(o.toString().toByteArray(Charsets.UTF_8)))
            out.fd.sync()
            a.finishWrite(out)
            // Only an import made while frozen can authorise recovery, so a
            // snapshot imported before the freeze never counts as fresh.
            reimported = if (vault.ready()) null else o.toString()
        } catch (e: Exception) {
            a.failWrite(out)
            throw e
        }
        null
    } catch (e: Exception) {
        e.message ?: "not JSON"
    }

    fun summary(now: Long): String {
        val j = get() ?: return if (unreadable) "Chain state unreadable or altered. Import it again." else "No chain state imported."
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
