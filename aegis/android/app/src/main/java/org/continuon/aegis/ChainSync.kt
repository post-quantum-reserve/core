package org.continuon.aegis

import android.content.Context
import android.util.AtomicFile
import android.util.Base64
import org.json.JSONObject
import java.io.File
import java.security.Signature
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

/**
 * The owner's chain source (§5.5): the server, and the block everything is
 * checked from. [checkpoint] is `height:hash`, or null for the block built
 * into the app. [birthHeight] is set only for a wallet much older than that.
 */
class Server(
    val endpoint: Endpoint,
    val network: String,
    val checkpoint: String? = null,
    val birthHeight: Long? = null,
) {
    fun json(): JSONObject = JSONObject()
        .put("endpoint", endpoint.toString())
        .put("pin", endpoint.pin ?: JSONObject.NULL)
        .put("network", network)
        .put("checkpoint", checkpoint ?: JSONObject.NULL)
        .put("birth_height", birthHeight ?: JSONObject.NULL)

    companion object {
        fun parse(o: JSONObject) = Server(
            requireNotNull(
                Endpoint.parse(o.getString("endpoint"), if (o.isNull("pin")) null else o.getString("pin"))
            ) { "bad endpoint" },
            o.getString("network"),
            if (o.isNull("checkpoint")) null else o.getString("checkpoint"),
            if (o.isNull("birth_height")) null else o.getLong("birth_height"),
        )
    }
}

/**
 * The chain source's files. `server.sealed` holds the settings with the
 * owner's signature (the config key, which needs an unlock for every use), so
 * nobody can point the app at another server or checkpoint without one.
 * `headers.sealed` holds the Rust header and transaction store, which Rust
 * checks again on every load; without it the next sync starts over.
 */
class ServerStore(context: Context, private val vault: Vault) {
    private val settings = File(context.filesDir, "server.sealed")
    private val store = File(context.filesDir, "headers.sealed")

    fun get(): Server? {
        if (!settings.exists()) return null
        return try {
            val o = JSONObject(String(vault.openFile(SERVER, AtomicFile(settings).readFully()), Charsets.UTF_8))
            val doc = Base64.decode(o.getString("doc"), Base64.NO_WRAP)
            check(vault.serverSigned(doc, Base64.decode(o.getString("sig"), Base64.NO_WRAP)))
            Server.parse(JSONObject(String(doc, Charsets.UTF_8)))
        } catch (e: Exception) {
            null // altered or foreign: the owner sets the server again
        }
    }

    fun put(authed: Signature, s: Server) {
        val doc = s.json().toString().toByteArray(Charsets.UTF_8)
        val sig = vault.signServer(authed, doc)
        val o = JSONObject()
            .put("doc", Base64.encodeToString(doc, Base64.NO_WRAP))
            .put("sig", Base64.encodeToString(sig, Base64.NO_WRAP))
        write(settings, vault.sealFile(SERVER, o.toString().toByteArray(Charsets.UTF_8)))
    }

    fun headers(): ByteArray? =
        if (!store.exists()) null
        else runCatching { vault.openFile(HEADERS, AtomicFile(store).readFully()) }.getOrNull()

    fun putHeaders(b: ByteArray): Boolean = runCatching { write(store, vault.sealFile(HEADERS, b)) }.isSuccess

    private fun write(f: File, b: ByteArray) {
        val a = AtomicFile(f)
        val out = a.startWrite()
        try {
            out.write(b)
            out.fd.sync()
            a.finishWrite(out)
        } catch (e: Exception) {
            a.failWrite(out)
            throw e
        }
    }

    private companion object {
        const val SERVER = "aegis server v1"
        const val HEADERS = "aegis headers v1"
    }
}

/**
 * Runs syncs one at a time on a background thread. The network part holds no
 * lock, so the owner can cancel a held payment while it runs. A failure
 * changes nothing, except when starting over: the last snapshot stays, and
 * its age makes checks HOLD.
 */
object ChainSync {
    class Result(val ok: Boolean, val message: String)

    private val worker = Executors.newSingleThreadExecutor { r -> Thread(r, "aegis-sync").apply { isDaemon = true } }

    @Volatile private var link: ElectrumLink? = null

    /** Counts [cancel] calls: a job stops once this moves past its own value. */
    private val stops = AtomicInteger()

    @Volatile
    var busy = false
        private set

    /** When the last attempt ended (unix seconds) and why it failed, if it did. */
    @Volatile
    var lastAttempt = 0L
        private set

    @Volatile
    var lastError: String? = null
        private set

    /** Sync unless the snapshot is at most [maxAge] seconds old; −1 always syncs.
     * [startOver] syncs from the checkpoint. It drops the snapshot at once, so
     * checks HOLD until a sync succeeds, and replaces the stored blocks only then. */
    fun start(maxAge: Long, main: Executor, startOver: Boolean = false, done: (Result) -> Unit) {
        val at = stops.get()
        // Before the job waits its turn, so that Stop cannot keep the old snapshot.
        if (startOver) Aegis.forgetChain()
        worker.execute {
            busy = true
            val r = try {
                // Again: a sync that was still running may have stored one since.
                if (startOver) check(Aegis.forgetChain()) { "The old chain state could not be deleted." }
                when {
                    stops.get() != at -> Result(false, CANCELLED)
                    !startOver && Aegis.chainAge() <= maxAge -> Result(true, "Up to date.")
                    else -> run(at, startOver)
                }
            } catch (e: Exception) {
                Result(false, e.message ?: e.javaClass.simpleName)
            } catch (e: OutOfMemoryError) {
                // A backstop for the limit in sync.rs: a failed sync, not a dead app.
                Result(false, "The server sent more data than this phone can hold. Use another server.")
            }
            lastAttempt = Aegis.now()
            lastError = if (r.ok) null else r.message
            busy = false
            main.execute { done(r) }
        }
    }

    /** Stop the running sync, also while it connects, and any still waiting. */
    fun cancel() {
        stops.incrementAndGet()
        link?.cancel()
    }

    /** Lets [cancel] stop a link of the job that began at [at]. */
    private fun track(at: Int) = { l: ElectrumLink ->
        link = l
        // cancel() counts first and then looks for a link, so one of the two sees the other.
        if (stops.get() != at) l.cancel()
    }

    private fun run(at: Int, startOver: Boolean): Result {
        val job = Aegis.syncJob(startOver)
        // Taken before the first request, so the age is never understated.
        val now = Aegis.now()
        val began = Aegis.uptime()
        var why: String? = null
        // Starting over, the new blocks are kept here until the sync succeeds.
        var fresh: ByteArray? = null
        val r = try {
            val l = ElectrumLink.open(job.server.endpoint, started = track(at)) {
                if (startOver) { fresh = it; true } else Aegis.saveHeaders(it)
            }
            JSONObject(Native.chainSync(job.plan, job.server.json().toString(), job.headers, now, l))
        } finally {
            why = link?.error
            link?.close()
            link = null
        }
        if (r.optString("result") != "ok") {
            val more = why?.takeIf { r.optString("code") == "network" }?.let { " $it" } ?: ""
            return Result(false, r.optString("error", "Sync failed.") + more)
        }
        fresh?.let { if (!Aegis.saveHeaders(it)) return Result(false, "The synced headers could not be saved on this phone.") }
        Aegis.importChain(r.getJSONObject("chain"), began)?.let { return Result(false, it) }
        return Result(true, "Synced to block ${r.getLong("tip")}.")
    }

    /** Send the signed transaction [tx] to the owner's server: the answer of
     * [Native.chainBroadcast]. It takes its turn after a running sync. */
    fun send(tx: ByteArray, main: Executor, done: (JSONObject) -> Unit) = worker.execute {
        busy = true
        var code = "unsent"
        val r = try {
            val job = Aegis.syncJob(true)
            val l = ElectrumLink.open(job.server.endpoint) { false }
            code = "unknown"
            try {
                JSONObject(Native.chainBroadcast(job.plan, job.server.json().toString(), tx, l))
            } finally {
                l.close()
            }
        } catch (e: Exception) {
            JSONObject().put("result", "error").put("code", code).put("error", e.message ?: e.javaClass.simpleName)
        }
        busy = false
        main.execute { done(r) }
    }

    private const val CANCELLED = "Cancelled."

    /** Connect as saving [e] would. The result is the fingerprint the owner
     * must accept, null if none is needed, or an error. */
    fun probe(e: Endpoint, main: Executor, done: (kotlin.Result<String?>) -> Unit) {
        val at = stops.get()
        worker.execute {
            val r = runCatching {
                if (e.tls) ElectrumLink.unknownCertificate(e, started = track(at))
                else { ElectrumLink.open(e, started = track(at)) { false }.close(); null }
            }
            link = null
            main.execute { done(r) }
        }
    }
}
