package org.continuon.aegis

import org.json.JSONObject
import java.io.IOException
import java.util.concurrent.ConcurrentLinkedQueue
import kotlin.concurrent.thread

/**
 * Whole packets to and from a Trezor ([UsbPipe]). One thread uses it. Every
 * call throws [IOException] once the device is gone.
 */
interface TrezorPipe {
    fun write(packet: ByteArray)

    /** The next packet, or null if none came within [ms] milliseconds. */
    fun read(ms: Long): ByteArray?

    fun close()
}

/**
 * One session with a Trezor (phone-verifier.md §3.4). A thread of its own
 * moves the packets and keeps the clocks; Rust decides everything else. The
 * screens read [state] and pass on the owner's answers.
 *
 * No Android class is used here, so jni-smoke runs this file as it ships.
 */
class TrezorRun(
    private val pipe: TrezorPipe,
    /** Milliseconds the device has for an answer it can give without the owner. */
    private val patience: Long = 10_000,
    /** Milliseconds after ASK in which a Yes does not count: nobody has read the question yet. */
    private val settle: Long = 1_000,
    /** Starts the session on its handle, and answers with the first step. */
    private val begin: (Long) -> String,
) {
    enum class Phase {
        /** Waiting for the device, not for the owner. */
        WORKING,
        /** The owner has something to do on the device. */
        LOOK,
        /** The owner enters a passphrase on the device. */
        PASSPHRASE,
        /** [State.address] must be on this phone's screen before [addressOnScreen]. */
        COMPARE,
        /** Did both screens show [State.address]? Then [screensMatched]. */
        ASK,
        /** Cancel was sent; the device has not answered yet. */
        STOPPING,
        /** Over. The owner confirmed the account: [save] it. */
        ENROLLED,
        /** Over, with [State.signed]. */
        SIGNED,
        /** Over, with [State.end]. */
        ENDED,
    }

    /** What the screen shows. [address] stays from COMPARE until the end. */
    data class State(
        val phase: Phase = Phase.WORKING,
        val device: JSONObject? = null,
        val address: String? = null,
        /** The device shows the address in groups of four, as the phone does. */
        val grouped: Boolean = true,
        /** What LOOK is about: "address", "pin" or "screen" for anything else. */
        val look: String = "screen",
        /** Pages the address takes on the Trezor, if it says more than one. Only a hint. */
        val pages: Int? = null,
        /** Why the session is stopping. */
        val stopping: String? = null,
        val enrolled: JSONObject? = null,
        /** The signed transaction, in hex. Rust has checked it against the approved one. */
        val signed: String? = null,
        val end: JSONObject? = null,
    ) {
        val over get() = phase == Phase.ENROLLED || phase == Phase.SIGNED || phase == Phase.ENDED
    }

    @Volatile
    var state = State()
        private set

    private val asked = ConcurrentLinkedQueue<(Long) -> String>()

    @Volatile
    private var gone = false

    /** Guards [handle], which [save] and [close] use from other threads. */
    private val lock = Any()
    private var handle = Native.trezorNew()
    private var working = false
    private var closed = false

    /** Set while the device must answer by itself: when its time is up. */
    private var deadline: Long? = null

    /** Start. The session begins on this thread. [changed] is called on the session's thread after every change
     * of [state], and once more when the connection is closed. */
    fun start(changed: () -> Unit) {
        synchronized(lock) {
            check(!working && !closed && !state.over) { "a session runs once" }
            working = true
        }
        val first = runCatching { begin(handle) }
        thread(name = "trezor", isDaemon = true) {
            try {
                work(first.getOrThrow(), changed)
            } catch (e: Throwable) {
                // Nothing here is expected to throw. Whatever it was, the
                // owner must not be left waiting.
                if (!state.over) state = State(Phase.ENDED, state.device, end = broken(e))
            }
            runCatching { pipe.close() }
            synchronized(lock) {
                working = false
                if (closed) free()
            }
            changed()
        }
    }

    private fun work(first: String, changed: () -> Unit) {
        val h = synchronized(lock) { handle }
        try {
            carryOut(first, changed)
            while (!state.over) {
                val ask = asked.poll()
                if (ask != null) {
                    carryOut(ask(h), changed)
                    continue
                }
                val late = deadline?.let { System.nanoTime() - it >= 0 } ?: false
                if (gone || late) throw IOException(if (gone) "unplugged" else "no answer")
                val p = pipe.read(TICK) ?: continue
                carryOut(Native.trezorReceive(h, p), changed)
            }
        } catch (e: IOException) {
            // The end of a session that already ended stands.
            if (!state.over) carryOut(Native.trezorDisconnected(h), changed)
        }
    }

    /** Write what the step sends, in order, then act on its events. */
    private fun carryOut(raw: String, changed: () -> Unit) {
        val step = JSONObject(raw)
        if (step.optString("result") != "ok") {
            // An answer that came too late, such as a second tap: it changed
            // nothing. Before the session has begun there is none to go on with.
            if (begun) return
            state = State(Phase.ENDED, end = JSONObject().put("reason", "failed").put("message", step.optString("error")).put("signature_may_exist", false))
            return changed()
        }
        begun = true
        // The clock starts when an answer falls due, and nothing the device
        // sends short of that answer winds it up again.
        deadline = if (step.getBoolean("limited")) deadline ?: (System.nanoTime() + patience * 1_000_000) else null
        val send = step.getJSONArray("send")
        for (i in 0 until send.length()) pipe.write(unhex(send.getString(i)))
        val events = step.getJSONArray("events")
        for (i in 0 until events.length()) act(events.getJSONObject(i))
        // The owner is done with the last thing, and the device has a new one.
        if (events.length() == 0 && send.length() > 0) state = state.copy(phase = Phase.WORKING)
        if (events.length() > 0 || send.length() > 0) changed()
    }

    private var begun = false

    @Volatile
    private var askedAt = 0L

    private fun act(e: JSONObject) {
        val s = state
        state = when (e.getString("type")) {
            "connected" -> s.copy(phase = Phase.WORKING, device = e)
            "waiting" -> s.copy(phase = Phase.WORKING)
            "look" -> s.copy(phase = Phase.LOOK, look = e.getString("what"), pages = if (e.isNull("pages")) null else e.getInt("pages"))
            "passphrase" -> s.copy(phase = Phase.PASSPHRASE)
            "compare" -> s.copy(phase = Phase.COMPARE, address = e.getString("address_grouped"), grouped = e.getBoolean("device_groups"))
            "ask" -> s.copy(phase = Phase.ASK).also { askedAt = System.nanoTime() }
            "stopping" -> s.copy(phase = Phase.STOPPING, stopping = e.getString("message"))
            "enrolled" -> s.copy(phase = Phase.ENROLLED, address = null, enrolled = e)
            "signed" -> s.copy(phase = Phase.SIGNED, signed = e.getString("tx"))
            "ended" -> s.copy(phase = Phase.ENDED, address = null, end = e)
            // Nothing this app starts leads to another event.
            else -> s.also { cancel() }
        }
    }

    private fun broken(e: Throwable): JSONObject {
        // Only Rust knows whether a signature may exist. If it cannot say, assume so.
        val may = runCatching {
            JSONObject(Native.trezorDisconnected(handle)).getJSONArray("events").getJSONObject(0).getBoolean("signature_may_exist")
        }.getOrDefault(true)
        return JSONObject().put("reason", "failed").put("signature_may_exist", may)
            .put("message", "Aegis could not go on with the Trezor (${e.javaClass.simpleName}).")
    }

    // ------------------------------------------------------------ The owner

    /** The address of COMPARE is on this phone's screen: show it on the Trezor. */
    fun addressOnScreen() = ask(Native::trezorAddressOnScreen)

    /** The owner's own comparison, after ASK. A Yes that comes at once is dropped. */
    fun screensMatched(yes: Boolean) {
        if (yes && System.nanoTime() - askedAt < settle * 1_000_000) return
        ask { Native.trezorScreensMatched(it, yes) }
    }

    fun cancel() = ask(Native::trezorCancel)

    private fun ask(call: (Long) -> String) {
        asked.add(call)
    }

    /** The cable was pulled. */
    fun unplugged() {
        gone = true
    }

    /** Run [op] on the finished session's handle, to store the account. Null
     * if there is none to store, as after an earlier save. */
    fun <T> save(op: (Long) -> T): T? = synchronized(lock) {
        if (state.phase == Phase.ENROLLED && !closed) op(handle) else null
    }

    /** Done with the session. One that still runs is cancelled first. */
    fun close() {
        synchronized(lock) {
            if (closed) return
            closed = true
            if (working) cancel() else free()
        }
    }

    private fun free() {
        Native.trezorFree(handle)
        handle = 0L
    }

    private companion object {
        /** How long one read waits before the owner's taps and the clocks get their turn. */
        const val TICK = 100L
    }
}
