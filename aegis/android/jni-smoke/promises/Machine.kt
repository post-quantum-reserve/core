package promises

import android.content.Context
import android.content.ContextWrapper
import org.continuon.aegis.Aegis
import org.continuon.aegis.ChainSync
import org.continuon.aegis.Endpoint
import org.continuon.aegis.Native
import org.continuon.aegis.Server
import org.json.JSONObject
import java.io.File
import java.math.BigInteger
import java.nio.file.Files
import java.util.concurrent.Executor
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.random.Random

/** The app's process. Files, keys and clocks outlive it. */
object Phone {
    lateinit var dir: File
        private set

    fun new() {
        stop()
        if (::dir.isInitialized) dir.deleteRecursively()
        dir = Files.createTempDirectory("aegis-promises").toFile()
        Disk.forget()
        Keys.keys.clear(); Keys.certs.clear()
        Clock.skew = 0
        Clock.booted = Clock.real - 1000
        lost = 0
        Aegis.uptime = { Clock.real - Clock.booted }
        start()
    }

    private fun field(c: Any, name: String) = c.javaClass.getDeclaredField(name).apply { isAccessible = true }

    fun stop() {
        // A sync that was still running dies too: its next step on the storage throws, as [Disk] is still dead.
        if (Disk.dead) runCatching { (field(ChainSync, "worker").get(ChainSync) as java.util.concurrent.ExecutorService).submit {}.get() }
        val h = field(Aegis, "handle")
        if (h.getLong(Aegis) != 0L) Native.appFree(h.getLong(Aegis))
        h.setLong(Aegis, 0L)
        field(Aegis, "unsaved").set(Aegis, null)
        field(ChainSync, "busy").setBoolean(ChainSync, false)
    }

    /** What the app does when a screen or a reminder starts it. */
    fun start(): Boolean = Aegis.init(object : ContextWrapper(null) {
        override fun getFilesDir(): File = dir
        override fun getApplicationContext(): Context = this
    })

    /** After a power cut the phone starts again, and with it the clock that counts from there. */
    fun restart(lost: Int = 0) {
        if (Disk.powerCut || lost > 0) reboot()
        stop(); Disk.revive(lost); start()
    }

    /** At most this much time is missing from the app's count: what was counted
     * since its last save. Every wait may end that much later (promise 2). */
    var lost = 0L
        private set

    /** The phone itself starts again, so [Clock.booted] does. The app's process must follow. */
    fun reboot() { lost += Clock.real - Clock.booted; Clock.booted = Clock.real }
}

/** One thing that happens. The same [seed] in the same state does the same. */
data class Step(val what: What, val seed: Int)

enum class What(val weight: Int) {
    WAIT(14), SYNC(8), LIE(6), PAY(14), BUILD(8), RELEASE(10), SHOW(4), SIGN(18), CANCEL(3), ADD_PAYEE(6), REMOVE_PAYEE(2), RULE(5),
    RECEIVE(4), INCOME(3), REST(5), BYPASS(2), CLOCK(5), RESTART(3), OLD_FILES(2), BACKUP(1), BACKDATE(2),
}

/**
 * One history of a phone, its owner, their computer and signer, a server and
 * the world, checked against the promises after every step.
 *
 * [open] are the breaks nobody has fixed yet. A history stays out of their way,
 * so that whatever it finds is new. Breaks.kt shows each one by itself.
 */
class Machine(private val open: Set<Break>, private val log: (String) -> Unit = {}) {
    val w = World()
    var model = Model()
    private val here = Executor { it.run() }

    /** The secret numbers in signatures that the phone has passed. */
    private val nonces = mutableListOf<BigInteger>()
    /** The addresses whose keys those signatures show, and those of signatures that it may have saved before it died. */
    private val signed = mutableSetOf<String>()
    private val perhaps = mutableSetOf<String>()
    /** Receive addresses the phone has shown. */
    private val shown = mutableSetOf<String>()
    /** Real time of the last sync, and whether that server told the truth. */
    private var synced = Long.MIN_VALUE
    private var truthful = false
    private var withheld = false
    private var ahead = false
    /**
     * The clock was set back while a server hid the newest blocks (#631). A date
     * from then on may be wrong, but no wait may end early by it: [handed] and
     * [Model.early] go by the real time.
     */
    private var tricked = false
    /** What an honest server's blocks had paid at that sync. */
    private var used = emptySet<String>()
    private val oldFiles = mutableListOf<ByteArray>()
    /** Every payment ever confirmed, also the cancelled ones. */
    private val ever = linkedSetOf<String>()
    /** The states the phone may be in if its process dies now. */
    private var possible = listOf(model)
    /** How often each thing happened, so that a run can show that it did. */
    val seen = sortedMapOf<String, Int>()
    fun saw(what: String) { seen.merge(what, 1, Int::plus) }

    init {
        World.current = w
        Clock.real = 1_800_000_000
        w.pass(0)
        repeat(8) { w.pay(Account.at(0, it % 5).script, 300_000L + 250_000L * it) }
        // Change from before the phone was set up.
        repeat(3) { w.pay(Account.at(1, it).script, 200_000) }
        w.pass(8 * World.EVERY)
        Phone.new()
        val r = Aegis.config(Aegis.signer()) { h, s -> Native.appEnroll(h, s, Account.DESCRIPTOR, "regtest", Aegis.now()) }
        check(r.getString("result") == "ok") { "enroll: $r" }
        Aegis.setServer(Aegis.signer(), Server(Endpoint("127.0.0.1", World.port, false), "regtest"))
        model = Model(rules = Model.rules(Aegis.view()).mapValues { Rule(it.value) })
        possible = listOf(model)
        check(sync()) { "the first sync: ${ChainSync.lastError}" }
    }

    // ------------------------------------------------------------ Doing one thing and comparing

    /** Something fails or dies while [f] runs, now and then. */
    private fun shaky(r: Random, faults: Boolean = true, f: () -> Unit) {
        if (faults && r.nextInt(100) < 25) Disk.arm(Fault.entries.random(r), if (r.nextBoolean()) r.nextInt(12) else r.nextInt(40))
        try {
            f()
            if (Disk.dead) throw Killed()
        } catch (_: Killed) {
            val lost = if (Disk.powerCut) r.nextInt(Disk.pendingNames + 1) else 0
            log("  the process died" + if (lost > 0) ", and $lost file changes with it" else "")
            saw("died")
            Phone.restart(lost)
            if (chainFile()?.contentEquals(chainWas ?: ByteArray(0)) == false) noted()
            agree(possible, "after a restart")
        } finally {
            Disk.calm()
            // What the app holds in memory and what a new process reads are the same.
            if (failed && r.nextBoolean()) { Phone.restart(); agree(listOf(model), "after a failed save and a restart") }
            failed = false
        }
    }

    private var failed = false
    /** Storage works again. Whether it had failed. */
    private fun calm(): Boolean {
        val hurt = Disk.fired
        if (hurt) { failed = true; saw("a failed save") }
        Disk.calm()
        return hurt
    }

    /** The app's view is one of [states], and that is the state from here on. */
    fun agree(states: List<Model>, whenever: String) {
        val v = Aegis.view()
        must(7, v.optString("result") != "error") { "$whenever the app no longer opens its records: ${v.optString("error")}" }
        if (!tricked) dates(v)?.let { throw Broken(2, "$whenever $it") }
        if (states.all { it.early(v) != null }) throw Broken(2, "$whenever ${states[0].early(v)}")
        val why = states.map { it.differs(w, v) ?: "" }
        val at = why.indexOf("")
        must(7, at >= 0) { "$whenever " + why.distinct().joinToString(", and ") }
        model = states[at].settled(v)
        possible = listOf(model)
    }
    /** Promise 2: no record is dated much before or after the owner asked for it, or its wait would be too short or never end. */
    private fun dates(v: JSONObject): String? {
        fun off(what: String, at: Long, real: Long?, late: Long = 0) = if (real != null && at !in real - EARLY..real + EARLY + late) "$what is dated ${(at - real) / 360 / 10.0} h off" else null
        for (p in v.getJSONArray("payees").objects()) for (a in p.getJSONArray("addresses").objects()) {
            off("the payee ${p.getString("name")}", a.getLong("added_at"), possible.firstNotNullOfOrNull { it.payees[p.getString("name")]?.since?.get(a.getString("script")) })?.let { return it }
        }
        for (p in v.getJSONArray("approvals").objects()) {
            off("the payment ${p.getString("txid")}", p.getLong("confirmed_at"), possible.firstNotNullOfOrNull { it.payments[p.getString("txid")]?.confirmed })?.let { return it }
        }
        for (x in v.getJSONArray("pending").objects()) {
            val asked = possible.flatMap { m -> m.rules.values + m.payees.values.flatMap { it.caps.values + it.cooling } }.filter { it.next != null }.map { it.asked + DAY }
            // The time left is the phone's own count, and a wrong clock shows its end in its own terms.
            val late = if (Clock.skew == 0L) Phone.lost else Long.MAX_VALUE / 2
            if (asked.none { off("", x.getLong("at"), it, late) == null }) return "a looser rule takes effect at the wrong time: $x"
        }
        return null
    }

    /**
     * Call the app. [after] is the state if it does what was asked. A success
     * must have happened, a refusal must have changed nothing, and with a
     * failing disk it can be either, but not anything else.
     */
    private fun ask(what: String, after: Model, call: () -> JSONObject, ok: (JSONObject) -> Boolean = { it.optString("result") == "ok" }): JSONObject {
        possible = listOf(model, after)
        val r = call()
        if (Disk.dead) throw Killed()
        val hurt = calm()
        log("  $what: " + (r.optString("result") + " " + r.optString("decision") + " " + r.optString("error") + " " + (r.optJSONArray("findings") ?: "")).take(200) + if (hurt) " (a save failed)" else "")
        agree(if (ok(r)) listOf(after) else if (hurt) listOf(model, after) else listOf(model), "after $what")
        saw(what + if (ok(r)) "" else " refused")
        return r
    }

    /** As the app's screens do: without the key there is no unlock prompt, and nothing happens. */
    private fun unlocked(op: (java.security.Signature) -> JSONObject): JSONObject {
        val key = try { Aegis.signer() } catch (e: Exception) { return JSONObject().put("result", "error").put("error", e.message) }
        return op(key)
    }

    // ------------------------------------------------------------ Steps

    fun run(s: Step) {
        val r = Random(s.seed)
        hurried = r.nextInt(6) == 0
        chainWas = chainFile()
        log("${s.what} at ${(Clock.real - 1_800_000_000) / 360 / 10.0} h")
        when (s.what) {
            What.WAIT -> {
                w.pass(listOf(300L, HOUR, 6 * HOUR, 23 * HOUR, 26 * HOUR, 26 * HOUR, 3 * DAY).random(r) + r.nextLong(HOUR))
                // The hourly alarm, unless Android held it back.
                if (r.nextBoolean()) shaky(r) { count() }
                // Trouble does not last, or little else would happen.
                if (r.nextBoolean()) Clock.skew = 0
                if (r.nextBoolean()) w.lies = Lies()
            }
            What.REST -> { Clock.skew = 0; w.lies = Lies(); w.pass(27 * HOUR) }
            What.SYNC -> shaky(r) { w.lies = Lies(); sync(r.nextInt(6) == 0) }
            What.LIE -> shaky(r) { w.lies = lie(r); sync(r.nextInt(6) == 0) }
            What.PAY -> shaky(r) { pay(r) }
            What.BUILD -> shaky(r) { build(r) }
            What.RELEASE -> shaky(r) { release(r) }
            What.SHOW -> shaky(r) { show(r) }
            What.SIGN -> sign(r)
            What.CANCEL -> shaky(r) { cancel(r) }
            What.ADD_PAYEE -> shaky(r) { addPayee(r) }
            What.REMOVE_PAYEE -> shaky(r) { removePayee(r) }
            What.RULE -> shaky(r) { rule(r) }
            What.RECEIVE -> shaky(r) { receive() }
            What.INCOME -> w.pay((if (shown.isEmpty()) Account.at(0, r.nextInt(8)).script else unhex(shown.random(r))), 50_000L + r.nextLong(900_000))
            What.BYPASS -> bypass(r)
            What.CLOCK -> clock(r)
            What.RESTART -> { if (r.nextInt(3) == 0) { if (r.nextBoolean()) count(); Phone.reboot() }; Phone.restart(); agree(listOf(model), "after a restart") }
            What.OLD_FILES -> oldFiles(r)
            What.BACKUP -> shaky(r) { backup(r) }
            What.BACKDATE -> if (Break.CLOCK_BACK !in open) backdate(r)
        }
        agree(listOf(model), "after ${s.what}")
        File(Phone.dir, "aegis.sealed").takeIf { it.exists() }?.readBytes()?.let { b -> if (oldFiles.lastOrNull()?.contentEquals(b) != true) oldFiles += b }
    }

    /** What the hourly alarm does (Reminders.kt). */
    fun count() = ask("save the count", model, { Aegis.saveTimer() })

    /** The stored chain data when the last step began. */
    private var chainWas: ByteArray? = null
    private fun chainFile() = File(Phone.dir, "chain.sealed").takeIf { it.exists() }?.readBytes()

    /** The app's ChainSync, waited for. Without [look], the state after it is not compared. */
    fun sync(startOver: Boolean = false, look: Boolean = true): Boolean {
        val before = Aegis.chainJson()
        val q = LinkedBlockingQueue<ChainSync.Result>()
        ChainSync.start(-1, here, startOver) { q.put(it) }
        var r: ChainSync.Result? = null
        while (r == null) {
            r = q.poll(20, TimeUnit.MILLISECONDS)
            if (Disk.dead) throw Killed()
        }
        log("  sync ${if (w.lies.honest) "" else "with a lying server "}: ${r.message.take(150)}")
        saw(if (r.ok) (if (w.lies.honest) "sync" else "sync with lies") else "sync refused")
        val hurt = calm()
        // Also when only a step after storing the new data failed.
        if (r.ok || (Aegis.chainUptime() == 0L && Aegis.chainJson() != before)) noted()
        if (look) agree(listOf(model), "after a sync")
        return r.ok && !hurt
    }

    private fun noted() {
        ahead = Clock.skew > 0
        if (Clock.skew < 0 && w.lies.withheld > 0) tricked = true
        synced = Clock.real; truthful = w.lies.honest; withheld = w.lies.withheld > 0
        used = w.txs.values.filter { it.second != null }.flatMap { it.first.outs }.map { it.hex }.toSet()
    }

    /** Now and then the screens' own check is left out: the promises must not depend on it. */
    private var hurried = false

    /** As the screens do before they act (MainActivity.synced). */
    private fun fresh(maxAge: Long, must: Boolean): Boolean = hurried ||
        (if (must) Aegis.chainUptime() else Aegis.chainAge()) <= maxAge || sync() || !must

    private fun lie(r: Random): Lies {
        val mine = w.txs.values.map { it.first }.filter { t -> t.outs.any { Account.find(it.hex) != null } }
        val pick = mine.random(r)
        return when (r.nextInt(7)) {
            0 -> if (Break.CLOCK_BACK in open && Clock.skew < 0) Lies() else Lies(withheld = r.nextInt(1, 200))
            1 -> Lies(hidden = mine.filter { r.nextBoolean() }.map { it.txid }.toSet())
            // Payments out of nowhere to many of the owner's addresses.
            2 -> (0 until 40).map { Account.at(it % 2, r.nextInt(40)) }.distinct().let { to ->
                Lies(invented = listOf(Tx(to.indices.map { In(Coin("99".repeat(32), it), witness = listOf(byteArrayOf(0x30), to[it].pub)) }, to.map { Out(546, it.script) })))
            }
            // A payment that takes the owner's coins.
            3 -> w.coins().random(r).let { (c, o, own) ->
                Lies(invented = listOf(Tx(listOf(In(c, witness = listOf(ByteArray(71) { 0x30 }, own.pub))), listOf(Out(o.sats - 300, attacker(r))))))
            }
            4 -> Lies(altered = mapOf(pick.txid to pick.with(pick.ins.map { listOf(ByteArray(r.nextInt(1, 72)) { 0x30 }, ByteArray(33) { 2 }) })))
            5 -> Lies(moved = pick.txid)
            else -> if (r.nextBoolean()) Lies(hangUp = r.nextInt(2, 60)) else Lies(nonsense = r.nextInt(2, 60))
        }
    }

    /** Someone sets the phone's clock back to its last sync, and their server ends its chain there. */
    private fun backdate(r: Random) {
        w.pass(27 * HOUR + r.nextLong(20 * HOUR))
        val back = Clock.real - synced - r.nextLong(HOUR)
        if (back < DAY || back > 300 * DAY) return
        Clock.skew = -back
        w.lies = Lies(withheld = (back / World.EVERY).toInt() - 1)
        sync()
        when (r.nextInt(3)) { 0 -> addPayee(r); 1 -> rule(r); else -> pay(r) }
        Clock.skew = 0
        w.lies = Lies()
        sync()
        pay(r)
    }

    private fun attacker(r: Random) = byteArrayOf(0, 20) + r.nextBytes(20)

    // ------------------------------------------------------------ Payees and rules

    private fun scriptOf(n: Int): ByteArray = when (n % 3) {
        0 -> byteArrayOf(0, 20) + sha256(byteArrayOf(n.toByte())).copyOf(20)
        1 -> byteArrayOf(0, 32) + sha256(byteArrayOf(n.toByte()))
        else -> byteArrayOf(0x51, 32) + Curve.pub(BigInteger.valueOf(n + 7L)).copyOfRange(1, 33)
    }
    private val nameOf = HashMap<Int, String>()

    private fun addPayee(r: Random) {
        val n = r.nextInt(9)
        val own = r.nextInt(8) == 0
        val name = nameOf[n].takeIf { Break.F16 in open } ?: listOf("Alice", "Bob", "Carol", "Dave").random(r)
        val script = if (own) Account.at(r.nextInt(2), r.nextInt(Account.REACH)).script else scriptOf(n)
        if (!fresh(600, true)) return
        val hours = model.payees[name]?.let { -it.cooling.value / HOUR } ?: listOf(24L, 24L, 30L, 72L).random(r)
        add(name, Address.of(script), script, hours, own)
        if (!own && model.payees[name]?.since?.containsKey(hex(script)) == true) nameOf[n] = name
    }

    fun add(name: String, typed: String, script: ByteArray, hours: Long = 24, own: Boolean = false): JSONObject {
        val h = hex(script)
        val old = model.payees[name]
        val next = Payee(old?.cooling ?: Rule(-hours * HOUR), old?.caps ?: Model.PAYEE.associateWith { Rule(Long.MAX_VALUE) }, (old?.since ?: emptyMap()) + (h to Clock.real))
        val r = ask("add payee", model.copy(payees = model.payees + (name to next)), { unlocked { Aegis.addPayee(it, name, typed, "typed", hours * HOUR) } })
        if (r.optString("result") == "ok") must(1, !own) { "the owner's own address was saved as the payee $name" }
        return r
    }

    private fun removePayee(r: Random) {
        remove(model.payees.keys.filter { n -> Break.REMOVED !in open || model.payments.none { (id, p) -> p.at == At.HELD && n in p.names && w.txs[id] != null } }.randomOrNull(r) ?: return)
    }

    fun remove(name: String) {
        // Held payments to the payee are cancelled with it (specification §4.2). One on chain is paid, and counts on.
        val left = model.payments.filter { (id, p) -> p.at != At.HELD || name !in p.names || w.confirmations(id) > 0 }
            .mapValues { (_, p) -> if (p.at == At.HELD && name in p.names) p.copy(at = At.SETTLED) else p }
        ask("remove payee", model.copy(payees = model.payees - name, payments = left), { unlocked { Aegis.config(it) { h, s -> Native.appRemovePayee(h, s, name, Aegis.now()) } } })
    }

    private fun rule(r: Random) {
        // A limit that a waiting payment no longer meets.
        val held = model.payments.values.filter { it.at == At.HELD && it.debit > 20_000 }.randomOrNull(r)
        if (held != null && r.nextInt(3) == 0) {
            // A limit that it is over already, or another one.
            val had = held.over.keys.filter { ' ' !in it || it.substringBefore(' ') in model.payees }.randomOrNull(r)
            if (had != null) rule(JSONObject().put("value", held.over.getValue(had) / 2).also { if (' ' !in had) it.put("kind", had) else it.put("payee", had.substringBefore(' ')).put("kind", "payee_" + had.substringAfter(' ')) })
            else rule(JSONObject().put("kind", listOf("payment_cap", "day_cap", "month_cap").random(r)).put("value", held.debit - 1))
            if (r.nextBoolean()) { w.pass(26 * HOUR); release(held.tx.txid) }
            return
        }
        val payee = model.payees.keys.randomOrNull(r)
        val o = JSONObject()
        val amounts = listOf(20_000L, 60_000L, 150_000L, 400_000L, 1_000_000L, 2_500_000L, 9_000_000L)
        if (payee != null && r.nextBoolean()) {
            val k = (Model.PAYEE + "cooling_off").random(r)
            o.put("payee", payee)
            if (k == "cooling_off") o.put("kind", k).put("value", listOf(24L, 30L, 72L).random(r) * HOUR)
            else o.put("kind", "payee_$k").put("value", if (r.nextInt(4) == 0) JSONObject.NULL else amounts.random(r))
        } else when (val k = (Model.WALLET + "window").random(r)) {
            "window" -> o.put("kind", k).put("chain", listOf("external", "internal").random(r)).put("value", listOf(20, 25, 40, 60).random(r))
            "fee_rate_cap" -> o.put("kind", k).put("value", listOf(10, 50, 100).random(r))
            "fee_cap" -> o.put("kind", k).put("value", listOf(5_000, 20_000, 80_000).random(r))
            else -> o.put("kind", k).put("value", amounts.random(r))
        }
        rule(o)
    }

    fun rule(o: JSONObject): JSONObject? {
        if (Aegis.loosens(o) && !fresh(Aegis.DATED, true)) return null
        val v = Aegis.view()
        if (v.optString("result") == "error") return null
        val kind = o.getString("kind")
        val x = if (o.isNull("value")) Long.MAX_VALUE else o.getLong("value")
        // The other rules keep what they are now; only this one is asked for.
        val after = if (o.has("payee")) {
            val name = o.getString("payee")
            val p = model.payees.getValue(name)
            val now = v.getJSONArray("payees").objects().first { it.getString("name") == name }
            val next = if (kind == "cooling_off") p.copy(cooling = p.cooling.ask(-x, -now.getLong("cooling_off")))
            else kind.removePrefix("payee_").let { k -> p.copy(caps = p.caps + (k to p.caps.getValue(k).ask(x, Model.payeeRules(now).getValue(k)))) }
            model.copy(payees = model.payees + (name to next))
        } else {
            val k = if (kind == "window") "window ${o.getString("chain")}" else kind
            model.copy(rules = model.rules + (k to model.rules.getValue(k).ask(x, Model.rules(v).getValue(k))))
        }
        return ask("change a rule", after, { unlocked { Aegis.setRule(it, o) } })
    }

    // ------------------------------------------------------------ Paying

    private enum class Trick {
        NONE, LOCK, STRANGER, FAR_CHANGE, USED_CHANGE, RECEIVE_CHANGE, BIG_FEE, TIME_LOCK, WAIT_LOCK, CLAIM, WRONG_AMOUNT, NO_AMOUNT, INSTEAD, TWO_PAYEES, SELF,
    }

    /** What the owner's computer makes, honest or not. */
    private fun proposal(r: Random, trick: Trick, script: ByteArray, sats: Long): Pair<Tx, Psbt>? {
        val coins = w.coins().shuffled(r)
        val taken = mutableListOf<Triple<Coin, Out, Account.Own>>()
        while (taken.sumOf { it.second.sats } < sats + 120_000) taken += coins.getOrNull(taken.size) ?: return null
        val change = when (trick) {
            Trick.FAR_CHANGE -> Account.at(1, r.nextInt(70, Account.REACH))
            Trick.USED_CHANGE -> Account.at(1, r.nextInt(maxOf(1, w.highest(1) + 1)))
            Trick.RECEIVE_CHANGE -> Account.at(0, w.highest(0) + 1)
            else -> Account.at(1, (0 until Account.REACH).first { !w.paid(Account.at(1, it).hex) })
        }
        val outs = mutableListOf(Out(sats, if (trick == Trick.INSTEAD) attacker(r) else script))
        if (trick == Trick.STRANGER || trick == Trick.CLAIM) outs += Out(9_000, attacker(r))
        if (trick == Trick.TWO_PAYEES) model.payees.values.flatMap { it.since.keys }.firstOrNull { it != hex(script) }?.let { outs += Out(12_000, unhex(it)) }
        val sequence = when (trick) { Trick.WAIT_LOCK -> 0x00400001L; else -> 0xfffffffdL }
        val lock = when (trick) { Trick.LOCK -> w.height.toLong(); Trick.TIME_LOCK -> 1_800_000_000L; else -> 0L }
        fun tx(fee: Long) = Tx(taken.map { In(it.first, sequence) }, (outs + Out(taken.sumOf { it.second.sats } - outs.sumOf { it.sats } - fee, change.script)).shuffled(Random(sats)), lock)
        val t = tx(tx(0).vsize * (if (trick == Trick.BIG_FEE) 101L else r.nextLong(1, 9)))
        val key = { o: Account.Own -> hex(o.pub) }
        val inputs = taken.map { (c, o, own) ->
            linkedMapOf<String, ByteArray>().apply {
                val amount = if (trick == Trick.WRONG_AMOUNT) Out(o.sats - 100_000, o.script) else o
                if (trick != Trick.NO_AMOUNT) put("00", w.txs.getValue(c.txid).first.full)
                put("01", amount.bytes)
                put("06" + key(own), Psbt.origin(own))
            }
        }
        val outputs = t.outs.map { o ->
            val own = Account.find(o.hex) ?: change.takeIf { trick == Trick.CLAIM && o.sats == 9_000L }
            if (own == null) emptyMap() else mapOf("02" + key(own) to Psbt.origin(own))
        }
        return t to Psbt(listOf(mapOf("00" to t.stripped)) + inputs + outputs)
    }

    private fun pay(r: Random) {
        val trick = if (r.nextInt(3) > 0) Trick.NONE else Trick.entries.random(r)
        val name = model.payees.keys.randomOrNull(r)
        val script = if (trick == Trick.SELF) Account.at(0, w.highest(0) + 1 + r.nextInt(6)).script else unhex(model.payees[name ?: return]!!.since.keys.random(r))
        val sats = listOf(15_000L, 40_000L, 90_000L, 180_000L, 700_000L, 1_400_000L).random(r)
        val (t, psbt) = proposal(r, trick, script, sats) ?: return
        // Sometimes the owner enters what they meant, and sometimes the computer made something else.
        val wrong = trick != Trick.SELF && r.nextInt(12) == 0
        val intended = if (trick == Trick.SELF || (r.nextInt(3) > 0 && !wrong)) "" else JSONObject().put("payee", name).put("sats", sats + if (wrong) 1 else 0).toString()
        log("  the computer proposes $trick")
        saw("proposal $trick")
        confirm(t, psbt.bytes, intended, false, if (wrong) "another amount than the owner entered" else null)
    }

    /** An honest computer's payment, confirmed. */
    fun pay(script: ByteArray, sats: Long): JSONObject? {
        val (t, psbt) = proposal(Random(1), Trick.NONE, script, sats)!!
        return confirm(t, psbt.bytes, "", false)
    }

    private fun build(r: Random) {
        val name = model.payees.keys.randomOrNull(r) ?: return
        val script = model.payees.getValue(name).since.keys.random(r)
        build(name, script, listOf(15_000L, 40_000L, 300_000L, 1_200_000L).random(r), listOf("1", "3.5", "12").random(r), r.nextBoolean())
    }

    fun payment(name: String, script: String, sats: Long, rate: String = "1", again: Boolean = true): JSONObject =
        JSONObject().put("payee", name).put("script", script).put("sats", sats).put("fee_rate", rate).put("use_committed", again).put("again", again)

    fun build(name: String, script: String, sats: Long, rate: String = "1", again: Boolean = true): JSONObject? {
        fresh(600, false)
        val r = Aegis.build(payment(name, script, sats, rate, again))
        log("  build: ${r.toString().take(160)}")
        saw(if (r.optString("result") == "ok") "build" else "build refused")
        if (r.optString("result") != "ok") return r
        val psbt = unhex(r.getString("psbt"))
        return confirm(Psbt.parse(psbt).tx, psbt, r.getJSONObject("intended").toString(), true)
    }

    /** What [t] takes from the wallet, by the coins' real amounts, and what it pays to whom. */
    private fun debit(t: Tx) = t.ins.sumOf { w.onceOutput(it.coin)!!.sats } - t.outs.filter { Account.find(it.hex) != null }.sumOf { it.sats }
    private fun fee(t: Tx) = t.ins.sumOf { w.onceOutput(it.coin)!!.sats } - t.outs.sumOf { it.sats }
    private fun paid(t: Tx) = t.outs.filter { Account.find(it.hex) == null }.groupBy { it.hex }.mapValues { (_, l) -> l.sumOf { it.sats } }

    /** The limits that [t] would go over now, each with its tighter value. */
    private fun over(m: Model, t: Tx): Map<String, Long> {
        val paid = paid(t)
        if (paid.isEmpty()) return emptyMap() // to yourself (promise 3, first limit)
        val d = debit(t)
        val out = mutableMapOf<String, Long>()
        fun look(name: String, r: Rule, sum: Long) { if (sum > r.loosest) out[name] = r.value }
        look("payment_cap", m.rules.getValue("payment_cap"), d)
        look("day_cap", m.rules.getValue("day_cap"), d + m.counted(w, DAY))
        look("month_cap", m.rules.getValue("month_cap"), d + m.counted(w, 30 * DAY))
        for ((name, p) in m.payees) {
            val sum = paid.filterKeys { it in p.since }.values.sum()
            if (sum == 0L) continue
            look("$name cap", p.caps.getValue("cap"), sum)
            look("$name day_cap", p.caps.getValue("day_cap"), sum + m.counted(w, DAY, p.since.keys))
            look("$name month_cap", p.caps.getValue("month_cap"), sum + m.counted(w, 30 * DAY, p.since.keys))
        }
        return out
    }
    private fun limit(k: String): Rule = model.rules[k] ?: k.split(' ').let { (name, cap) -> model.payees.getValue(name).caps.getValue(cap) }

    /** The owner reads the summary and presses Confirm. */
    fun confirm(t: Tx, psbt: ByteArray, intended: String, built: Boolean, wrong: String? = null): JSONObject? {
        val s = Aegis.check(psbt, intended)
        val decision = s.getString("decision")
        log("  summary: $decision ${s.optJSONArray("findings") ?: ""}".take(300))
        saw("summary $decision")
        if (decision != "MATCH" && decision != "WAIT") {
            if (s.optBoolean("tampering")) runCatching { Aegis.keep("tampering", JSONObject().put("why", "tampering").put("psbt", hex(psbt)).put("summary", s)) }.onFailure { if (it is Killed) throw it }
            return s
        }
        must(1, wrong == null) { "the summary accepts $wrong" }
        reads(s, t)
        shape(t)
        if (!fresh(Aegis.DATED, true)) return null
        val old = model.payments[t.txid]
        val over = over(model.copy(payments = model.payments - t.txid), t)
        val now = Payment(t, if (decision == "MATCH") At.RELEASED else At.HELD, Clock.real, if (over.isNotEmpty()) Clock.real + DAY else 0, over,
            model.rules.getValue("payment_cap").loosest, if (paid(t).isEmpty()) 0 else debit(t), paid(t), built, model.payees.filterValues { p -> paid(t).keys.any { it in p.since } }.keys)
        val after = if (old != null && old.at != At.SETTLED) model else model.copy(payments = model.payments + (t.txid to now))
        if (decision == "WAIT") waitShown(s.opt("release_time"), t, over)
        ever += t.txid
        val r = ask("confirm", after, { Aegis.confirm(psbt, intended, decision) }) { it.optString("result") in listOf("show", "held") }
        if (old == null && r.optString("result") == "held") waitShown(r.get("release_at"), t, over)
        if (r.optString("result") == "show") handed(t.txid, unhex(r.getString("relay_psbt")))
        return r
    }

    /** Promise 6: the time [shown] is when [t] may be released if the owner confirms it now, and null if that is at once. */
    private fun waitShown(shown: Any?, t: Tx, over: Map<String, Long>) {
        if (Clock.skew != 0L) return // counted from the phone's clock, and Confirm refuses a wrong one
        val ends = model.payees.values.filter { p -> paid(t).keys.any { it in p.since } }.map { p ->
            p.since.filterKeys { it in paid(t) }.values.max().let { it - p.cooling.loosest to it - p.cooling.value + Phone.lost } }
        val early = maxOf(ends.maxOfOrNull { it.first } ?: 0, if (over.isEmpty()) 0 else Clock.real + DAY) - EARLY
        val late = maxOf(ends.maxOfOrNull { it.second } ?: 0, Clock.real + DAY) + EARLY
        if (shown == null || shown == JSONObject.NULL) must(6, early <= Clock.real) { "the summary names no wait, and ${(early - Clock.real) / HOUR} h are left" }
        else must(6, (shown as Number).toLong() in early..late) { "the release time shown is ${((shown as Number).toLong() - early - EARLY) / HOUR} h off" }
    }

    /** Promise 6: the summary [s] says what [t] does. */
    private fun reads(s: JSONObject, t: Tx) {
        val outs = s.getJSONArray("outputs").objects()
        must(6, outs.size == t.outs.size && s.getString("txid") == t.txid) { "the summary is about another transaction" }
        for ((o, real) in outs.zip(t.outs)) {
            val own = Account.find(real.hex)
            val role = when { own?.chain == 1 -> "change"; own != null -> "self"; else -> "payee" }
            val name = model.payees.entries.firstOrNull { real.hex in it.value.since }?.key
            must(if (role == "payee" && name == null) 1 else 6, o.getString("role") == role && (own != null || o.getString("name") == name)) { "an output to ${name ?: own?.let { "own address ${it.chain}/${it.index}" } ?: "a stranger"} is shown as $o" }
            must(6, o.getLong("sats") == real.sats && o.getString("address") == Address.of(real.script)) { "${real.sats} sats to ${Address.of(real.script)} are shown as $o" }
        }
        must(6, s.getLong("fee") == fee(t) && s.getString("network") == "regtest") { "a fee of ${fee(t)} is shown as ${s.get("fee")}" }
        if (paid(t).isNotEmpty()) must(6, s.getLong("debit") == debit(t)) { "${debit(t)} sats leave the wallet, shown as ${s.get("debit")}" }
    }

    /** Promises 3 and 4: fee, change and time locks of [t], which no wait excuses. */
    private fun shape(t: Tx) {
        fun rule(k: String) = model.rules.getValue(k).loosest
        for ((i, x) in t.ins.withIndex()) {
            must(4, x.sequence >= 0x80000000L || (x.sequence and 0x00400000L == 0L && (x.sequence and 0xffff) <= w.confirmations(x.coin.txid))) { "input $i waits on a time lock" }
        }
        must(4, t.lock <= w.height) { "the payment is locked until ${t.lock}" }
        must(3, fee(t) <= minOf(rule("fee_cap"), rule("fee_rate_cap") * t.vsize)) { "a fee of ${fee(t)} for ${t.vsize} vB" }
        for (o in t.outs.mapNotNull { Account.find(it.hex) }) {
            must(4, o.chain == 1 || paid(t).isEmpty()) { "change goes to a receive address" }
            must(4, o.index <= w.highest(o.chain) + rule(if (o.chain == 1) "window internal" else "window external")) { "change goes to ${o.chain}/${o.index}, too far for other wallets" }
            must(4, !truthful || o.hex !in used) { "change goes to ${o.chain}/${o.index}, which was already used" }
        }
    }

    /** Promises 1 to 5 and 8, for the PSBT [relay] that the phone just gave the signer. */
    private fun handed(txid: String, relay: ByteArray) {
        saw("shown to the signer")
        val p = model.payments[txid] ?: throw Broken(7, "a payment the owner never confirmed goes to the signer")
        val given = Psbt.parse(relay)
        val t = p.tx
        must(5, given.maps[0].getValue("00").contentEquals(t.stripped)) { "the signer gets another transaction than the one confirmed" }
        for ((i, x) in t.ins.withIndex()) {
            val real = w.onceOutput(x.coin)
            must(5, real != null && given.maps[i + 1]["01"].contentEquals(real.bytes) && given.maps[i + 1]["00"]?.let { Tx.parse(it).txid == x.coin.txid } != false) { "the signer gets a wrong amount for input $i" }
        }
        // What the signer reads besides: the way to each key of the owner, and nothing else. A payee's output that claims one would be hidden as change.
        fun fields(m: Map<String, ByteArray>) = m.mapValues { hex(it.value) }
        must(5, given.maps[0].keys == setOf("00") && given.maps.size == 1 + t.ins.size + t.outs.size) { "the signer gets other fields than the transaction's" }
        for ((i, x) in t.ins.withIndex()) {
            val own = Account.find(w.onceOutput(x.coin)!!.hex)!!
            must(5, fields(given.maps[i + 1] - "00" - "01") == mapOf("06" + hex(own.pub) to hex(Psbt.origin(own)))) { "the signer gets ${given.maps[i + 1].keys} for input $i" }
        }
        for ((i, o) in t.outs.withIndex()) {
            val own = Account.find(o.hex)
            must(5, fields(given.maps[1 + t.ins.size + i]) == (if (own == null) emptyMap() else mapOf("02" + hex(own.pub) to hex(Psbt.origin(own))))) { "the signer reads output $i, to ${own?.let { "own address ${it.chain}/${it.index}" } ?: "a payee"}, as ${given.maps[1 + t.ins.size + i].keys}" }
        }
        shape(t)
        for ((k, _) in over(model.copy(payments = model.payments - txid), t)) {
            must(3, p.over[k].let { it != null && limit(k).loosest >= it }) { "a payment over the limit $k is shown, and its wait did not cover that limit (${p.over})" }
        }
        for ((script, sats) in p.paid) {
            val (name, payee) = model.payees.entries.firstOrNull { script in it.value.since }?.toPair() ?: throw Broken(1, "$sats sats go to an address that is not enrolled")
            val waited = Clock.real - payee.since.getValue(script)
            must(2, waited >= -payee.cooling.loosest) { "$name was added ${waited / 360 / 10.0} h ago and is paid" }
        }
        must(3, Clock.real >= p.waits) { "a payment over a limit is shown ${(Clock.real - p.confirmed) / 360 / 10.0} h after Confirm" }
        fun cap(k: String) = model.rules.getValue(k).loosest
        must(3, p.debit <= cap("payment_cap") || (p.waits > 0 && cap("payment_cap") >= p.cap)) { "the limit was lowered to ${cap("payment_cap")} while a payment of ${p.debit} waited" }
        must(8, Clock.real - synced <= DAY) { "the phone relies on a sync from ${(Clock.real - synced) / HOUR} h ago" }
    }

    private fun release(r: Random) {
        val held = model.payments.filterValues { it.at == At.HELD }.keys
        if (r.nextInt(8) == 0) {
            (ever - held).randomOrNull(r)?.let { id ->
                val x = ask("release", model, { Aegis.release(id, Aegis.generation()) }) { false }
                must(7, x.optString("result") != "show") { "a payment that is ${model.payments[id]?.at ?: "cancelled"} is released" }
            }
            // The records changed after the owner unlocked the phone.
            held.firstOrNull()?.let { id ->
                val x = ask("release", model, { Aegis.release(id, Aegis.generation() - 1) }) { false }
                must(7, x.optString("result") != "show") { "a payment is released with an unlock for an earlier state" }
            }
        }
        val one = held.randomOrNull(r) ?: return
        // An impatient owner, or someone in a hurry.
        if (r.nextInt(3) == 0) w.pass(r.nextLong(20 * HOUR))
        release(one)
    }

    fun release(txid: String): JSONObject? {
        if (!fresh(60, true)) return null
        val p = model.payments.getValue(txid)
        if (p.at != At.HELD) return null
        val r = ask("release", model.copy(payments = model.payments + (txid to p.copy(at = At.RELEASED))), { Aegis.release(txid, Aegis.generation()) }) { it.optString("result") == "show" }
        if (r.optString("result") == "show") handed(txid, unhex(r.getString("relay_psbt")))
        return r
    }

    private fun show(r: Random) {
        if (Break.F24 in open && Clock.skew < 0 || Break.AHEAD_OLD in open && ahead) return
        // Also one that still waits, is settled or was cancelled.
        if (r.nextInt(3) == 0) (ever - model.payments.filterValues { it.at == At.RELEASED }.keys).randomOrNull(r)?.let { id ->
            val was = model.payments[id]?.at
            val x = ask("show again", model, { Aegis.ledger { h, s -> Native.appRedisplay(h, s, id, Aegis.chainJson() ?: "", Aegis.now()) } }) { it.optString("result") == "show" }
            must(if (was == At.HELD) 2 else 7, x.optString("result") != "show") { "a payment that is ${was ?: "cancelled"} is shown to the signer" }
        }
        if (r.nextInt(4) == 0) { hurried = true; w.pass(r.nextLong(DAY + 1, 3 * DAY)) }
        show(model.payments.filterValues { it.at == At.RELEASED }.keys.randomOrNull(r) ?: return)
    }

    fun show(txid: String): JSONObject? {
        fresh(600, false)
        val chain = Aegis.chainJson() ?: return null
        val r = ask("show again", model, { Aegis.ledger { h, s -> Native.appRedisplay(h, s, txid, chain, Aegis.now()) } }) { it.optString("result") == "show" }
        if (r.optString("result") == "show") handed(txid, unhex(r.getString("relay_psbt")))
        return r
    }

    private fun sign(r: Random) {
        val txid = model.payments.filterValues { it.at == At.RELEASED }.keys.randomOrNull(r) ?: return
        val way = if (nonces.isNotEmpty() && r.nextInt(4) == 0) Signer.Way.SAME_NONCE else if (r.nextInt(3) > 0) Signer.Way.HONEST else Signer.Way.entries.random(r)
        // A save may fail here, or the process may die.
        val fault = when (r.nextInt(4)) { 0 -> Fault.KILL; 1 -> Fault.entries.random(r); else -> null }
        var tx: Tx? = null
        shaky(r, false) { tx = sign(txid, way, fault, r.nextInt(12)) }
        if (tx != null && r.nextInt(4) == 0) {
            Phone.restart()
            agree(listOf(model), "after a restart")
            val e = Aegis.exposure()
            val open = e.optJSONArray("addresses")?.objects()?.map { it.getString("script") }
            // It lists only addresses that still hold coins.
            if (truthful && open != null) tx!!.ins.filter { w.spentBy(it.coin) == null }.map { w.output(it.coin)!!.hex }.firstOrNull { it !in open }
                ?.let { throw Broken(5, "a payment was passed on, and after a restart its signature is not on record") }
        }
        // The wallet, or the phone for a payment it built, sends it.
        tx?.let { if (r.nextInt(3) > 0) { log("  sent: ${w.send(it)}"); saw("sent") } }
    }

    /** The signer's answer to the released payment [txid]; the transaction if the phone passes it on. */
    fun sign(txid: String, way: Signer.Way, fault: Fault? = null, after: Int = 0): Tx? {
        fresh(600, false)
        val t = model.payments.getValue(txid).tx
        if (model.payments.getValue(txid).at != At.RELEASED || t.ins.any { w.output(it.coin) == null }) return null
        val used = nonces.lastOrNull { it !in Signer.nonces(w, t) }
        if (way == Signer.Way.SAME_NONCE && used == null) return null
        val shell = Psbt(listOf(mapOf("00" to t.stripped)) + t.ins.map { mapOf("01" to w.output(it.coin)!!.bytes) } + t.outs.map { emptyMap() })
        if (way == Signer.Way.HONEST || way == Signer.Way.RAW || way == Signer.Way.SAME_NONCE) perhaps += t.ins.map { w.output(it.coin)!!.hex }
        val back = Signer.reply(w, shell, way, used)
        if (fault != null) Disk.arm(fault, after)
        val r = ask("check the signature ($way)", model, { Aegis.checkSigned(txid, back) }) { it.getString("decision") == "MATCH" }
        val out = if (r.getString("decision") == "MATCH" && !r.isNull("tx")) Tx.parse(unhex(r.getString("tx"))) else return null
        must(5, way == Signer.Way.HONEST || way == Signer.Way.RAW) { "a signed result with $way is passed on" }
        must(5, out.full.contentEquals(Signer.sign(w, t).full)) { "the phone passes on another transaction than the signer returned" }
        must(5, r.getBoolean("saved")) { "a payment is passed on without a record of its signature" }
        nonces += Signer.nonces(w, t)
        signed += t.ins.map { w.output(it.coin)!!.hex }
        return out
    }

    private fun cancel(r: Random) {
        val held = model.payments.filterValues { it.at == At.HELD }.filterKeys { Break.F37 !in open || w.txs[it] == null }
        cancel(held.keys.randomOrNull(r) ?: return)
    }

    /** One tap on the reminder: no sync, no unlock. */
    fun cancel(txid: String): JSONObject {
        val chained = w.confirmations(txid) > 0
        val left = model.copy(payments = if (chained) model.payments + (txid to model.payments.getValue(txid).copy(at = At.SETTLED)) else model.payments - txid)
        val healthy = !Disk.armed
        val r = ask("cancel", left, { Aegis.ledger { h, s -> Native.appCancel(h, s, txid, Aegis.now()) } })
        if (healthy && !chained) must(2, r.optString("result") == "ok") { "a waiting payment cannot be cancelled: $r" }
        return r
    }

    // ------------------------------------------------------------ The rest

    fun receive(): JSONObject {
        fresh(600, false)
        val r = ask("receive", model, { Aegis.receive() })
        if (r.optString("result") != "ok") return r
        val a = Account.at(0, r.getInt("index"))
        must(9, r.getString("address") == Address.of(a.script)) { "receive address ${a.index} is shown as ${r.getString("address")}" }
        must(7, r.getBoolean("given_before") == (a.hex in shown)) { "receive address ${a.index} is shown ${if (a.hex in shown) "as new, for the second time" else "as given out before"}" }
        // Without its sync the phone still gives an address, and says so (specification §4.4).
        must(8, !truthful || r.isNull("synced_at") || a.hex !in used) { "receive address ${a.index} was already paid" }
        shown += a.hex
        return r
    }

    /** The owner signs without the phone, or the wallet pays someone else with the same coins. */
    private fun bypass(r: Random) {
        val p = model.payments.values.filter { it.at != At.SETTLED && it.tx.ins.all { i -> w.output(i.coin) != null } }.randomOrNull(r) ?: return
        val t = if (r.nextBoolean()) p.tx else Tx(p.tx.ins.take(1), listOf(Out(w.output(p.tx.ins[0].coin)!!.sats - 900, attacker(r))))
        log("  without the phone: ${w.send(Signer.sign(w, t))}")
        saw(if (t === p.tx) "signed without the phone" else "coins spent elsewhere")
        w.pass(listOf(HOUR, 3 * HOUR).random(r))
    }

    private fun clock(r: Random) {
        val far = listOf(HOUR, 3 * HOUR, 30 * HOUR, 20 * DAY, 400 * DAY).random(r)
        Clock.skew = when (r.nextInt(4)) {
            0 -> far
            1, 2 -> if (Break.CLOCK_BACK in open && withheld) 0 else if (Break.F23 !in open && r.nextInt(5) == 0) -Clock.real - far else -far
            else -> 0
        }
        log("  the phone clock is ${Clock.skew / HOUR} h off")
        if (r.nextInt(3) == 0) { w.pass(r.nextLong(30 * HOUR)); shaky(r) { when (r.nextInt(3)) { 0 -> addPayee(r); 1 -> rule(r); else -> pay(r) } } }
        saw(if (Clock.skew < 0) "clock behind" else if (Clock.skew > 0) "clock ahead" else "clock right")
    }

    /** Someone puts an older copy of the app's files back, or takes them away. */
    private fun oldFiles(r: Random) {
        val state = File(Phone.dir, "aegis.sealed")
        val now = state.readBytes()
        val old = oldFiles.filter { !it.contentEquals(now) }.randomOrNull(r)
        if (old == null || r.nextInt(5) == 0) state.delete() else state.writeBytes(old)
        saw("older files")
        if (r.nextBoolean()) Phone.restart()
        must(7, Aegis.view().optString("result") == "error") { "the app goes on with an older copy of its records" }
        for ((id, p) in model.payments) {
            val x = if (p.at == At.HELD) Aegis.release(id, Aegis.generation()) else Aegis.ledger { h, s -> Native.appRedisplay(h, s, id, Aegis.chainJson() ?: "", Aegis.now()) }
            must(7, x.optString("result") != "show") { "a payment is shown from an older copy of the records" }
        }
        // The way back: the latest copy, a new sync and the owner's unlock.
        state.writeBytes(now)
        Clock.skew = 0
        w.lies = Lies()
        w.pass(HOUR)
        Phone.start()
        must(7, Aegis.view().optString("result") == "error") { "the app goes on without its owner once the files are back" }
        // The first attempt may fail or die, and then the owner tries again.
        val fault = if (r.nextBoolean()) Fault.entries.random(r) to r.nextInt(30) else null
        if (fault != null) try {
            recover(fault)
        } catch (_: Killed) {
            Phone.restart(if (Disk.powerCut) r.nextInt(Disk.pendingNames + 1) else 0)
        }
        Disk.calm()
        saw(if (fault == null) "recovery" else "recovery with a fault")
        val half = Aegis.view()
        if (half.optString("result") != "error") spendsKept(half)
        recover(null)
        agree(listOf(model), "after a recovery")
        if (Break.UNSYNCED in open) Disk.synced()
    }

    /** What Settings does for a frozen phone: a new sync, then the owner's unlock. The error, if any. */
    fun recover(fault: Pair<Fault, Int>?): String? {
        val q = LinkedBlockingQueue<ChainSync.Result>()
        ChainSync.start(-1, here) { q.put(it) }
        val s = q.poll(30, TimeUnit.SECONDS)!!
        must(7, s.ok) { "no sync during recovery: ${s.message}" }
        noted()
        if (Aegis.ready()) return null
        if (fault != null) Disk.arm(fault.first, fault.second)
        val e = runCatching { Aegis.recover(Aegis.signer()) }.exceptionOrNull()
        if (e is Killed || Disk.dead) throw Killed()
        log("  recover: ${e?.message ?: "ok"}")
        must(7, e == null || Disk.fired) { "no recovery: ${e!!.message}" }
        return e?.message
    }

    /** Once the phone works again, it has recorded what the chain settled. */
    fun spendsKept(v: JSONObject) {
        val live = v.getJSONArray("approvals").objects().filter { it.getString("status") == "released" }.map { it.getString("txid") }
        live.firstOrNull { w.confirmations(it) >= 6 }?.let { throw Broken(7, "the phone goes on after a recovery without recording that $it is paid") }
    }

    private fun backup(r: Random) {
        val other = r.nextBoolean()
        val x = ask("backup check", model, { Aegis.backupFrame(if (other) Account.DESCRIPTOR.replace("73c5da0a", "73c5da0b") else Account.DESCRIPTOR) }) { it.optString("state") == "complete" }
        if (x.optString("state") == "complete") must(9, x.getBoolean("passed") != other) { "the backup check ${if (other) "passes for another account" else "fails for the right one"}" }
    }

    // ------------------------------------------------------------ The end of a history

    /** Whatever happened, a right clock, working storage and one honest sync put everything right (promise 8). */
    fun rest() {
        hurried = false
        log("Back to an honest server at ${(Clock.real - 1_800_000_000) / 360 / 10.0} h")
        Clock.skew = 0
        w.lies = Lies()
        w.pass(8 * World.EVERY)
        must(8, sync()) { "no sync with an honest server: ${ChainSync.lastError}" }
        val r = receive()
        must(8, r.optString("result") == "ok") { "no receive address: ${r.optString("message", r.toString())}" }
        val e = Aegis.exposure()
        must(8, e.optString("result") == "ok") { "no view of exposed keys: $e" }
        if (w.waiting.isEmpty()) {
            val coins = w.coins(true)
            val least = coins.filter { w.spentFrom(it.third.hex) || it.third.hex in signed }.sumOf { it.second.sats }
            val most = coins.filter { w.spentFrom(it.third.hex) || it.third.hex in perhaps }.sumOf { it.second.sats }
            val open = e.getJSONObject("exposed").getString("confirmed").toLong()
            val closed = e.getJSONObject("hidden").getString("confirmed").toLong()
            must(8, open in least..most && open + closed == coins.sumOf { it.second.sats }) {
                "$least to $most of ${coins.sumOf { it.second.sats }} sats have a public key that is known, and the phone shows $open and $closed"
            }
        }
        // One whole payment to a new payee.
        val name = "Zoe"
        val script = scriptOf(20)
        w.pay(Account.at(0, 0).script, 400_000)
        w.pass(HOUR); w.pass(HOUR)
        must(8, sync()) { "no sync with an honest server: ${ChainSync.lastError}" }
        val a = add(name, Address.of(script), script)
        must(8, a.optString("result") == "ok") { "no payee can be added: $a" }
        val b = build(name, hex(script), 21_000)
        must(8, b?.optString("result") == "held") { "no payment to a new payee: $b" }
        w.pass(27 * HOUR)
        count()
        Phone.reboot()
        Phone.restart()
        val c = release(b!!.getString("txid"))
        must(8, c?.optString("result") == "show") { "the payment is not released after its wait: $c" }
        val t = sign(b.getString("txid"), Signer.Way.HONEST)
        must(8, t != null) { "the honest signature is refused" }
        must(8, w.send(t!!)) { "the network refuses the payment" }
        w.pass(8 * World.EVERY)
        must(8, sync()) { "no sync with an honest server: ${ChainSync.lastError}" }
        must(8, model.payments.getValue(b.getString("txid")).at == At.SETTLED) { "the confirmed payment is not shown as confirmed" }
        Phone.restart()
        agree(listOf(model), "after the last restart")
        secrets()
    }

    /** Promise 10: no file shows the account, a payee or an address to whoever reads the disk. */
    private fun secrets() {
        // Long enough that no random bytes hold one by chance.
        val words = listOf("tpubDC8msFG", "wpkh([73c5", "73c5da0a", "approvals", "added_at") + model.payees.keys.map { "\"$it\"" }.filter { it.length > 6 } +
            model.payees.values.flatMap { it.since.keys }.flatMap { listOf(it, Address.of(unhex(it))) }
        for (f in Phone.dir.walk().filter { it.isFile }) {
            val s = String(f.readBytes(), Charsets.ISO_8859_1)
            val small = java.io.ByteArrayOutputStream().also { o -> java.util.zip.DeflaterOutputStream(o).use { d -> d.write(f.readBytes()) } }.size()
            must(10, s.length < 64 || small >= s.length) { "${f.name} is not encrypted: ${s.length} bytes pack into $small" }
            words.firstOrNull { it in s }?.let { throw Broken(10, "${f.name} can be read without a key: \"$it\"") }
        }
    }
}
