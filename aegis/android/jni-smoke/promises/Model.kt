package promises

import org.json.JSONObject

// What the owner did and was told, written from aegis/promises.md: the state
// that the app must agree with after every step.

/** Promise [promise] is broken. */
class Broken(val promise: Int, message: String) : Exception(message)

fun must(promise: Int, ok: Boolean, message: () -> String) { if (!ok) throw Broken(promise, message()) }

const val HOUR = 3600L
const val DAY = 24 * HOUR
/** A wait may end this much early: Bitcoin's clock is loose (promise 2, first limit).
 * With the phone clock set back, a record gets the median time past of the last
 * sync: up to an hour old, and then up to six blocks behind. With Bitcoin's ten
 * minutes a block that is two hours; the blocks here take [World.EVERY]. */
const val EARLY = HOUR + 6 * World.EVERY
/** A payment may leave a limit's period this much early, for the same reason. */
const val LOOSE = 3 * HOUR

/** One rule. A higher value is looser, so a waiting time is kept as its negative. No limit is [Long.MAX_VALUE]. */
data class Rule(val value: Long, val next: Long? = null, val asked: Long = 0) {
    private fun due() = next != null && Clock.real >= asked + DAY - EARLY
    /** Whether the app may use [x] now. */
    fun allows(x: Long) = x == value || (x == next && due())
    val loosest get() = if (due()) maxOf(value, next!!) else value

    /**
     * The owner asks for [x] while [used] applies. A looser value that has just
     * come into use is no new request: in the app's file it still waits, and it
     * waits again if the phone clock is set back. That is the safe side.
     */
    fun ask(x: Long, used: Long) = when {
        x > used -> Rule(used, x, Clock.real)
        x == used && x == next -> this
        else -> Rule(x)
    }
}

data class Payee(val cooling: Rule, val caps: Map<String, Rule>, val since: Map<String, Long>)

/** Where a payment stands for the phone. [CANCELLED] before its release, by the owner or with its payee: the
 * signer may still have signed it without the phone, and then it counts once a sync shows it in a block.
 * [SETTLED]: the phone knows that it is in a block, or that another transaction took its coins. */
enum class At { HELD, RELEASED, CANCELLED, SETTLED }

data class Payment(
    val tx: Tx,
    val at: At,
    /** Real time of Confirm. */
    val confirmed: Long,
    /** Over a limit at Confirm, so nothing is shown before this. */
    val waits: Long,
    /** The limits it was over at Confirm, as they were then. The wait covers these and no others (specification §5.6). */
    val over: Map<String, Long>,
    /** The limit on one payment when it was confirmed. */
    val cap: Long,
    val debit: Long,
    val paid: Map<String, Long>,
    val built: Boolean,
    /** The names the owner paid, for a removal. */
    val names: Set<String>,
)

data class Model(
    val payees: Map<String, Payee> = emptyMap(),
    val payments: Map<String, Payment> = emptyMap(),
    val rules: Map<String, Rule> = emptyMap(),
) {
    /** What left the wallet for [scripts], or for anyone, in the last [period], counting only what must count.
     * The phone cannot know of a cancelled payment in a block before a sync shows it. */
    fun counted(w: World, period: Long, scripts: Set<String>? = null) = payments.values
        .filter { it.confirmed > Clock.real - period + LOOSE && it.at != At.CANCELLED && !gone(w, it.tx, 1) }
        .sumOf { p -> if (scripts == null) p.debit else p.paid.filterKeys { it in scripts }.values.sum() }

    companion object {
        /** Another transaction spent a coin of [t], [deep] blocks ago. */
        fun gone(w: World, t: Tx, deep: Int) = t.ins.any { i -> w.spentBy(i.coin)?.let { it != t.txid && w.confirmations(it) >= deep } ?: false }

        private fun limit(o: JSONObject, k: String) = if (o.isNull(k)) Long.MAX_VALUE else o.getLong(k)
        val WALLET = listOf("fee_rate_cap", "fee_cap", "payment_cap", "day_cap", "month_cap")
        val PAYEE = listOf("cap", "day_cap", "month_cap")

        /** The rules as the app shows them. */
        fun rules(view: JSONObject): Map<String, Long> = WALLET.associateWith { limit(view.getJSONObject("rules"), it) } +
            listOf("external", "internal").associate { "window $it" to view.getJSONObject("window").getLong(it) }
        fun payeeRules(p: JSONObject): Map<String, Long> = PAYEE.associateWith { limit(p, it) }
    }

    /** Promise 2: a looser rule that the [view] has in force before its day is over. */
    fun early(view: JSONObject): String? {
        fun first(m: Map<String, Rule>, now: Map<String, Long>) = m.entries.firstOrNull { (k, r) -> r.next == now[k] && !r.allows(now.getValue(k)) }?.key
        return first(rules, rules(view))?.let { "the looser rule $it is in force ${(Clock.real - rules.getValue(it).asked) / 360 / 10.0} h after it was asked for" }
            ?: view.getJSONArray("payees").objects().firstNotNullOfOrNull { o ->
                val name = o.getString("name")
                payees[name]?.let { p -> first(p.caps + ("cooling_off" to p.cooling), payeeRules(o) + ("cooling_off" to -o.getLong("cooling_off"))) }?.let { "the looser $it of $name is in force too early" }
            }
    }

    /** Why the app's [view] is not this state, or null if it is. */
    fun differs(w: World, view: JSONObject): String? {
        for ((k, x) in rules(view)) if (!rules.getValue(k).allows(x)) return "the rule $k is $x, not ${rules[k]}"
        // What still waits, by rule, against what the owner asked for and does not have yet.
        val waiting = view.getJSONArray("pending").objects().map { it.getJSONObject("setting") }
            .associate { listOf(it.optString("payee"), it.getString("kind").removePrefix("payee_"), it.optString("chain")) to (if (it.isNull("value")) Long.MAX_VALUE else it.getLong("value")) }
        val now = rules(view)
        val asked = rules.filter { it.value.next.let { n -> n != null && n != now[it.key] } }
            .map { (k, r) -> (if (k.startsWith("window ")) listOf("", "window", k.drop(7)) else listOf("", k, "")) to r.next!! } +
            payees.flatMap { (name, p) ->
                val o = view.getJSONArray("payees").objects().firstOrNull { it.getString("name") == name } ?: return@flatMap emptyList()
                p.caps.filter { it.value.next.let { n -> n != null && n != payeeRules(o)[it.key] } }.map { (k, r) -> listOf(name, k, "") to r.next!! } +
                    listOfNotNull(p.cooling.next?.takeIf { it != -o.getLong("cooling_off") }?.let { listOf(name, "cooling_off", "") to -it })
            }
        if (waiting != asked.toMap()) return "the rule changes $waiting wait, not ${asked.toMap()}"
        val shown = view.getJSONArray("payees").objects().associateBy { it.getString("name") }
        if (shown.keys != payees.keys) return "the payees are ${shown.keys}, not ${payees.keys}"
        for ((name, p) in payees) {
            val o = shown.getValue(name)
            val scripts = o.getJSONArray("addresses").objects().map { it.getString("script") }.toSet()
            if (scripts != p.since.keys) return "$name has the addresses $scripts, not ${p.since.keys}"
            if (!p.cooling.allows(-o.getLong("cooling_off"))) return "$name waits ${o.getLong("cooling_off")} s, not ${p.cooling}"
            for ((k, x) in payeeRules(o)) if (!p.caps.getValue(k).allows(x)) return "$name's $k is $x, not ${p.caps[k]}"
        }
        val list = view.getJSONArray("approvals").objects().associate { it.getString("txid") to it.getString("status") }
        (list.keys - payments.keys).firstOrNull()?.let { return "the payment $it was never confirmed" }
        for ((id, p) in payments) {
            val own = w.confirmations(id) >= 6
            val other = gone(w, p.tx, 6)
            val fine = when (list[id]) {
                "held" -> p.at == At.HELD
                "released" -> p.at == At.RELEASED
                "on_chain" -> w.confirmations(id) > 0 && p.at != At.RELEASED
                "mined" -> own
                "voided" -> other && p.at != At.HELD && p.at != At.CANCELLED
                // Cancelled, forgotten after a month, or replaced before its release. A payment that the phone found in a block stays.
                else -> p.at == At.CANCELLED || (p.at == At.SETTLED && w.confirmations(id) == 0) || (other && p.at == At.HELD) ||
                    ((p.at == At.SETTLED || own || other) && Clock.real > p.confirmed + 30 * DAY - LOOSE)
            }
            if (!fine) return "the payment $id is ${list[id] ?: "gone"}, not ${p.at}"
        }
        return null
    }

    /** This state, with the payments that the app has since found on chain. */
    fun settled(view: JSONObject): Model {
        val list = view.getJSONArray("approvals").objects().associate { it.getString("txid") to it.getString("status") }
        return copy(payments = payments.mapValues { (id, p) -> if (list[id] in listOf("held", "released") || (list[id] == null && p.at == At.CANCELLED)) p else p.copy(at = At.SETTLED) })
    }

    /** This state after a sync that hid nothing: the phone knows of every payment in a block, also a waiting or cancelled one. */
    fun known(w: World) = copy(payments = payments.mapValues { (id, p) ->
        if (p.at in listOf(At.HELD, At.CANCELLED) && w.confirmations(id) > 0 && Clock.real <= p.confirmed + 30 * DAY - LOOSE) p.copy(at = At.SETTLED) else p
    })
}

fun org.json.JSONArray.objects(): List<JSONObject> = (0 until length()).map(::getJSONObject)
fun org.json.JSONArray.strings(): List<String> = (0 until length()).map(::getString)
