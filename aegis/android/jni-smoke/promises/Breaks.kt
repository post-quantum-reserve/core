package promises

import org.continuon.aegis.Aegis
import org.continuon.aegis.Native

/**
 * The known breaks of the promises that this machine can show, each as one
 * short history that throws [Broken]. The numbers are the findings of #686.
 *
 * A break is expected, so it does not fail the run. When its history stops
 * breaking, the run fails until the entry is removed here, and its text in
 * aegis/promises.md. The random histories then no longer keep out of its way.
 */
enum class Break(val promise: Int, val history: Machine.() -> Unit) {
    /** A pasted payment link is saved as a payee, and its last eight characters are the sender's choice. */
    F02(1, {
        val a = Address.of(ALICE)
        val typed = "bitcoin:$a?label=${a.dropLast(8)}qqqqqqqq"
        val r = add("Alice", typed, ALICE)
        must(1, r.getString("result") != "ok") { "the owner compares ${typed.takeLast(8)}, and the phone saves ${a.takeLast(8)}" }
    }),

    /** A payee's name can hold a line break, which hides the rest of a notification. */
    F03(6, {
        val r = Aegis.addPayee(Aegis.signer(), "Alice\n", Address.of(ALICE), "typed", DAY)
        must(6, r.getString("result") != "ok") { "a payee's name holds a line break" }
    }),

    /** Recovery ends the freeze before the chain's spends are saved. */
    F05(7, {
        payee()
        val id = build("Alice", hex(ALICE), 40_000)!!.getString("txid")
        w.send(Signer.sign(w, model.payments.getValue(id).tx))
        w.pass(8 * World.EVERY)
        var n = 0
        do {
            // Taken away for a moment, the phone's records freeze it.
            java.io.File(Phone.dir, "aegis.sealed").let { f -> val b = f.readBytes(); f.delete(); Phone.restart(); f.writeBytes(b); Phone.restart() }
            recover(Fault.LASTING to n++)
            Disk.calm()
        } while (Aegis.view().optString("result") == "error")
        spendsKept(Aegis.view())
    }),

    /** A signed payment is passed on although the record of its signature was not saved. */
    F07(5, {
        for (n in 0..12) Machine(emptySet()).run {
            payee()
            sign(build("Alice", hex(ALICE), 40_000)!!.getString("txid"), Signer.Way.HONEST, Fault.ONCE, n)
        }
    }),

    /**
     * Found by this machine. Storage fails after a payment is saved and before
     * the app can read it back. Later the app works on with what it remembers,
     * and its next save takes the payment off the record.
     */
    STALE(7, {
        payee()
        fun approvals() = Aegis.view().getJSONArray("approvals").length()
        for (n in 0..25) {
            val (saves, before) = Aegis.generation() to approvals()
            val b = Aegis.build(payment("Alice", hex(ALICE), 15_000L + n))
            Disk.arm(Fault.LASTING, n)
            Aegis.confirm(unhex(b.getString("psbt")), b.getJSONObject("intended").toString(), "MATCH")
            Disk.calm()
            if (Aegis.ready() && Aegis.generation() > saves && approvals() == before) {
                Aegis.receive()
                Phone.restart()
                must(7, approvals() > before) { "a payment that was saved is gone after the next save" }
            }
        }
    }),

    /**
     * Found by this machine. The app dies between putting a new file in place
     * and syncing the folder. Started again, it commits to that file, still
     * without syncing. If the phone loses power within the next seconds, the
     * file is gone, and the phone is frozen without a way back.
     */
    UNSYNCED(7, {
        for (n in 0..40) {
            sync()
            Disk.synced()
            Disk.arm(Fault.KILL, n)
            runCatching { Aegis.addPayee(Aegis.signer(), "Payee $n", Address.of(byteArrayOf(0, 20) + sha256(byteArrayOf(n.toByte())).copyOf(20)), "typed", DAY) }
            Phone.restart()
            Phone.restart(Disk.pendingNames)
            must(7, Aegis.view().optString("result") != "error") { "the app no longer opens its records: ${Aegis.view().optString("error")}" }
        }
    }),

    /** An account without a fingerprint is enrolled, and then no backup of it passes. */
    F13(9, {
        Phone.new()
        val d = Account.DESCRIPTOR.replace("73c5da0a", "00000000")
        val r = Aegis.config(Aegis.signer()) { h, s -> Native.appEnroll(h, s, d, "regtest", Aegis.now()) }
        val b = Aegis.backupFrame(d)
        must(9, r.getString("result") != "ok" || b.optBoolean("passed")) { "an account is enrolled, and the check of its backup says: $b" }
    }),

    /** A payee added again under another name starts with an empty limit. */
    F16(3, {
        fun month(name: String) = rule(org.json.JSONObject().put("kind", "payee_month_cap").put("payee", name).put("value", 100_000))
        payee()
        month("Alice")
        pay(ALICE, 90_000)
        remove("Alice")
        add("Bob", Address.of(ALICE), ALICE)
        month("Bob")
        w.pass(27 * HOUR)
        sync()
        pay(ALICE, 80_000)
    }),

    /** With a clock before 1970 and blocks from the future, a loosened limit is in force at once. */
    F23(7, {
        rule(org.json.JSONObject().put("kind", "day_cap").put("value", 9_000_000))
        Clock.skew = 400 * DAY
        w.lies = Lies(forged = w.forge(20, Clock.wall))
        sync()
        Clock.skew = -Clock.real - DAY
        agree(listOf(model), "with a clock before 1970")
    }),

    /** With the clock set back, an old sync passes for a new one. */
    F24(8, {
        payee()
        val id = build("Alice", hex(ALICE), 40_000)!!.getString("txid")
        w.pass(30 * HOUR)
        Clock.skew = -30 * HOUR
        show(id)
    }),

    /** A cancelled payment that is already on chain stops counting until the next sync. */
    F37(3, {
        add("Alice", Address.of(ALICE), ALICE)
        w.pass(22 * HOUR)
        sync()
        val id = pay(ALICE, 900_000)!!.getString("txid")
        w.pass(5 * HOUR)
        w.send(Signer.sign(w, model.payments.getValue(id).tx))
        sync()
        w.pass(1800)
        cancel(id)
        rule(org.json.JSONObject().put("kind", "day_cap").put("value", 1_000_000))
        val r = pay(ALICE, 200_000)
        must(3, r?.optString("result") != "show") { "1,100,000 sats leave in a day with a limit of 1,000,000" }
    }),

    /** #631: the clock set back and the newest blocks hidden date a new payee in the past, and its day is over at once. */
    CLOCK_BACK(2, {
        w.pass(30 * HOUR)
        Clock.skew = -30 * HOUR
        w.lies = Lies(withheld = 120)
        sync()
        add("Alice", Address.of(ALICE), ALICE)
        Clock.skew = 0
        w.lies = Lies()
        sync()
        pay(ALICE, 40_000)
    }),

    /** #631: after a sync with the clock far ahead and blocks from the future, an honest server puts nothing right. */
    CLOCK_AHEAD(8, {
        Clock.skew = 400 * DAY
        w.lies = Lies(forged = w.forge(20, Clock.wall))
        sync()
        rest()
    });

    companion object {
        val ALICE = byteArrayOf(0, 20) + sha256("Alice".toByteArray()).copyOf(20)
        private fun Machine.payee() {
            add("Alice", Address.of(ALICE), ALICE)
            w.pass(27 * HOUR)
            sync()
        }
    }
}
