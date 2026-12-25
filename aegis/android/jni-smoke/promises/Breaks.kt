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
    })
}

private val ALICE = byteArrayOf(0, 20) + sha256("Alice".toByteArray()).copyOf(20)

private fun Machine.payee() {
    add("Alice", Address.of(ALICE), ALICE)
    w.pass(27 * HOUR)
    sync()
}

/** [f] with a fault at step 0, at step 1 and so on, until one comes after the last step. */
private fun everyStep(f: (Int) -> Unit) {
    for (n in 0..200) {
        f(n)
        if (!Disk.hit) return
    }
    error("there is no last step")
}

/**
 * Breaks of the way the app saves its records, now fixed: each history has a
 * save fail or stop at every step in turn, and must keep every promise. The
 * random histories seldom hit just these steps.
 */
enum class Mended(val history: Machine.() -> Unit) {
    /** Recovery ended the freeze before the chain's spends were saved. */
    F05({
        fun Machine.frozen() {
            payee()
            val id = build("Alice", hex(ALICE), 40_000)!!.getString("txid")
            w.send(Signer.sign(w, model.payments.getValue(id).tx))
            w.pass(8 * World.EVERY)
            // Taken away for a moment, the phone's records freeze it.
            java.io.File(Phone.dir, "aegis.sealed").let { f -> val b = f.readBytes(); f.delete(); Phone.restart(); f.writeBytes(b); Phone.restart() }
        }
        // Storage that fails for good stops the recovery too. One failed step might not.
        for (kind in listOf(Fault.LASTING, Fault.ONCE)) everyStep { n -> Machine(emptySet()).run {
            frozen()
            recover(kind to n)
            Disk.calm()
            if (Aegis.view().optString("result") == "error") must(7, recover(null) == null) { "the second try at a recovery fails" }
            spendsKept(Aegis.view())
        } }
    }),

    /** A signed payment was passed on although the record of its signature was not saved. */
    F07({
        everyStep { n -> Machine(emptySet()).run {
            payee()
            val id = build("Alice", hex(ALICE), 40_000)!!.getString("txid")
            sign(id, Signer.Way.HONEST, Fault.ONCE, n)
            // Storage works again, and so does the same signature.
            must(5, sign(id, Signer.Way.HONEST) != null) { "a payment is held back after its signature could be saved" }
        } }
    }),

    /**
     * Found by this machine. Storage failed after a payment was saved and before
     * the app could read it back. Later the app worked on with what it remembered,
     * and its next save took the payment off the record.
     */
    STALE({
        everyStep { n -> Machine(emptySet()).run {
            payee()
            val b = Aegis.build(payment("Alice", hex(ALICE), 15_000))
            val saves = Aegis.generation()
            fun approvals() = Aegis.view().getJSONArray("approvals").length()
            Disk.arm(Fault.LASTING, n)
            Aegis.confirm(unhex(b.getString("psbt")), b.getJSONObject("intended").toString(), "MATCH")
            Disk.calm()
            val saved = approvals()
            must(7, saved == if (Aegis.generation() > saves) 1 else 0) { "a payment was saved and is not shown" }
            check(Disk.hit || saved == 1) { "nothing failed, and nothing was saved" }
            Aegis.receive()
            Phone.restart()
            must(7, approvals() == saved) { "a payment that was saved is gone after the next save" }
        } }
    }),

    /**
     * Found by this machine. The app died between putting a new file in place
     * and syncing the folder. Started again, it committed to that file, still
     * without syncing. If the phone lost power within the next seconds, the
     * file was gone, and the phone was frozen without a way back. The power
     * can also fail during the save itself.
     */
    UNSYNCED({
        for (kind in listOf(Fault.KILL, Fault.POWER)) everyStep { n ->
            sync()
            Disk.synced()
            Disk.arm(kind, n)
            // Another one each time: adding the same payee again saves nothing.
            val name = "Payee $kind $n"
            val script = byteArrayOf(0, 20) + sha256(name.toByteArray()).copyOf(20)
            runCatching { Aegis.addPayee(Aegis.signer(), name, Address.of(script), "typed", DAY) }
            if (kind == Fault.KILL) Phone.restart()
            Phone.restart(Disk.pendingNames)
            val added = Payee(Rule(-DAY), Model.PAYEE.associateWith { Rule(Long.MAX_VALUE) }, mapOf(hex(script) to Clock.real))
            agree(listOf(model, model.copy(payees = model.payees + (name to added))), "after a crash and a power cut")
            check(Disk.hit || name in model.payees) { "nothing failed, and nothing was saved" }
        }
    }),

    /**
     * Found in review. A Keystore that fails can answer as if nothing were
     * there. Asked at the wrong moment, a frozen phone then went on without
     * its owner, and a phone that was only starting froze.
     */
    SILENT({
        val file = java.io.File(Phone.dir, "aegis.sealed")
        everyStep { n ->
            Phone.stop()
            Disk.arm(Fault.ONCE, n)
            Phone.start()
            Aegis.view()
            Disk.calm()
            agree(listOf(model), "after a start with one failure")
        }
        val b = file.readBytes()
        file.delete()
        Phone.restart()
        file.writeBytes(b)
        everyStep { n ->
            Phone.restart()
            Disk.arm(Fault.ONCE, n)
            must(7, Aegis.view().optString("result") == "error") { "a frozen phone goes on without its owner" }
            Disk.calm()
        }
    })
}
