package promises

import org.continuon.aegis.Aegis
import org.continuon.aegis.Native

/**
 * The breaks of the promises that this machine can show, each as one short
 * history that throws [Broken]. The numbers are the findings of #686.
 *
 * An open break is expected, so it does not fail the run, as long as it breaks
 * [promise] with a message that holds [says]. When its history stops breaking,
 * the run fails until [says] is null here and the break's text is gone from
 * aegis/promises.md. From then on the history must keep every promise, and the
 * random histories no longer keep out of its way. The entry stays for good:
 * the random histories seldom find such a break again.
 */
enum class Break(val promise: Int, val says: String?, val history: Machine.() -> Unit) {
    /** A pasted payment link is saved as a payee, and its last eight characters are the sender's choice. */
    F02(1, "the owner compares", {
        val a = Address.of(ALICE)
        val typed = "bitcoin:$a?label=${a.dropLast(8)}qqqqqqqq"
        val r = add("Alice", typed, ALICE)
        must(1, r.getString("result") != "ok") { "the owner compares ${typed.takeLast(8)}, and the phone saves ${a.takeLast(8)}" }
    }),

    /** A payee's name can hold a line break, which hides the rest of a notification. */
    F03(6, "holds a line break", {
        val r = Aegis.addPayee(Aegis.signer(), "Alice\n", Address.of(ALICE), "typed", DAY)
        must(6, r.getString("result") != "ok") { "a payee's name holds a line break" }
    }),

    /** One waiting payment that shows the owner's public keys blocked Receive for good. Fixed in #695. */
    F06(8, null, {
        w.lies = Lies(invented = listOf(Tx(
            (0 until 40).map { In(Coin("99".repeat(32), it), witness = listOf(byteArrayOf(0x30), Account.at(it % 2, it / 2).pub)) },
            (0 until 40).map { Out(546, Account.at(it % 2, it / 2).script) })))
        sync()
        rest()
    }),

    /** Recovery ended the freeze before the chain's spends were saved. */
    F05(7, null, {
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
    F07(5, null, {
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
    STALE(7, null, {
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
    UNSYNCED(7, null, {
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

    /** An account without a fingerprint is enrolled, and then no backup of it passes. */
    F13(9, "the check of its backup says", {
        Phone.new()
        val d = Account.DESCRIPTOR.replace("73c5da0a", "00000000")
        val r = Aegis.config(Aegis.signer()) { h, s -> Native.appEnroll(h, s, d, "regtest", Aegis.now()) }
        val b = Aegis.backupFrame(d)
        must(9, r.getString("result") != "ok" || b.optBoolean("passed")) { "an account is enrolled, and the check of its backup says: $b" }
    }),

    /** A payee added again under another name started with an empty limit. Fixed in #694. */
    F16(3, null, {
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

    /**
     * A clock before 1970 passes for the far future. After blocks from the
     * future, a loosened limit is then in force. The app dies during that sync,
     * or it would save the limit as in force already ([AHEAD_LOOSER]).
     */
    F23(2, "with a clock before 1970 the looser rule day_cap is in force", {
        for (n in 0..40) Machine(emptySet()).run {
            limit("day_cap", 9_000_000)
            Clock.skew = 400 * DAY
            w.lies = Lies(forged = w.forge(20, Clock.wall))
            Disk.arm(Fault.KILL, n)
            runCatching { sync(look = false) }
            Clock.skew = 0
            Phone.restart()
            if (model.early(Aegis.view()) == null) {
                Clock.skew = -Clock.real - DAY
                agree(listOf(model), "with a clock before 1970")
            }
        }
    }),

    /** #631: the clock far ahead and blocks from the future put a loosened limit in force at once. */
    AHEAD_LOOSER(2, "day_cap is in force", {
        limit("day_cap", 9_000_000)
        Clock.skew = 400 * DAY
        w.lies = Lies(forged = w.forge(20, Clock.wall))
        sync()
    }),

    /** With the clock set back, an old sync passes for a new one. */
    F24(8, "relies on a sync from", {
        payee()
        val id = build("Alice", hex(ALICE), 40_000)!!.getString("txid")
        w.pass(30 * HOUR)
        Clock.skew = -30 * HOUR
        show(id)
    }),

    /** The same after a sync with the clock a few hours ahead: its date lies in the future once the clock is right. */
    AHEAD_OLD(8, "relies on a sync from", {
        payee()
        val id = build("Alice", hex(ALICE), 40_000)!!.getString("txid")
        w.pass(27 * HOUR)
        Clock.skew = 3 * HOUR
        sync()
        Clock.skew = 0
        w.pass(26 * HOUR)
        w.lies = Lies(hangUp = 2)
        show(id)
    }),

    /** A cancelled payment that is already on chain stopped counting, whether the phone saw it there before or after the cancel. */
    F37(3, null, {
        add("Alice", Address.of(ALICE), ALICE)
        w.pass(22 * HOUR)
        sync()
        val id = pay(ALICE, 900_000)!!.getString("txid")
        w.pass(5 * HOUR)
        w.send(Signer.sign(w, model.payments.getValue(id).tx))
        w.pass(1800)
        sync()
        cancel(id)
        rule(org.json.JSONObject().put("kind", "day_cap").put("value", 1_000_000))
        pay(ALICE, 200_000)
        unseen { cancel(it) }
    }),

    /** #631: the clock set back and the newest blocks hidden date a new payee in the past, and its day is over at once. */
    CLOCK_BACK(2, "was added 0.0 h ago and is paid", {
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

    /** The same trick with a payment over a limit: its hold is over at once. */
    BACK_HOLD(3, "a payment over a limit is shown", { payee(); limit("payment_cap", 50_000); var id = ""; back { id = pay(ALICE, 60_000)?.optString("txid") ?: "" }; if (id != "") release(id) }),

    /** The same trick with a loosened rule: it is in force at once. */
    BACK_LOOSER(2, "payment_cap is in force", { payee(); limit("payment_cap", 50_000); back { limit("payment_cap", 9_000_000) }; pay(ALICE, 60_000) }),

    /** The same trick with the daily limit: a payment of a minute ago counts for yesterday. */
    BACK_DAY(3, "a payment over a limit is shown", { payee(); limit("day_cap", 100_000); back { pay(ALICE, 60_000) }; pay(ALICE, 61_000) }),

    /** F-37 by another road: removing the payee took its payment that is on chain off the record. */
    REMOVED(3, null, {
        val bob = byteArrayOf(0, 20) + sha256("Bob".toByteArray()).copyOf(20)
        add("Bob", Address.of(bob), bob)
        w.pass(5 * HOUR); sync()
        add("Alice", Address.of(ALICE), ALICE)
        w.pass(21 * HOUR); sync()
        val id = pay(ALICE, 900_000)!!.getString("txid")
        w.send(Signer.sign(w, model.payments.getValue(id).tx))
        w.pass(HOUR); sync()
        remove("Alice")
        limit("day_cap", 1_000_000)
        pay(bob, 200_000)
        unseen { remove("Alice") }
    }),

    /** One failed Keystore read while the unlock prompt opened: a new key replaced the one that signed the payee book. */
    KEYLOST(7, null, {
        payee()
        everyStep { n ->
            Disk.arm(Fault.ONCE, n)
            runCatching { Aegis.signer() } // the prompt opens, and the owner goes back
            Disk.calm()
            Phone.restart()
            must(7, Aegis.view().optString("result") != "error") { "after one failed Keystore read the app no longer opens its records: ${Aegis.view().optString("error")}" }
        }
    }),

    /**
     * Found in review. A Keystore that fails can answer as if nothing were
     * there. Asked at the wrong moment, a frozen phone then went on without
     * its owner, and a phone that was only starting froze.
     */
    SILENT(7, null, {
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
    }),

    /** Found in review. After one failed read during a sync, a recovery took that sync although the freeze came later. */
    TOO_EARLY(7, null, {
        everyStep { n -> Machine(emptySet()).run {
            Disk.arm(Fault.ONCE, n)
            sync()
            Disk.calm()
            java.io.File(Phone.dir, "aegis.sealed").run { val b = readBytes(); delete(); Aegis.view(); writeBytes(b) }
            must(7, Aegis.view().optString("result") == "error") { "a missing file does not freeze the phone" }
            must(7, runCatching { Aegis.recover(Aegis.signer()) }.isFailure) { "a recovery accepts a sync from before the freeze" }
        } }
    }),

    /** #631: after a sync with the clock far ahead and blocks from the future, an honest server puts nothing right. */
    CLOCK_AHEAD(8, "no sync with an honest server", {
        Clock.skew = 400 * DAY
        w.lies = Lies(forged = w.forge(20, Clock.wall))
        sync()
        rest()
    });

    companion object {
        /** [f] with a fault at step 0, at step 1 and so on, until one comes after the last step. */
        private fun everyStep(f: (Int) -> Unit) {
            for (n in 0..200) {
                f(n)
                if (!Disk.hit) return
            }
            error("there is no last step")
        }
        val ALICE = byteArrayOf(0, 20) + sha256("Alice".toByteArray()).copyOf(20)
        private fun Machine.limit(kind: String, sats: Long) { rule(org.json.JSONObject().put("kind", kind).put("value", sats)) }
        /** On a new phone, a waiting payment is signed without the phone and mined. [end] comes before the sync that shows it, and then a payment over the day's limit must wait. */
        private fun unseen(end: Machine.(String) -> Unit) = Machine(emptySet()).run {
            val bob = byteArrayOf(0, 20) + sha256("Bob".toByteArray()).copyOf(20)
            add("Bob", Address.of(bob), bob)
            w.pass(5 * HOUR)
            sync()
            add("Alice", Address.of(ALICE), ALICE)
            w.pass(22 * HOUR)
            sync()
            val id = pay(ALICE, 900_000)!!.getString("txid")
            w.send(Signer.sign(w, model.payments.getValue(id).tx))
            w.pass(1800)
            end(id)
            limit("day_cap", 1_000_000)
            sync()
            val r = pay(bob, 200_000)
            must(3, r?.optString("result") == "held") { "a payment over a limit is not held: $r" }
        }
        private fun Machine.back(f: Machine.() -> Unit) {
            w.pass(30 * HOUR); Clock.skew = -30 * HOUR; w.lies = Lies(withheld = 120); sync()
            f()
            Clock.skew = 0; w.lies = Lies(); sync()
        }
        private fun Machine.payee() {
            add("Alice", Address.of(ALICE), ALICE)
            w.pass(27 * HOUR)
            sync()
        }
    }
}
