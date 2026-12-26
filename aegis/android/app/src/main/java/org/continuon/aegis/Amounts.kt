package org.continuon.aegis

import java.util.Locale
import org.json.JSONObject

/** An amount in sats and BTC, written the same way on every phone. A language
 * that groups with points would show 50.000 sats next to 0.00050000 BTC. */
fun satsText(v: Long): String {
    val n = v.toBigInteger().abs()
    val (btc, rest) = n.divideAndRemainder(100_000_000.toBigInteger())
    val sign = if (v < 0) "-" else ""
    return String.format(Locale.ROOT, "%s%,d sats (%s%d.%08d BTC)", sign, n, sign, btc, rest)
}

/** An input amount that only the wallet's own data states. A refused payment
 * that an earlier version saved does not say, and it still has to open. */
fun claimed(input: JSONObject) = !input.isNull("sats") && !input.optBoolean("verified", true)
