package org.continuon.aegis

import android.content.Intent
import android.net.Uri
import org.json.JSONArray
import org.json.JSONObject

// The payments Aegis refused, and a report of one to share (phone-verifier.md
// §7, §7.1). Rust writes the report with the refusal. The owner reads all of it
// before it leaves the phone.

/** A button for the report in the refusal [s], or why there is none. */
internal fun Ui.reportOffer(a: MainActivity, s: JSONObject) {
    val r = s.optJSONObject("report") ?: return
    if (r.has("error")) text("No report to share: ${r.getString("error")}", size = 13f)
    else button("Make a report to share") { a.go { a.report(r, false) } }
}

/** One form of the report, whole, as it would be shared. */
private fun MainActivity.report(r: JSONObject, full: Boolean): Unit = page {
    title(if (full) "Report with account details" else "Report of the refused payment")
    if (full) text(FULL_WARNING, color = Ui.RED)
    text("Aegis sends nothing by itself. Below is everything the report holds. Read it before you share it.")
    if (!full) text("It leaves out your keys, their paths and your payees' names.", size = 13f)
    text("The addresses in it still show which coins are yours. An address that starts with bc1p, tb1p or bcrt1p also contains its public key.", color = Ui.AMBER)
    text("It is a record, not proof: its reader cannot tell whether the phone's owner wrote it honestly.", size = 13f)
    val report = r.getString(if (full) "full" else "default")
    text(report, mono = true, size = 11f)
    if (report.length <= MAX_SHARED) {
        button("Share") {
            startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, report), "Send report"))
        }
    }
    button("Save as a file") {
        saving = report
        val i = Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("application/json")
        val name = if (full) "aegis-refusal-report-with-account.json" else "aegis-refusal-report.json"
        @Suppress("DEPRECATION")
        startActivityForResult(i.putExtra(Intent.EXTRA_TITLE, name), MainActivity.REQ_SAVE_REPORT)
    }
    if (full) return@page
    if (r.has("full")) button("Add my account details") { go { accountDetails(r) } }
    else text("The form with your account details is too long to show for this payment.", size = 13f)
}

/** The separate choice of §7.1, before the longer form is shown. */
private fun MainActivity.accountDetails(r: JSONObject): Unit = page {
    title("Add your account details?")
    text(FULL_WARNING, color = Ui.RED)
    text("Only a full recheck of the payment with the Aegis command-line checker needs it. For anything else, share the report without it.")
    button("Show the report with account details") { replace { report(r, true) } }
    button("Back to the report") { onBackPressedCompat() }
}

private const val FULL_WARNING = "This form also holds your account's extended public key, your payees with their names, addresses and limits, and your rules. " +
    "Whoever reads it can see every payment this account ever received or will receive. It cannot spend your coins."

/** Longer text does not fit between two apps on Android. */
private const val MAX_SHARED = 100_000

/** What the file picker is open for. Kept here, as the phone may be turned meanwhile. */
private var saving: String? = null

internal fun MainActivity.saveReport(to: Uri) {
    val report = saving ?: return toast("Not saved: Aegis was closed meanwhile. Open the report again.")
    saving = null
    val done = runCatching { checkNotNull(contentResolver.openOutputStream(to, "wt")).use { it.write(report.toByteArray()) } }
    toast(if (done.isSuccess) "Saved." else "Not saved: ${done.exceptionOrNull()?.message}")
}

/** The kept records, newest first (§7 step 4). */
internal fun MainActivity.refusals(): Unit = page {
    title("Refused payments")
    text("Aegis keeps a record here when a payment looks tampered with, or when you say that you did not mean to make it. The records stay on this phone.", size = 13f)
    val all = Aegis.records()
    if (all.isEmpty()) text("No records.")
    for (name in all.take(MAX_LISTED)) button("${Ui.time(name.substringBefore('-').toLongOrNull() ?: 0)}: ${reason(name)}") { go { refusal(name) } }
    if (all.size > MAX_LISTED) text("${all.size - MAX_LISTED} older records are not listed.", size = 13f)
}

private const val MAX_LISTED = 50

private fun reason(name: String) = when (name.substringAfter('-').substringBefore('.')) {
    "tampering" -> "sign of tampering"
    "signed-return" -> "wrong result from the signer"
    "not-intended" -> "not what you intended"
    "not-intended-compromised" -> "not what you intended, computer may be compromised"
    else -> "refused"
}

private fun MainActivity.refusal(name: String): Unit = page {
    title("Refused payment")
    val o = Aegis.record(name)
    val s = o?.optJSONObject("summary")
    if (s == null) {
        text("This record cannot be read. It was altered or belongs to another installation.", color = Ui.RED)
        return@page
    }
    text("${Ui.time(o.getLong("time"))}: ${reason(name)}", bold = true)
    // A Trezor's result has its reasons one level down.
    val findings = (s.optJSONObject("report")?.optJSONArray("findings") ?: s.optJSONArray("findings")) ?: JSONArray()
    for (i in 0 until findings.length()) text(findings.getString(i), color = Ui.RED)
    if (s.has("outputs")) paid(s)
    if (!s.isNull("txid")) text("txid ${s.getString("txid")}", mono = true, size = 11f)
    val r = s.optJSONObject("report")
    if (r != null && (r.has("default") || r.has("error"))) reportOffer(this@refusal, s)
    else text(if (s.optString("decision") in listOf("MATCH", "WAIT")) "No report to share: the checks found nothing wrong with this payment." else "No report to share was kept with this record.", size = 13f)
}
