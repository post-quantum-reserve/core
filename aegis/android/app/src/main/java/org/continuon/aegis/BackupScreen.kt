package org.continuon.aegis

import android.content.Intent
import android.net.Uri
import org.json.JSONObject

// The backup check by spare signer and the recovery card (phone-verifier.md
// §4.5). No screen here takes a recovery word.

internal fun MainActivity.backup(): Unit = page {
    title("Backup check")
    val v = Aegis.view()
    if (v.optString("result") == "error") {
        text("HOLD. Aegis could not read its state: ${v.optString("error")}", color = Ui.RED)
        return@page
    }
    text("Does your written backup restore this account? Test it on a second signer.")
    text("Never type your recovery words into this phone or any other. Aegis never asks for them. Anyone who does is a scammer.", bold = true, color = Ui.RED)
    text("Never erase your only working signer for this test.", bold = true, color = Ui.RED)
    val unsaved = Aegis.unsavedCheck()
    val last = unsaved ?: v.optJSONObject("backup")
    if (last == null) {
        text("Last check: none for this account.")
    } else {
        val passed = last.getBoolean("passed")
        text("Last check: ${if (passed) "passed" else "failed"}, ${Ui.time(last.getLong("at"))}, with a spare signer.", bold = true, color = if (passed) Ui.GREEN else Ui.RED)
        if (unsaved != null) text(UNSAVED, color = Ui.RED)
        text(last.getString("advice"), size = 13f)
    }
    gap()
    text("1. Restore the written backup on a spare signer. If the wallet has a passphrase, enter it from its written copy too.")
    text("2. On the spare signer, show the account's public key or descriptor as a QR code, for the same account type and number.")
    text("3. Scan it here.")
    button("Scan the spare signer's account") { go { scan(MainActivity.Purpose.Backup) } }
    button("Recovery card") { go { card() } }
}

private const val UNSAVED = "This result could not be saved on the phone."

internal fun MainActivity.backupResult(r: JSONObject) {
    kept = { backupResult(r) }
    val passed = r.getBoolean("passed")
    page {
        title(if (passed) "The accounts match" else "The accounts do not match")
        val d = r.getJSONArray("differences")
        for (i in 0 until d.length()) text(d.getString(i), color = Ui.RED)
        text(r.getString("advice"), color = if (passed) Ui.AMBER else Ui.RED)
        if (!r.getBoolean("saved")) text(UNSAVED, color = Ui.RED)
        button("Home") { resetHome() }
    }
}

private fun MainActivity.card(): Unit = page {
    title("Recovery card")
    val r = Aegis.recoveryCard()
    if (r.optString("result") != "ok") {
        text(errorText(r), color = Ui.RED)
        return@page
    }
    text(r.getString("card"), mono = true, size = 13f)
    text("Keep it with your backup. After a restore, compare it with what the signer and this phone show. It holds no recovery words, passphrase or extended public key, but it does show one of your addresses.")
    button("Save as a text file") {
        val i = Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("text/plain")
        @Suppress("DEPRECATION")
        startActivityForResult(i.putExtra(Intent.EXTRA_TITLE, "aegis-recovery-card.txt"), MainActivity.REQ_SAVE_CARD)
    }
}

internal fun MainActivity.saveCard(to: Uri) {
    val r = Aegis.recoveryCard()
    if (r.optString("result") != "ok") return toast(errorText(r))
    val done = runCatching {
        checkNotNull(contentResolver.openOutputStream(to, "wt")).use { it.write(r.getString("card").toByteArray()) }
    }
    toast(if (done.isSuccess) "Saved." else "Not saved: ${done.exceptionOrNull()?.message}")
}
