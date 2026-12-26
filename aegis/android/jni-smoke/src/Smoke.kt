import org.continuon.aegis.Native
import org.continuon.aegis.PickedFile
import org.continuon.aegis.claimed
import org.continuon.aegis.satsText
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.File
import java.io.InputStream

fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }
fun unhex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
fun check(c: Boolean, m: String) { if (!c) { println("FAIL: $m"); System.exit(1) } else println("ok: $m") }

class Mem(var allow: Boolean, val boom: Boolean = false) : Native.Sink {
    var last: Triple<ByteArray, Boolean, ByteArray>? = null
    override fun write(config: ByteArray, configChanged: Boolean, ledger: ByteArray): Boolean {
        if (boom) throw RuntimeException("disk on fire")
        if (configChanged && !allow) return false
        last = Triple(config, configChanged, ledger); return true
    }
}

/** BIP 84's test account. */
const val MAINNET = "wpkh([73c5da0a/84h/0h/0h]zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs)"

/** A picked file is read up to a limit, and a PSBT over 4 MiB is refused in each form (F-29 of #686). */
fun fileSmoke(psbt: ByteArray) {
    val endless = object : InputStream() {
        var given = 0L
        override fun read(): Int { given++; return 0 }
        override fun read(b: ByteArray, off: Int, len: Int): Int { given += len; return len }
    }
    check(PickedFile.read(endless) == null && endless.given == 8L * 1024 * 1024 + 3, "an endless file is refused after 8 MiB (${endless.given} bytes read)")
    // A stream may give fewer bytes than asked.
    val slow = object : InputStream() {
        val from = ByteArrayInputStream(psbt)
        override fun read() = from.read()
        override fun read(b: ByteArray, off: Int, len: Int) = from.read(b, off, minOf(len, 7))
    }
    check(PickedFile.read(slow).contentEquals(psbt), "a file is read whole")
    check(PickedFile.read(ByteArrayInputStream(psbt), psbt.size) != null && PickedFile.read(ByteArrayInputStream(psbt), psbt.size - 1) == null, "the limit counts every byte")
    val base64 = java.util.Base64.getEncoder().encodeToString(psbt)
    for (b in listOf(psbt, base64.toByteArray(), "$base64\n".toByteArray(), hex(psbt).toByteArray())) {
        check(PickedFile.psbt(b).contentEquals(psbt), "a PSBT file of ${b.size} bytes")
    }
    check(PickedFile.psbt("hello".toByteArray()) == null, "another file is not a PSBT")
    val magic = "70736274ff"
    val most = unhex(magic) + ByteArray(4 * 1024 * 1024 - 5)
    check(PickedFile.psbt(most).contentEquals(most) && PickedFile.psbt(most + 0) == null, "a binary PSBT of 4 MiB is the largest")
    check(!PickedFile.tooLarge(most) && PickedFile.tooLarge(most + 0) && !PickedFile.tooLarge(ByteArray(most.size + 1)), "one byte more is too large, not another kind of file")
}

/** Each window needs guardWindow for itself, so the app makes one only in the
 * two classes that call it (F-14 of #686). */
fun windowSmoke() {
    val makes = Regex("""\b(Activity|\w*Dialog|PopupWindow|PopupMenu|Presentation|Spinner)\(|\.addView\([^)]*WindowManager|\bToast\.""")
    val files = File(System.getProperty("aegis.app")).walk().filter { it.extension == "kt" }.toList()
    check(files.size > 20, "the app's ${files.size} files")
    val windows = files.flatMap { f -> f.readLines().filter { makes.containsMatchIn(it) && !it.contains("GuardedDialog(this,") }.map { f to it.trim() } }
    check(windows.map { it.first.name }.sorted() == listOf("GuardedDialog.kt", "MainActivity.kt"), "windows: ${windows.map { it.second }}")
    for ((f, line) in windows) check(f.readText().contains(if (line.contains("AlertDialog")) "guardWindow(checkNotNull(window))" else "guardWindow(window)"), "${f.name} guards its window")
    // What the guards do, and where the app must use them.
    for ((name, parts) in mapOf(
        "GuardedDialog.kt" to listOf("w.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)", "w.setHideOverlayWindows(true)", "= guard.pass(ev)"),
        "MainActivity.kt" to listOf("= guard.pass(ev)", ".use { PickedFile.read(it) }"),
        "SummaryView.kt" to listOf(".any { claimed(", "if (claimed(n)) \" (not checked)\""),
    )) {
        val text = files.single { it.name == name }.readText()
        for (p in parts) check(text.contains(p), "$name has $p")
    }
}

fun main() {
    // The same on every phone: German groups digits with points, Arabic has its own.
    val locale = java.util.Locale.getDefault()
    for (tag in listOf("en-US", "de-DE", "ar-EG")) {
        java.util.Locale.setDefault(java.util.Locale.forLanguageTag(tag))
        check(satsText(123_456_789) == "123,456,789 sats (1.23456789 BTC)", "an amount in $tag: ${satsText(123_456_789)}")
        check(satsText(-50_000) == "-50,000 sats (-0.00050000 BTC)", "a negative amount in $tag: ${satsText(-50_000)}")
    }
    java.util.Locale.setDefault(locale)
    // An input as the summary has it now, and as a refused payment has it that a
    // version before "verified" saved.
    for ((input, want) in listOf(
        """{"outpoint":"a:0","sats":5,"verified":false}""" to true,
        """{"outpoint":"a:0","sats":5,"verified":true}""" to false,
        """{"outpoint":"a:0","sats":null,"verified":false}""" to false,
        """{"outpoint":"a:0","sats":5}""" to false,
    )) check(claimed(JSONObject(input)) == want, "only the wallet states the amount of $input: $want")
    check(JSONObject(Native.selfTest()).getBoolean("ok"), "selfTest")
    val psbt = unhex("70736274ff0100750200000001268171371edff285e937adeea4b37b78000c0566cbb3ad64641713ca42171bf60000000000feffffff02d3dff505000000001976a914d0c59903c5bac2868760e90fd521a4665aa7652088ac00e1f5050000000017a9143545e6e33b832c47050f24d3eeb93c9c03948bc787b32e1300000100fda5010100000000010289a3c71eab4d20e0371bbba4cc698fa295c9463afa2e397f8533ccb62f9567e50100000017160014be18d152a9b012039daf3da7de4f53349eecb985ffffffff86f8aa43a71dff1448893a530a7237ef6b4608bbb2dd2d0171e63aec6a4890b40100000017160014fe3e9ef1a745e974d902c4355943abcb34bd5353ffffffff0200c2eb0b000000001976a91485cff1097fd9e008bb34af709c62197b38978a4888ac72fef84e2c00000017a914339725ba21efd62ac753a9bcd067d6c7a6a39d05870247304402202712be22e0270f394f568311dc7ca9a68970b8025fdd3b240229f07f8a5f3a240220018b38d7dcd314e734c9276bd6fb40f673325bc4baa144c800d2f2f02db2765c012103d2e15674941bad4a996372cb87e1856d3652606d98562fe39c5e9e7e413f210502483045022100d12b852d85dcd961d2f5f4ab660654df6eedcc794c0c33ce5cc309ffb5fce58d022067338a8e0e1725c197fb1a88af59f51e44e4255b20167c8684031c05d1f2592a01210223b72beef0965d10be0778efecd61fcac6f79a4ea169393380734464f84f2ab300000000000000")
    fileSmoke(psbt)
    windowSmoke()
    // UR round trip through the Rust encoder and scanner.
    val enc = Native.urEncoderNew(psbt, 60)
    val sc = Native.scannerNew()
    var done: JSONObject? = null
    for (i in 0 until 200) {
        val r = JSONObject(Native.scannerReceive(sc, Native.urEncoderNext(enc)))
        if (r.getString("state") == "complete") { done = r; break }
    }
    Native.urEncoderFree(enc); Native.scannerFree(sc)
    check(done != null && done.getString("kind") == "psbt" && done.getString("hex") == hex(psbt), "UR animated round trip")
    val frames = org.json.JSONArray(Native.bbqrFrames(psbt, true, 100))
    val sc2 = Native.scannerNew()
    var last = JSONObject()
    for (i in 0 until frames.length()) last = JSONObject(Native.scannerReceive(sc2, frames.getString(i)))
    Native.scannerFree(sc2)
    check(frames.length() > 1 && last.getString("hex") == hex(psbt), "BBQr round trip (${frames.length()} frames)")
    val sc3 = Native.scannerNew()
    check(JSONObject(Native.scannerReceive(sc3, "not a qr payload")).getString("state") == "error", "bad frame is an error")
    Native.scannerFree(sc3)
    check(JSONObject(Native.scannerReceive(0L, "UR:CRYPTO-PSBT/X")).getString("state") == "error", "closed scanner is an error")
    check(JSONObject(Native.appView(0L, 1_800_000_000, 1_800_000_000)).getString("result") == "error", "closed app handle is an error")
    check(Native.urEncoderNew(ByteArray(4 * 1024 * 1024), 250) == 0L, "PSBT over the transport limit gives no encoder")

    val h = Native.appOpen(null, null, 1_000, "one")
    check(h != 0L, "appOpen fresh")
    val desc = "wpkh([73c5da0a/84h/1h/0h]tpubDC8msFGeGuwnKG9Upg7DM2b4DaRqg3CUZa5g8v2SRQ6K4NSkxUgd7HsL2XVWbVm39yBA4LAxysQAm397zwQSQoQgewGiYZqrA9DsP4zbQ1M)"
    val noAuth = Mem(false)
    check(JSONObject(Native.appEnroll(h, noAuth, desc, "regtest", 1_800_000_000)).getString("result") == "error", "enroll refused without auth")
    val auth = Mem(true)
    check(JSONObject(Native.appEnroll(h, auth, MAINNET, "mainnet", 1_800_000_000)).getString("result") == "error" && auth.last == null, "mainnet refused")
    check(JSONObject(Native.appEnroll(h, auth, desc, "regtest", 1_800_000_000)).getString("result") == "ok", "enroll with auth")
    check(auth.last!!.second, "config flagged changed")
    val chain = """{"tip":200,"mtp":1800000000,"synced_at":1800000000,"began":{"boot":"one","uptime":1000},"highest_used":{"external":null,"internal":null},"used":[],"utxos":[],"confirmations":[],"txs":[]}"""
    check(Native.freshChain(chain, 1_800_003_600) && !Native.freshChain(chain, 1_800_003_601), "fresh chain boundary")
    check(!Native.freshChain("{}", 1_800_000_000), "incomplete chain refused")
    val r = JSONObject(Native.appAddPayee(h, Mem(true, boom = true), "Alice", "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080", "scanned", 86400, 1_800_000_000, chain))
    check(r.getString("result") == "error", "throwing sink is an error, no crash: $r")
    val added = JSONObject(Native.appAddPayee(h, auth, "Alice", "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080", "scanned", 86400, 1_800_000_000, chain))
    check(added.getString("result") == "ok", "add payee: $added")
    val v = JSONObject(Native.appView(h, 1_800_000_000, 1_800_000_000))
    check(v.getJSONArray("payees").length() == 1, "view shows payee")
    val c = JSONObject(Native.appCheck(h, psbt, chain, 1_800_000_000, ""))
    check(c.getString("decision") != "MATCH", "foreign PSBT does not MATCH: ${c.getString("decision")}")
    check(JSONObject(Native.appConfirm(h, Mem(false), psbt, chain, 1_800_000_000, "", "MATCH")).getString("result") == "refused", "confirm refused")
    check(JSONObject(Native.appCancel(h, Mem(false), "00".repeat(32), 1_800_000_000)).getString("result") == "error", "cancel unknown")
    check(JSONObject(Native.appCheck(h, psbt, "{bad json", 1_800_000_000, "")).getString("decision") == "HOLD", "bad chain JSON holds")
    check(JSONObject(Native.appRelease(h, noAuth, "00".repeat(32), chain, 1_800_000_000)).getString("decision") == "HOLD", "unknown release holds")
    check(JSONObject(Native.appReview(h, "00".repeat(32), chain, 1_800_000_000)).getString("decision") == "HOLD", "no summary of an unknown hold")
    check(JSONObject(Native.appObserve(h, noAuth, chain, 1_800_000_000)).getString("result") == "ok", "observe")
    check(JSONObject(Native.appRedisplay(h, noAuth, "00".repeat(32), chain, 1_800_000_000)).getString("decision") == "HOLD", "unknown redisplay holds")
    check(JSONObject(Native.appCheckSigned(h, noAuth, "00".repeat(32), psbt, "", 1_800_000_000)).getString("decision") == "HOLD", "signed return for unknown txid holds")
    val rule = """{"kind":"payment_cap","value":100000}"""
    check(!Native.appLoosens(h, rule, 1_800_000_000, chain) && Native.appLoosens(h, """{"kind":"payment_cap","value":2000000000000}""", 1_800_000_000, chain), "which change is a loosening")
    check(!Native.appLoosens(0L, rule, 1_800_000_000, chain), "no answer from a closed app")
    check(JSONObject(Native.appSetRule(h, noAuth, rule, 1_800_000_000, chain, true)).getString("result") == "error", "rule change refused without auth")
    check(JSONObject(Native.appSetRule(h, auth, rule, 1_800_000_000, chain, true)).getString("result") == "ok", "rule change with auth")
    check(JSONObject(Native.appSetRule(h, auth, "{\"kind\":\"nope\"}", 1_800_000_000, chain, true)).getString("result") == "error", "unknown rule is an error")
    // The Receive screen: works without a sync, and each call takes the next address.
    check(JSONObject(Native.appReceive(h, Mem(false, boom = true), "", 1_800_000_000)).getString("result") == "error", "an unsaved receive address is an error")
    val first = JSONObject(Native.appReceive(h, auth, "", 1_800_000_000))
    check(first.getString("address") == "bcrt1q6rz28mcfaxtmd6v789l9rrlrusdprr9pz3cppk" && !first.isNull("sync_note"), "receive before a sync")
    check(JSONObject(Native.appReceive(h, auth, chain, 1_800_000_000)).getInt("index") == 1, "the next receive address")
    check(JSONObject(Native.appReceive(h, auth, "{bad json", 1_800_000_000)).getString("result") == "error", "bad chain JSON gives no address")
    // Payments created on the phone.
    check(JSONObject(Native.appPayRequest(h, "bitcoin:nonsense")).getString("result") == "error", "a bad payment request is an error")
    check(JSONObject(Native.appBuild(h, "{}", chain, 1_800_000_000)).getString("result") == "error", "an empty payment is not built")
    val move = """{"move":"0014751e76e8199196d454941c45d1b3a323f1433bd6","fee_rate":"2","use_committed":false}"""
    check(JSONObject(Native.appBuild(h, move, chain, 1_800_000_000)).getString("error").contains("Sync the chain"), "no move without a history")
    // Exposed keys: only with the wallet's history, which this chain data lacks.
    check(JSONObject(Native.appExposure(h, chain, 1_800_000_000)).getString("error").contains("Sync the chain"), "no exposed-keys view without a history")
    // The backup check and the recovery card.
    val scanned = JSONObject(Native.appEnrollFrame(h, desc))
    check(scanned.getString("state") == "complete" && scanned.getJSONArray("descriptors").length() == 1, "account scan")
    check(JSONObject(Native.appBackupReset(h)).getString("result") == "ok", "backup reset")
    check(JSONObject(Native.appBackupFrame(h, auth, "abandon abandon about", 1_800_000_000)).getString("state") == "error", "words are refused")
    val b = JSONObject(Native.appBackupFrame(h, Mem(false), desc, 1_800_000_000))
    check(b.getString("state") == "complete" && b.getBoolean("passed") && b.getBoolean("saved"), "backup check passes without auth")
    check(JSONObject(Native.appView(h, 1_800_000_000, 1_800_000_000)).getJSONObject("backup").getBoolean("passed"), "view shows the backup check")
    check(JSONObject(Native.appRecoveryCard(h)).getString("card").contains("Master fingerprint: 73c5da0a"), "recovery card")
    // The running timer: a payee is cooling off, so its count is saved without an unlock.
    check(Native.appTick(h, 5_000) && !Native.appTick(h, -1) && !Native.appTick(0, 5_000), "the timer moves on")
    check(JSONObject(Native.appSaveTimer(h, auth)).getBoolean("saved") && JSONObject(String(auth.last!!.third)).getJSONObject("timer").getLong("count") == 4_000L, "the timer is saved")
    Native.appFree(h)
    val h2 = Native.appOpen(auth.last!!.first, auth.last!!.third, 5_000, "one")
    check(h2 != 0L && JSONObject(Native.appView(h2, 1_800_000_000, 1_800_000_000)).getJSONArray("payees").length() == 1, "reopen from written bytes")
    check(JSONObject(Native.appRemovePayee(h2, noAuth, "Alice", 1_800_000_000)).getString("result") == "error", "remove payee refused without auth")
    check(JSONObject(Native.appRemovePayee(h2, auth, "Alice", 1_800_000_000)).getString("result") == "ok", "remove payee with auth")
    check(JSONObject(Native.appView(h2, 1_800_000_000, 1_800_000_000)).getJSONArray("payees").length() == 0, "view shows payee removed")
    Native.appFree(h2)
    check(Native.appOpen("{\"v\":9}".toByteArray(), null, 1_000, "one") == 0L && Native.lastError().isNotEmpty(), "bad config refused: ${Native.lastError()}")
    trezorSmoke()
    syncSmoke()
    println("ALL OK")
}
