package org.continuon.aegis

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.DialogInterface
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Color
import android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
import android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.provider.Settings
import android.view.Gravity
import android.view.MotionEvent
import android.view.TextureView
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.TextView
import org.json.JSONArray
import org.json.JSONObject
import java.security.Signature

/**
 * The Aegis app: one activity, screens drawn in code.
 *
 * Flow (phone-verifier.md §3.1): scan the wallet's unsigned PSBT, read the
 * summary, Confirm or "Not what I intended". On MATCH the phone shows the
 * PSBT it rebuilt; on WAIT it starts a timed hold. The signer's return is
 * scanned and checked against the approval before it is handed back.
 *
 * The activity never decides anything: every decision, reservation and hold
 * comes from the Rust checker through [Native], and a signing QR is shown only
 * from a `show` result, which the Rust state returns only after the sealed
 * file is written.
 */
class MainActivity : Activity() {
    private val stack = ArrayDeque<() -> Unit>()
    private var camera: CameraScanner? = null
    private var qr: QrDisplay? = null
    private var scanner = 0L

    /** Draws the current screen again after the phone is turned, for one that
     * cannot be asked for twice: a receive address or a backup check's result.
     * Never written to disk: an address kept for longer may have been paid
     * since. */
    internal var kept: (MainActivity.() -> Unit)? = null

    /** Counts shown screens, so a sync that ends late never redraws another. */
    internal var epoch = 0
        private set

    /** False while another app is in front. */
    internal var inFront = false
        private set
    private var homeEpoch = -1

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        shown = this
        guardWindow(window)
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQ_NOTIFY)
        }
        start()
        @Suppress("DEPRECATION", "UNCHECKED_CAST")
        val turned = lastNonConfigurationInstance as (MainActivity.() -> Unit)?
        if (turned != null && Aegis.ready()) go { turned() }
        // A session with a Trezor outlives a turned phone.
        if (TrezorDesk.run != null && Aegis.ready()) go { trezor() }
    }

    private val guard = CoverGuard { toast(CoverGuard.MESSAGE) }

    override fun dispatchTouchEvent(ev: MotionEvent): Boolean = guard.pass(ev) { super.dispatchTouchEvent(it) }

    /** Unlike the saved state, this is also asked for when the phone was
     * turned while the app was in the background. */
    @Deprecated("The replacement, ViewModel, needs androidx.")
    override fun onRetainNonConfigurationInstance(): Any? = kept

    /** Open the stored state and show home, or say why it cannot open. */
    private fun start() {
        if (!Aegis.init(this)) {
            stack.clear()
            fatal(Aegis.openError ?: "Cannot open the stored state.")
            return
        }
        Reminders.scheduleAll(this)
        stack.clear()
        go { home() }
    }

    override fun onPause() {
        super.onPause()
        inFront = false
        camera?.stop()
        // Never resume a cached QR. Showing it again requires a fresh check.
        // A turned phone draws its screen anew by itself.
        if (qr != null && !isChangingConfigurations) resetHome()
    }

    override fun onResume() {
        super.onResume()
        inFront = true
        camera?.start()
        if (epoch == homeEpoch) syncHome()
        // The address's sync may have become a day old meanwhile.
        if (kept != null) show(stack.last())
        // The owner may have just turned notifications on in the settings.
        else if (warned && Reminders.on(this)) show(stack.last())
    }

    override fun onDestroy() {
        stopMedia()
        if (isFinishing) TrezorDesk.close()
        if (shown === this) shown = null
        super.onDestroy()
    }

    @Deprecated("Screen stack predates OnBackInvokedCallback; fine for the debug app.")
    override fun onBackPressed() {
        if (TrezorDesk.back()) return
        if (stack.size > 1) {
            stack.removeLast()
            show(stack.last())
        } else {
            @Suppress("DEPRECATION")
            super.onBackPressed()
        }
    }

    // ------------------------------------------------------------ Navigation

    internal fun go(screen: () -> Unit) {
        stack.addLast(screen)
        show(screen)
    }

    /** Replace the whole stack, for results that must not be backed into. */
    internal fun reset(screen: () -> Unit) {
        stack.clear()
        stack.addLast { home() }
        go(screen)
    }

    /** Back to a home screen with nothing under it, so Back leaves the app. */
    internal fun resetHome() {
        TrezorDesk.left()
        stack.clear()
        go { home() }
    }

    /** Show [screen] in place of the current one. */
    internal fun replace(pages: Int = 1, screen: () -> Unit) {
        repeat(pages) { stack.removeLast() }
        go(screen)
    }

    private fun show(screen: () -> Unit) {
        stopMedia()
        kept = null
        warned = false
        epoch++
        screen()
    }

    private fun stopMedia() {
        camera?.stop(); camera = null
        qr?.stop(); qr = null
        if (scanner != 0L) {
            Native.scannerFree(scanner)
            scanner = 0L
        }
    }

    internal fun page(build: Ui.() -> Unit) {
        val ui = Ui(this)
        ui.build()
        setContentView(ui.scroll())
    }

    private var note: View? = null

    /** A short message at the bottom of the screen, above the keyboard. Drawn
     * in the app's own window: the system draws a real toast in another
     * process, and on Android 11 that counts as covering this app
     * ([CoverGuard]). It goes to the activity on screen now. */
    internal fun toast(s: String) = (shown ?: this).say(s)

    private fun say(s: String) {
        val decor = window.decorView as ViewGroup
        note?.let { decor.removeView(it) }
        val ui = Ui(this)
        val v = TextView(this).apply {
            text = s
            textSize = 15f
            setTextColor(Color.WHITE)
            setBackgroundColor(Color.rgb(0x32, 0x32, 0x32))
            setPadding(ui.dp(16), ui.dp(12), ui.dp(16), ui.dp(12))
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        val below = decor.rootWindowInsets?.getInsets(WindowInsets.Type.ime() or WindowInsets.Type.systemBars())?.bottom ?: 0
        val at = FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.BOTTOM)
        at.setMargins(ui.dp(16), 0, ui.dp(16), below + ui.dp(16))
        decor.addView(v, at)
        note = v
        v.postDelayed({ decor.removeView(v) }, 4_000L + 50 * s.length)
    }

    /** Every dialog goes through here, so that none lacks [GuardedDialog]'s guards. */
    private fun dialog(title: String, message: String, yes: String = "OK", no: String? = null, refuse: () -> Unit = {}, ok: () -> Unit = {}) {
        val d = GuardedDialog(this, message)
        d.setTitle(title)
        d.setButton(DialogInterface.BUTTON_POSITIVE, yes) { _, _ -> ok() }
        if (no != null) d.setButton(DialogInterface.BUTTON_NEGATIVE, no) { _, _ -> refuse() }
        d.show()
    }

    /** Whether this screen shows the warning of [remindersOff]. */
    private var warned = false

    /** On the screens of held payments: without notifications no reminder appears. */
    internal fun remindersOff(ui: Ui) {
        if (Reminders.on(this)) return
        warned = true
        ui.text("Notifications are off for Aegis, so this phone will not remind you of payments on hold. The hold itself still works. Open Payments and holds to check it or cancel.", color = Ui.RED)
        ui.button("Turn on notifications") {
            startActivity(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, packageName))
        }
    }

    /** The owner-facing text of a bridge error: its explanation when it has one
     * (ClockAhead), else the error itself. */
    internal fun errorText(r: JSONObject, fallback: String = "Refused."): String = when {
        r.has("message") && !r.isNull("message") -> r.getString("message")
        r.has("error") && !r.isNull("error") -> r.getString("error")
        else -> fallback
    }

    /** Why a record was not saved. A refusal over the date (§3.1) says what to
     * do about it, which is too long for a toast. */
    private fun notSaved(r: JSONObject, fallback: String = "Refused.") =
        if (r.optString("error") == "ClockBehind") (shown ?: this).dialog(
            "Check the date and the server",
            errorText(r) + "\n\nThe recorded time in this phone's time zone: " + Ui.date(r.getLong("latest_seen")) + ".",
        )
        else toast(errorText(r, fallback))

    private fun fatal(msg: String): Unit = page {
        title("Aegis cannot start")
        text(msg, color = Ui.RED)
        text("Nothing was changed. If the payee book failed its signature check, the stored file was altered outside the app.")
        // A missing or rolled-back file is recoverable in this process: once
        // the latest sealed file is back, opening succeeds and home offers
        // the chain import and authenticated recovery.
        text("If the sealed file was missing or rolled back, put the latest copy back, then try again.")
        button("Try again") { start() }
    }

    // ------------------------------------------------------------ Chain sync (§5.5)

    /**
     * Run [then] once the chain data is at most [maxAge] seconds old. If the
     * sync fails, [then] still runs on the older data unless [must] is set:
     * the checker itself HOLDs when the data is too old. Without a server
     * nothing is synced, so [must] then stops, except on regtest in the debug build
     * (imports).
     * With [must] the age is not read from the phone clock, which anyone
     * holding the phone can set.
     */
    internal fun synced(maxAge: Long, must: Boolean, startOver: Boolean = false, then: () -> Unit) {
        if (!startOver && (if (must) Aegis.chainUptime() else Aegis.chainAge()) <= maxAge) return then()
        if (Aegis.server() == null) {
            // Never set, or the stored settings no longer open.
            if (must && !regtestImport()) toast("Set the Electrum server first, on the Chain and server screen.")
            else then()
            return
        }
        val undone = if (must && maxAge >= 0) "\nNothing was done: this needs a new chain sync." else ""
        go {
            page {
                title("Syncing the chain")
                text("Asking your Electrum server for the newest blocks and checking them.")
                // The stopped sync's callback below runs [then].
                if (!must) button("Go on without it") { ChainSync.cancel() }
                button("Stop") {
                    ChainSync.cancel()
                    onBackPressedCompat()
                    if (undone.isNotEmpty()) toast("Stopped.$undone")
                }
            }
        }
        val at = epoch
        ChainSync.start(if (must) -1 else maxAge, mainExecutor, startOver) { r ->
            if (isDestroyed || epoch != at) return@start
            stack.removeLast()
            show(stack.last())
            if (!r.ok) toast(r.message + undone)
            if (r.ok || !must) then()
        }
    }

    /** Keep the home screen's chain data fresh. After a failure, wait a
     * minute before trying again by itself. */
    private fun syncHome() {
        if (ChainSync.busy || !Aegis.ready() || Aegis.server() == null || Aegis.chainAge() <= FRESH) return
        if (ChainSync.lastError != null && Aegis.now() - ChainSync.lastAttempt in 0..60) return
        ChainSync.start(FRESH, mainExecutor) { if (!isDestroyed && epoch == homeEpoch) resetHome() }
    }

    // ------------------------------------------------------------ Authentication (§4.2)

    /**
     * Ask for the owner's biometric or device credential. With [signer] the
     * prompt unlocks that Signature for exactly one config write; without it
     * the prompt only checks presence (releasing a hold, §5.6). The prompt
     * outlives a turned phone, so [ok] runs on the activity on screen then.
     */
    private fun authenticate(title: String, signer: Signature?, ok: MainActivity.(Signature?) -> Unit) {
        val p = BiometricPrompt.Builder(this)
            .setTitle(title)
            .setAllowedAuthenticators(BIOMETRIC_STRONG or DEVICE_CREDENTIAL)
            .build()
        val cb = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(r: BiometricPrompt.AuthenticationResult) {
                (shown ?: this@MainActivity).ok(r.cryptoObject?.signature)
            }

            override fun onAuthenticationError(code: Int, msg: CharSequence) {
                toast("Not unlocked: $msg")
            }
        }
        if (signer != null) {
            p.authenticate(BiometricPrompt.CryptoObject(signer), CancellationSignal(), mainExecutor, cb)
        } else {
            p.authenticate(CancellationSignal(), mainExecutor, cb)
        }
    }

    /** Run a config write behind a fresh authentication. */
    internal fun withAuth(title: String, op: (Long, Native.Sink) -> String, done: MainActivity.(JSONObject) -> Unit) =
        unlocked(title, { a -> Aegis.config(a, op) }, done)

    /** [withAuth] for a write that `Aegis` wraps itself. */
    private fun unlocked(title: String, op: (Signature) -> JSONObject, done: MainActivity.(JSONObject) -> Unit) {
        val signer = try {
            Aegis.signer()
        } catch (e: Exception) {
            toast("Set a screen lock first: ${e.message}")
            return
        }
        authenticate(title, signer) { s ->
            if (s == null) toast("Authentication did not unlock the key.") else done(op(s))
        }
    }

    // ------------------------------------------------------------ Home

    private fun home() {
        homePage()
        homeEpoch = epoch
        syncHome()
    }

    /** Only the debug build takes an imported regtest chain file ([regtestImport]). */
    private val debugBuild get() = applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0

    private fun regtestImport() = debugBuild && network() == "regtest"

    private fun homePage(): Unit = page {
        val v = Aegis.view()
        val now = Aegis.now()
        title(if (debugBuild) "Aegis (debug build)" else "Aegis")
        text("This build is for test networks. Not for real funds.", color = Ui.AMBER)
        if (!Aegis.ready()) {
            text("HOLD. No signing QR can be released. Recovery requires the latest intact ledger, a chain sync made now and owner authentication.", color = Ui.RED)
            button("Sync the chain") { go { chain() } }
            button("Authenticate recovery") {
                runCatching {
                    authenticate("Recover the latest ledger", Aegis.signer()) { signer ->
                        runCatching { Aegis.recover(checkNotNull(signer)) }
                            .onSuccess { resetHome() }
                            .onFailure { toast(it.message ?: "Recovery refused.") }
                    }
                }.onFailure { toast("Recovery unavailable.") }
            }
            return@page
        }
        if (v.optString("result") == "error") {
            // Never read a failed view as "nothing enrolled".
            text("HOLD. Aegis could not read its state: ${v.optString("error")}", color = Ui.RED)
            button("Try again") { resetHome() }
            return@page
        }
        val enroll = v.optJSONObject("enroll")
        if (enroll == null) {
            text("No account enrolled.", bold = true)
            button("Enroll account") { go { enroll() } }
            return@page
        }
        val net = enroll.getString("network")
        text("Account: ${enroll.getString("kind").uppercase()} on $net", bold = true, color = if (net == "mainnet") Color.BLACK else Ui.AMBER)
        text(Aegis.chainSummary())
        ChainSync.lastError?.let { text("Last sync failed: $it", color = Ui.RED, size = 13f) }
        val held = (0 until v.getJSONArray("approvals").length()).count {
            v.getJSONArray("approvals").getJSONObject(it).getString("status") == "held"
        }
        text("${v.getJSONArray("payees").length()} payees · $held payments on hold")
        gap()
        button("Scan payment from wallet") { go { scan(Purpose.Psbt) } }
        button("Paste or open a PSBT") { go { paste() } }
        button("Create a payment") { go { pay() } }
        button("Receive") { go { receive() } }
        button("Exposed keys") { exposed() }
        button("Payments and holds") { go { approvals() } }
        button("Refused payments") { go { refusals() } }
        button("Payee book") { go { payees() } }
        button("Rules") { go { rules() } }
        button("Chain and server") { go { chain() } }
        button("Account details") { go { enroll() } }
        button("Backup check") { go { backup() } }
        button("About these checks") { go { about() } }
    }

    // ------------------------------------------------------------ About (§8.4)

    /**
     * What is proved and what is tested, for both script types. This lives
     * here, not on the summary screen, which carries no verification badge
     * (§6, §8.4).
     */
    private fun about(): Unit = page {
        title("About these checks")
        text("This app supports P2WPKH (BIP 84) and P2TR key-path (BIP 86) accounts. What follows is the same for both.")
        gap()
        text("Proved in a model", bold = true)
        text("The decision rules (which payment gets MATCH, WAIT, HOLD or REJECT, from its outputs, amounts, fee, caps, chain data and waiting periods) are proved in an abstract Lean model of the checker, for a PSBT that has already been read correctly.")
        gap()
        text("Tested only", bold = true)
        text("These are tested, with no proof: reading the PSBT's bytes, hashing, deriving your addresses (BIP 32), checking the blocks and transactions your Electrum server sends, the check of the signer's signed transaction, and the app's record of approvals, spending caps, reservations and holds.")
        gap()
        text("The code in this app", bold = true)
        text("The checker this app runs is Rust code, tested against the model's vectors and the official BIP test vectors; tests against Bitcoin Core come before the first release. It is not proved equal to the model, in source or as compiled for this phone. A proof of the compiled decision kernel is planned for after version 1.")
        gap()
        text("Not covered", bold = true)
        text("Neither the proofs nor the tests cover the camera, the QR decoder, this screen, your comparison of addresses, the signer or the phone's operating system. An Electrum server cannot fake a confirmed payment without doing the mining work, but it can leave one out; your own server is the best protection. Always compare the address and amount on your signer's screen.")
    }

    // ------------------------------------------------------------ Enrollment (§4.1)

    private fun enroll(initial: String = ""): Unit = page {
        val v = Aegis.view()
        title("Account")
        v.optJSONObject("enroll")?.let {
            text("Enrolled: ${it.getString("network")}", bold = true)
            text(it.getString("descriptor"), mono = true, size = 12f)
            text("Receive address 0, only to compare with the signer: ${it.optString("receive0")}", mono = true, size = 13f)
            text("To be paid, use an address from the Receive screen.", size = 13f)
            text("Re-enrolling needs an empty payee book and no approvals.")
        }
        button("Read it from a Trezor (USB)") { go { trezorEnroll() } }
        text("Or scan the account from your signer (its xpub export), or paste its descriptor with the key origin, for example wpkh([fingerprint/84h/0h/0h]xpub…).")
        val desc = edit("wpkh([…/84h/0h/0h]xpub…)", initial, lines = 3)
        // No real funds yet, in either build type.
        val net = edit("Network: testnet, signet or regtest (no mainnet in this build)", "regtest")
        button("Scan account QR") { go { scan(Purpose.Account) } }
        button("Save (needs unlock)") {
            val d = desc.text.toString()
            val n = net.text.toString().trim()
            if (n == "mainnet") return@button toast("This build is for test networks only.")
            withAuth("Enroll account", { h, s -> Native.appEnroll(h, s, d, n, Aegis.now()) }) { r ->
                if (r.optString("result") == "ok") resetHome() else toast(errorText(r))
            }
        }
    }

    /** A signer that shows several accounts in one code: the owner picks. */
    private fun chooseAccount(found: List<String>, others: List<String>): Unit = page {
        title("Which account?")
        text("The signer showed more than one account. Pick the one your wallet uses.")
        for (d in found) {
            button(if (d.startsWith("tr(")) "Taproot (P2TR)" else "Native SegWit (P2WPKH)") {
                stack.removeLast()
                replace { enroll(d) }
            }
            text(d, mono = true, size = 12f)
        }
        if (others.isNotEmpty()) text("Also in this code, but not supported by Aegis: ${others.joinToString(", ")}.")
    }

    // ------------------------------------------------------------ Scanning

    internal sealed class Purpose {
        object Psbt : Purpose()
        class Signed(val txid: String) : Purpose()
        /** The account to enroll (§4.1). */
        object Account : Purpose()
        /** The account a restored spare signer shows (§4.5). */
        object Backup : Purpose()
        class Text(val got: (String) -> Unit) : Purpose()
    }

    internal fun scan(purpose: Purpose) {
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            pendingScan = purpose
            requestPermissions(arrayOf(Manifest.permission.CAMERA), REQ_CAMERA)
            page { title("Camera permission needed") }
            return
        }
        val ui = Ui(this)
        ui.title(
            when (purpose) {
                is Purpose.Psbt -> "Scan the wallet's PSBT"
                is Purpose.Signed -> "Scan the signer's result"
                is Purpose.Account -> "Scan the signer's account"
                is Purpose.Backup -> "Scan the spare signer's account"
                is Purpose.Text -> "Scan a QR code"
            }
        )
        val account = purpose is Purpose.Account || purpose is Purpose.Backup
        val status = ui.text("Point the camera at the QR code.")
        val tex = TextureView(this)
        ui.add(tex, ui.dp(420))
        when (purpose) {
            is Purpose.Psbt, is Purpose.Signed -> scanner = Native.scannerNew()
            is Purpose.Account, is Purpose.Backup -> Aegis.accountScanReset()
            is Purpose.Text -> {}
        }
        ui.button("Start again") {
            if (scanner != 0L) {
                Native.scannerFree(scanner)
                scanner = Native.scannerNew()
            }
            if (account) Aegis.accountScanReset()
            camera?.resetLast()
            // A completed scan of the wrong kind stopped the camera.
            camera?.let { if (!it.running()) it.start() }
            status.text = "Point the camera at the QR code."
        }
        setContentView(ui.root)
        camera = CameraScanner(this, tex, mainExecutor) { frame ->
            if (purpose is Purpose.Text) {
                camera?.stop()
                purpose.got(frame)
                return@CameraScanner
            }
            // A frame queued before the screen closed the scanner is dropped.
            if (!account && scanner == 0L) return@CameraScanner
            val r = when (purpose) {
                is Purpose.Account -> Aegis.enrollFrame(frame)
                is Purpose.Backup -> Aegis.backupFrame(frame)
                else -> JSONObject(Native.scannerReceive(scanner, frame))
            }
            when (r.getString("state")) {
                "incomplete" -> status.text = "Received ${r.getInt("received")}" +
                    (if (r.isNull("expected")) "" else " of ${r.getInt("expected")}") + " parts…"
                "error" -> status.text = "Frame refused: ${r.getString("error").trimEnd('.')}. Keep scanning, or start again."
                "complete" -> if (purpose is Purpose.Backup) {
                    replace { backupResult(r) }
                } else if (purpose is Purpose.Account) {
                    camera?.stop()
                    val found = r.getJSONArray("descriptors")
                    val others = r.getJSONArray("unsupported").let { o -> List(o.length()) { o.getString(it) } }
                    if (found.length() == 0) {
                        status.text = "Aegis does not support this account type: ${others.joinToString(", ")}. " +
                            "Show the Native SegWit (84h) or Taproot (86h) account on the signer, then start again."
                    } else if (found.length() == 1 && others.isEmpty()) {
                        stack.removeLast()
                        replace { enroll(found.getString(0)) }
                    } else {
                        replace { chooseAccount(List(found.length()) { found.getString(it) }, others) }
                    }
                } else {
                    val bytes = unhex(r.getString("hex"))
                    camera?.stop()
                    when (purpose) {
                        is Purpose.Psbt -> if (r.getString("kind") == "psbt") {
                            stack.removeLast()
                            synced(FRESH, false) { go { summary(bytes, "") } }
                        } else {
                            status.text = "That is not a PSBT. Scan the unsigned PSBT from the wallet."
                        }
                        is Purpose.Signed -> {
                            stack.removeLast()
                            // Not required: this phone's own record of nonces needs no sync.
                            synced(FRESH, false) { go { signedResult(purpose.txid, bytes) } }
                        }
                        else -> {}
                    }
                }
            }
        }.also { it.start() }
    }

    private var pendingScan: Purpose? = null

    override fun onRequestPermissionsResult(code: Int, perms: Array<out String>, results: IntArray) {
        super.onRequestPermissionsResult(code, perms, results)
        if (code == REQ_CAMERA) {
            val p = pendingScan
            pendingScan = null
            if (p != null && results.firstOrNull() == PackageManager.PERMISSION_GRANTED) show { scan(p) } else onBackPressedCompat()
        }
    }

    internal fun onBackPressedCompat() {
        @Suppress("DEPRECATION")
        onBackPressed()
    }

    private fun paste(): Unit = page {
        title("Paste a PSBT")
        text("Base64 or hex, as Bitcoin Core and most wallets export it. Or open a .psbt file.")
        val e = edit("cHNidP8…", lines = 6)
        button("Check") {
            val s = Native.scannerNew()
            val r = JSONObject(Native.scannerReceive(s, e.text.toString().trim()))
            Native.scannerFree(s)
            if (r.optString("state") == "complete" && r.getString("kind") == "psbt") {
                val psbt = unhex(r.getString("hex"))
                synced(FRESH, false) { go { summary(psbt, "") } }
            } else {
                toast("Not a PSBT: ${r.optString("error", r.optString("state"))}")
            }
        }
        button("Open a file") {
            startActivityForResult(
                Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"),
                REQ_OPEN_PSBT,
            )
        }
    }

    @Deprecated("Plain activity result API; fine for the debug app.")
    override fun onActivityResult(code: Int, result: Int, data: Intent?) {
        @Suppress("DEPRECATION")
        super.onActivityResult(code, result, data)
        val uri = data?.data ?: return
        if (result != RESULT_OK) return
        if (code == REQ_SAVE_CARD) return saveCard(uri)
        if (code == REQ_SAVE_REPORT) return saveReport(uri)
        val at = epoch
        // Not on the screen's own thread: the file may be large or far away.
        toast("Reading the file…")
        val on = shown ?: this
        val reading = on.note
        Thread {
            val got = runCatching { checkNotNull(contentResolver.openInputStream(uri)).use { PickedFile.read(it) } }
            val bytes = got.getOrNull()
            val psbt = if (code == REQ_OPEN_PSBT && bytes != null) PickedFile.psbt(bytes) else null
            mainExecutor.execute {
                // It would cover the end of the payment's summary for seconds.
                reading?.let { (on.window.decorView as ViewGroup).removeView(it) }
                when {
                    // The owner has gone on to another screen meanwhile.
                    isDestroyed || epoch != at -> {}
                    got.isFailure -> toast("Cannot read that file.")
                    bytes == null || (code == REQ_OPEN_PSBT && PickedFile.tooLarge(bytes)) -> toast("That file is too large.")
                    code == REQ_OPEN_PSBT -> if (psbt == null) toast("Not a PSBT file.") else synced(FRESH, false) { go { summary(psbt, "") } }
                    code == REQ_OPEN_CHAIN && regtestImport() -> {
                        val err = Aegis.importChain(String(bytes))
                        toast(err ?: "Chain state imported.")
                        show { chain() }
                    }
                }
            }
        }.start()
    }

    // ------------------------------------------------------------ Summary (§6)

    internal fun summary(psbt: ByteArray, intended: String): Unit = page {
        val s = Aegis.check(psbt, intended)
        // What the payment had to be, for the evidence (§7 step 1).
        if (intended.isNotEmpty()) s.put("intended", JSONObject(intended))
        val decision = s.getString("decision")
        title(decision)
        val findings = s.optJSONArray("findings") ?: JSONArray()
        for (i in 0 until findings.length()) text(findings.getString(i), color = Ui.decisionColor(decision))
        val built = built(intended)
        if (built && decision == "REJECT") {
            text("Something changed since this phone built the payment, such as a payee you removed or a new address of yours that your wallet used meanwhile. Build it again.", color = Ui.RED)
        } else if (s.optBoolean("tampering")) {
            text(TAMPERING, color = Ui.RED)
            saveEvidence(psbt, s, "tampering")
        }
        if (!s.has("outputs")) {
            button("Back") { onBackPressedCompat() }
            return@page
        }
        paid(s)
        if (!s.isNull("release_time")) {
            text("If you confirm, the payment is held until at least ${Ui.time(s.getLong("release_time"))}. You can cancel it any time before then.", color = Ui.AMBER)
        }
        details(s)
        gap()
        // The intent as typed now, or null with the reason it is not usable.
        var typed: () -> Pair<String?, String?> = { intended to null }
        val request = if (built || intended.isEmpty()) null else JSONObject(intended).takeIf { it.has("script") }
        if (request != null) requested(this, psbt, request)
        else if (!built) {
            text("Optional: the payment you meant to make. A different amount or payee is then REJECT.", size = 13f)
            val payee = edit("Payee name", intendedField(intended, "payee"))
            val amount = edit("Amount in sats", intendedField(intended, "sats"), number = true)
            typed = typed@{
                val name = payee.text.toString().trim()
                val sats = amount.text.toString().trim()
                if (name.isEmpty() && sats.isEmpty()) return@typed "" to null
                val n = sats.toLongOrNull()
                if (name.isEmpty() || n == null || n <= 0) return@typed null to "Give both a payee name and a whole, positive amount in sats, or clear both."
                JSONObject().put("payee", name).put("sats", n).toString() to null
            }
            button("Check against this amount") {
                val (i, why) = typed()
                if (i == null) return@button toast(why!!)
                stack.removeLast()
                go { summary(psbt, i) }
            }
            button("Scan the payment request instead") { scanRequest(psbt) }
        }
        gap()
        val canConfirm = (decision == "MATCH" || decision == "WAIT") && s.isNull("relay_error")
        button(if (decision == "WAIT") "Confirm and start the hold" else "Confirm", canConfirm) {
            // Confirm only what this summary checked: an edited intent is
            // checked first, never dropped or confirmed unseen.
            val (i, why) = typed()
            when {
                i == null -> toast(why!!)
                i != intended ->
                    toast("You changed the payee or amount. Tap \"Check against this amount\" first.")
                else -> synced(Aegis.DATED, true) { confirm(psbt, intended, decision) }
            }
        }
        if (!built) reportOffer(this@MainActivity, s)
        button("Not what I intended") { if (built) resetHome() else notIntended(psbt, s) }
    }

    /** Built on this phone (§3.5): the instruction came with the payment from
     * Rust, or says it is a move (§4.6), and no computer took part. Another
     * amount is another payment. */
    private fun built(intended: String) = intended.isNotEmpty() && JSONObject(intended).let { it.optBoolean("built") || it.opt("move").let { m -> m == true || m is String } }

    private fun intendedField(intended: String, k: String): String =
        if (intended.isEmpty()) "" else JSONObject(intended).opt(k)?.toString() ?: ""

    private fun confirm(psbt: ByteArray, intended: String, shown: String) {
        val r = Aegis.confirm(psbt, intended, shown)
        when (r.optString("result")) {
            "changed" -> {
                toast(errorText(r))
                stack.removeLast()
                go { summary(psbt, intended) }
            }
            "show" -> {
                Reminders.scheduleAll(this) // it counts for the limits from now on
                reset { relay(r.getString("txid"), unhex(r.getString("relay_psbt"))) }
            }
            "held" -> {
                val txid = r.getString("txid")
                Reminders.notify(this, txid)
                Reminders.scheduleAll(this)
                reset { held(txid) }
            }
            "refused" -> if (built(intended)) replace { summary(psbt, intended) } else {
                if (intended.isNotEmpty()) r.put("intended", JSONObject(intended))
                refused(r, psbt)
            }
            else -> notSaved(r, "Not confirmed.")
        }
    }

    private fun refused(r: JSONObject, proposal: ByteArray? = null) {
        val reasons = r.optJSONArray("findings")?.join(" ") ?: errorText(r)
        if (r.optBoolean("built") && r.optBoolean("tampering")) {
            // §3.5: no computer took part. It may have reached the network already.
            dialog("Payment refused", "Something changed since this phone built the payment, such as a payee you removed or a new address of yours that your wallet used since. If your signer already signed it, check whether it reached the network before you pay again.\n$reasons")
        } else if (r.optBoolean("tampering")) {
            saveEvidence(proposal ?: unhex(r.getString("proposal")), r, "tampering")
            dialog("Payment refused", "$TAMPERING\n$reasons\nA record is under \"Refused payments\" on the home screen.")
        } else if (r.optBoolean("shared_change")) {
            // §5.3: another approved payment used the change address. Too long for a toast.
            dialog("Payment refused", reasons)
        } else {
            toast("${r.optString("decision")}: $reasons")
        }
    }

    private fun notIntended(psbt: ByteArray, s: JSONObject) {
        dialog(
            "Discard this payment?",
            "Nothing was reserved or shown to the signer. If you did not ask the computer for this payment, treat the computer as compromised and do not approve anything on the hardware wallet for it.",
            "Discard, computer may be compromised",
            "Discard",
            refuse = { saveEvidence(psbt, s, "not-intended"); resetHome() },
        ) { saveEvidence(psbt, s, "not-intended-compromised"); resetHome() }
    }

    /** §7 step 4: keep the rejected bytes and the reason, for export. */
    internal fun saveEvidence(psbt: ByteArray, s: JSONObject, why: String) {
        val kept = runCatching { Aegis.keep(why, JSONObject().put("why", why).put("psbt", hex(psbt)).put("summary", s)) }
        if (kept.isFailure) toast("No record was kept: ${kept.exceptionOrNull()?.message}")
    }

    private fun held(txid: String): Unit = page {
        title("Payment on hold")
        val a = Reminders.findApproval(txid)
        if (a == null) {
            text("This payment is no longer held.")
            return@page
        }
        text("Nothing has been shown to the signer. The hold ends ${Ui.time(a.getLong("release_at"))} at the earliest." + (if (Reminders.on(this@MainActivity)) " The phone will remind you before then." else "") + " $PHONE_OFF")
        remindersOff(this)
        text("Scammers often push for urgent payments. If anyone is rushing you, cancel.", color = Ui.AMBER)
        button("Cancel payment") { cancel(txid) }
        button("Home") { resetHome() }
    }

    internal fun cancel(txid: String) {
        val r = Aegis.ledger { h, s -> Native.appCancel(h, s, txid, Aegis.now()) }
        if (r.optString("result") == "ok") {
            Reminders.dismiss(this, txid)
            toast("Payment cancelled.")
            reset { approvals() }
        } else {
            toast(r.optString("error", r.toString()))
            refreshApprovals()
        }
    }

    /** After a refusal the ledger may have changed (a spend voided an
     * approval, or recovery is needed): never leave stale buttons up. */
    private fun refreshApprovals() {
        if (!Aegis.ready()) resetHome() else reset { approvals() }
    }

    // ------------------------------------------------------------ Relay (§3.1) and the signer's return (§5.4)

    private fun relay(txid: String, psbt: ByteArray) {
        if (!Aegis.ready()) return resetHome()
        val ui = Ui(this)
        ui.title("Scan this with your signer")
        ui.text("Only this PSBT goes to the signer. Check the signer's screen shows the same address and amount.")
        val list = Aegis.view().optJSONArray("approvals") ?: JSONArray()
        val approval = (0 until list.length()).map { list.getJSONObject(it) }.find { it.getString("txid") == txid }
        ui.brief(approval?.optJSONArray("brief"))
        // A transfer to yourself records no debit.
        approval?.getLong("debit")?.takeIf { it > 0 }?.let { ui.text("Total leaving the wallet, with the fee: ${Ui.sats(it)}") }
        val img = ImageView(this)
        ui.add(img, ui.dp(360))
        val d = QrDisplay(img)
        qr = d
        if (!d.showUr(psbt)) toast("Too large for a BC-UR QR. Try BBQr.")
        ui.button("Show as BBQr (Coldcard Q)") { if (!d.showBbqr(psbt, true)) toast("Too large for BBQr.") }
        ui.button("Show as BC-UR") { if (!d.showUr(psbt)) toast("Too large for a BC-UR QR.") }
        ui.button("Sign with a Trezor (USB)") {
            // Waiting for a Trezor can take long. Back must not find this QR then.
            reset { approvals() }
            trezorSign(txid)
        }
        ui.button("Scan the signer's result") { reset { scan(Purpose.Signed(txid)) } }
        ui.button("Home") { resetHome() }
        setContentView(ui.scroll())
    }

    internal fun signedResult(txid: String, returned: ByteArray): Unit = page {
        val r = Aegis.checkSigned(txid, returned)
        val decision = r.getString("decision")
        title(if (decision == "MATCH") "Signed transaction checks out" else decision)
        findings(r)
        if (r.optBoolean("tampering")) {
            text(TAMPERING, color = Ui.RED)
            saveEvidence(returned, r.put("txid", txid), "signed-return")
        }
        if (decision != "MATCH" || r.isNull("tx")) {
            text(r.optString("advice", "Do not broadcast it."), color = Ui.RED)
            reportOffer(this@MainActivity, r)
            return@page
        }
        text(r.getString("history_note"), color = if (r.getBoolean("history_gap")) Ui.AMBER else Color.BLACK)
        val tx = r.getString("tx")
        if (r.optBoolean("built")) sendOffer(this, txid, returned)
        else text("Aegis sends only payments it created. Hand the transaction back to your wallet to send it.")
        text(tx, mono = true, size = 10f)
        val img = ImageView(this@MainActivity)
        add(img, dp(360))
        qr = QrDisplay(img).also { it.showBbqr(unhex(tx), false) }
        button("Copy hex") {
            getSystemService(ClipboardManager::class.java)!!.setPrimaryClip(ClipData.newPlainText("signed transaction", tx))
            toast("Copied.")
        }
        button("Share") {
            startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, tx), "Send transaction"))
        }
    }

    // ------------------------------------------------------------ Payments and holds (§5.6)

    internal fun approvals(): Unit = page {
        val now = Aegis.now()
        title("Payments and holds")
        val view = Aegis.view()
        if (view.optString("result") == "error") {
            text("HOLD. Aegis could not read its state: ${view.optString("error")}", color = Ui.RED)
            return@page
        }
        val a = view.getJSONArray("approvals")
        if (a.length() == 0) text("No approved payments in the last 30 days.")
        if ((0 until a.length()).any { a.getJSONObject(it).getString("status") == "held" }) remindersOff(this)
        for (i in 0 until a.length()) {
            val p = a.getJSONObject(i)
            val txid = p.getString("txid")
            gap()
            brief(p.optJSONArray("brief"))
            // A transfer to yourself records no debit, though its fee leaves the wallet.
            val debit = p.getLong("debit").takeIf { it > 0 }?.let { "Debit ${Ui.sats(it)} · " } ?: ""
            text("${debit}confirmed ${Ui.time(p.getLong("confirmed_at"))}", size = 13f)
            if (p.getString("status") == "held") {
                val release = p.getLong("release_at")
                text("On hold until at least ${Ui.time(release)}", color = Ui.AMBER)
                button("Cancel payment") { cancel(txid) }
                val blocked = p.optBoolean("cancel_only")
                if (blocked) text("Instruction unavailable. Cancel this hold to free its reservation.", color = Ui.RED)
                button(if (now >= release) "Review and release" else "Show the full summary", !blocked) { review(txid) }
            } else {
                text(when (p.getString("status")) {
                    "voided" -> "Released, then replaced on chain"
                    "mined" -> if (p.optBoolean("exposed")) "Released, then confirmed on chain" else "Confirmed on chain while on hold (no signing QR was shown)"
                    else -> "Released to the signer"
                }, size = 13f)
                button("Show signing QR again", p.getBoolean("signable")) { reshow(txid) }
                button("Sign with a Trezor (USB)", p.getBoolean("signable")) { trezorSign(txid) }
                button("Scan the signer's result", p.getBoolean("signable")) { go { scan(Purpose.Signed(txid)) } }
            }
        }
    }

    /** The owner has just read the summary again ([review]). If the sync changed
     * the decision, show that and ask for no unlock. */
    internal fun release(txid: String) = synced(RELEASE_FRESH, true) {
        if (!releasable(Aegis.review(txid))) return@synced refreshed(txid)
        val generation = Aegis.generation()
        authenticate("Release held payment", null) {
            val r = Aegis.release(txid, generation)
            when (r.optString("result")) {
                "show" -> {
                    Reminders.dismiss(this, txid) // no longer on hold
                    reset { relay(txid, unhex(r.getString("relay_psbt"))) }
                }
                "too_early" -> toast("Not yet: on hold until at least ${Ui.time(r.getLong("release_at"))}. $PHONE_OFF")
                "refused" -> { refused(r); refreshApprovals() }
                else -> { toast(r.optString("error", r.toString())); refreshApprovals() }
            }
        }
    }

    /** Recheck a previously exposed approval against current rules and chain. */
    internal fun reshow(txid: String) = synced(FRESH, false) { showAgain(txid) }

    private fun showAgain(txid: String) {
        val chain = Aegis.chainJson() ?: return toast("Sync the chain first.")
        val r = Aegis.ledger { h, s -> Native.appRedisplay(h, s, txid, chain, Aegis.now()) }
        when (r.optString("result")) {
            "show" -> go { relay(txid, unhex(r.getString("relay_psbt"))) }
            else -> notShown(r)
        }
    }

    /** A released payment that no longer passes its checks. */
    internal fun notShown(r: JSONObject) {
        if (r.optString("result") == "refused") refused(r) else toast(r.optString("error", r.toString()))
        refreshApprovals()
    }

    // ------------------------------------------------------------ Payee book (§4.2)

    private fun payees(): Unit = page {
        title("Payee book")
        val view = Aegis.view()
        if (view.optString("result") == "error") {
            text("HOLD. Aegis could not read its state: ${view.optString("error")}", color = Ui.RED)
            return@page
        }
        val p = view.getJSONArray("payees")
        val now = Aegis.now()
        for (i in 0 until p.length()) {
            val e = p.getJSONObject(i)
            val name = e.getString("name")
            gap()
            text(name, bold = true)
            val addrs = e.getJSONArray("addresses")
            for (j in 0 until addrs.length()) {
                val a = addrs.getJSONObject(j)
                text(if (a.isNull("address")) "(no address)" else a.getString("address"), mono = true, size = 13f)
                if (!a.getBoolean("usable")) {
                    text("Unusable: Bitcoin has not activated this address type, so anyone could take coins sent there. Aegis refuses every payment to it. Ask $name for another address.", color = Ui.RED, size = 13f)
                    continue
                }
                val until = a.getLong("cooling_until")
                if (until > now) text("New: payments wait until at least ${Ui.time(until)}", color = Ui.AMBER, size = 13f)
            }
            text(payeeCaps(e), size = 13f)
            button("Limits for $name") { go { payeeLimits(name) } }
            button("Remove $name (needs unlock)") {
                withAuth("Remove $name", { h, s -> Native.appRemovePayee(h, s, name, Aegis.now()) }) { r ->
                    if (r.optString("result") == "ok") {
                        // Removing a payee cancels its holds: say so, and drop their reminders.
                        val cancelled = r.optJSONArray("cancelled")
                        for (k in 0 until (cancelled?.length() ?: 0)) Reminders.dismiss(this@MainActivity, cancelled!!.getString(k))
                        Reminders.scheduleAll(this@MainActivity)
                        if ((cancelled?.length() ?: 0) > 0) toast("Removed $name and cancelled ${cancelled!!.length()} held payment(s) to them.")
                        show { payees() }
                    } else toast(errorText(r))
                }
            }
        }
        gap()
        button("Add payee by scanning their QR") {
            synced(FRESH, true) { go { scan(Purpose.Text { s -> stack.removeLast(); go { addPayee(s, "scanned") } }) } }
        }
        button("Add payee by typing") { synced(FRESH, true) { go { addPayee("", "typed") } } }
    }

    private fun addPayee(address: String, method: String): Unit = page {
        title("New payee")
        text("A new payee or address can be paid only after a cooling-off period of at least 24 hours. Payments to it before then are held. $PHONE_OFF", color = Ui.AMBER)
        val name = edit("Name (an existing name adds an address to that payee)")
        val addr = edit("Address", address)
        // Only the typed path asks for the out-of-band check, so a scanned
        // address cannot be changed here.
        addr.isEnabled = method == "typed"
        val hours = edit("Cooling-off in hours (at least 24)", "24", number = true)
        val confirm = if (method == "typed") {
            text("Typed addresses: read the first and last eight characters to the payee by phone or in person, and tick when they match.", size = 13f)
            android.widget.CheckBox(this@MainActivity).also {
                it.text = "Confirmed with the payee out of band"
                add(it)
            }
        } else null
        button("Show first and last eight") {
            val a = addr.text.toString().trim()
            if (a.length >= 16) toast("${a.take(8)} … ${a.takeLast(8)}")
        }
        button("Save (needs unlock)") {
            if (confirm != null && !confirm.isChecked) return@button toast("Confirm the address with the payee first.")
            val h = (hours.text.toString().toLongOrNull() ?: 0L).coerceAtLeast(24L)
            val n = name.text.toString()
            val a = addr.text.toString()
            unlocked("Add payee $n", { s -> Aegis.addPayee(s, n, a, method, h * 3600) }) { r ->
                if (r.optString("result") == "ok") {
                    Reminders.scheduleAll(this)
                    reset { payees() }
                } else notSaved(r)
            }
        }
    }

    // ------------------------------------------------------------ Rules (§4.3)

    private fun rules(): Unit = page {
        val v = Aegis.view()
        if (v.optString("result") == "error") {
            text("HOLD. Aegis could not read its state: ${v.optString("error")}", color = Ui.RED)
            return@page
        }
        val r = v.getJSONObject("rules")
        title("Rules")
        text("Tightening applies at once. Loosening needs a chain sync from the last hour and takes effect after 24 hours. $PHONE_OFF", size = 13f)
        for ((k, label) in CAPS) {
            text(label, bold = true)
            val e = edit(label, r.getLong(k).toString(), number = true)
            button("Save $label (needs unlock)") {
                val value = e.text.toString().toLongOrNull() ?: return@button toast("Enter a number.")
                setRule(JSONObject().put("kind", k).put("value", value))
            }
        }
        val rbf = r.getBoolean("allow_rbf")
        val pending = v.getJSONArray("pending")
        val waits = (0 until pending.length()).any { pending.getJSONObject(it).getJSONObject("setting").getString("kind") == "allow_rbf" }
        // While allowing it waits, the button drops that. Asking again would start the 24 hours over.
        val label = if (rbf) "Disallow replace-by-fee" else if (waits) "Keep replace-by-fee disallowed" else "Allow replace-by-fee"
        button("$label (needs unlock)") {
            setRule(JSONObject().put("kind", "allow_rbf").put("value", !rbf && !waits))
        }
        button("Address windows") { go { windows() } }
        text("Limits for one payee are in the payee book.", size = 13f)
        waiting(v)
    }

    /** Only a loosening needs a sync: a tightening applies at once. [back] is
     * the page it was set on, drawn again with the new value, on the activity
     * on screen then: the phone may be turned during the unlock. */
    internal fun setRule(setting: JSONObject, back: MainActivity.() -> Unit = { rules() }) {
        if (Aegis.loosens(setting)) synced(Aegis.DATED, true) { saveRule(setting, back) } else saveRule(setting, back)
    }

    private fun saveRule(setting: JSONObject, back: MainActivity.() -> Unit) {
        unlocked("Change a rule", { a -> Aegis.setRule(a, setting) }) { r ->
            if (r.optString("result") == "ok") {
                val at = r.getLong("effective_at")
                if (at > Aegis.now()) Reminders.scheduleAll(this)
                toast(if (at > Aegis.now()) "Takes effect ${Ui.time(at)} at the earliest." else "Applied.")
                show { back() }
            } else {
                notSaved(r)
            }
        }
    }

    // ------------------------------------------------------------ Chain source (§5.5)

    internal fun network(): String? = Aegis.enrolledNetwork()

    private fun chain(): Unit = page {
        title("Chain and server")
        text(Aegis.chainSummary())
        ChainSync.lastError?.let { text("Last sync failed: $it", color = Ui.RED) }
        val s = Aegis.server()
        if (s == null) {
            text("No server set. Aegis needs an Electrum server to know the newest blocks and which of your addresses are used.")
        } else {
            text("Server: ${s.endpoint} (${s.network})", mono = true, size = 13f)
            s.endpoint.pin?.let { text("Accepted certificate: ${it.chunked(4).joinToString(" ")}", mono = true, size = 11f) }
            s.checkpoint?.let { text("Checkpoint: $it", mono = true, size = 11f) }
            button("Sync now") { syncNow() }
            button("Start over from the checkpoint") {
                ask(
                    "Start over from the checkpoint?",
                    "Aegis fetches the blocks again from ${s.endpoint} and, if that works, replaces the ones it stored. Until then it holds every payment. Do this only if you trust this server more than the one before: the stored blocks protect you from a dishonest server that shows fewer.",
                    "Start over",
                ) { ChainSync.cancel(); syncNow(startOver = true) }
            }
        }
        button(if (s == null) "Set a server" else "Change the server") { go { server(s) } }
        text("Aegis checks the proof of work of every block after its checkpoint, and that each confirmed payment is in a block. A server can still leave payments out, and it learns your addresses. Your own server avoids both.", size = 13f)
        if (!regtestImport()) return@page
        gap()
        text("Regtest only", bold = true)
        text("Without a server, you can import a chain-state JSON (format in aegis/android/README.md). It is trusted as it is.", size = 13f)
        val e = edit("{\"tip\": …}", lines = 6)
        button("Save") {
            val err = Aegis.importChain(e.text.toString())
            toast(err ?: "Saved.")
            if (err == null) show { chain() }
        }
        button("Open a file") {
            startActivityForResult(
                Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"),
                REQ_OPEN_CHAIN,
            )
        }
    }

    /** Always syncs, also while frozen: recovery needs a sync made since. */
    private fun syncNow(startOver: Boolean = false) = synced(-1, true, startOver) {
        toast("Synced.")
        // Home is where recovery continues; otherwise stay on this screen.
        if (!Aegis.ready()) resetHome()
    }

    private fun server(old: Server?): Unit = page {
        title("Electrum server")
        val net = network()
        if (net == null) {
            text("Enroll an account first.")
            return@page
        }
        text("For your $net account. Best is a server you run. A public one works too, but it learns your addresses.")
        val addr = edit("ssl://host:port", old?.endpoint?.toString() ?: "")
        text("Use ssl:// for an encrypted connection. tcp:// is not encrypted: use it only for a server on this phone, your own network or a VPN.", size = 13f)
        text("Optional", bold = true)
        val cp = edit("Checkpoint as height:blockhash (empty: built in)", old?.checkpoint ?: "")
        text("Aegis believes the block you name here. Take it only from a node you run.", size = 13f)
        val birth = edit("Block height of the wallet's first use (only for an old wallet)", old?.birthHeight?.toString() ?: "", number = true)
        button("Connect and save (needs unlock)") {
            val e = Endpoint.parse(addr.text.toString())
                ?: return@button toast("Give the server as ssl://host:port or tcp://host:port.")
            val c = cp.text.toString().trim().lowercase().ifEmpty { null }
            if (c != null && !CHECKPOINT.matches(c)) return@button toast("The checkpoint must be a height, a colon and a 64-character block hash.")
            val b = birth.text.toString().trim()
            val height = b.toLongOrNull()
            if (b.isNotEmpty() && height == null) return@button toast("The block height must be a number.")
            toast("Connecting…")
            ChainSync.cancel() // a sync with the old server must not hold this up
            val at = epoch
            ChainSync.probe(e, mainExecutor) { r ->
                if (isDestroyed || epoch != at) return@probe
                r.onFailure { toast("No connection: ${it.message ?: it.javaClass.simpleName}") }
                r.onSuccess { unknown ->
                    fun save(x: Endpoint) = saveServer(Server(x, net, c, height))
                    when {
                        unknown != null -> ask(
                            "Is this your server's certificate?",
                            "This phone cannot tell whether it reached ${e.host}: no authority it knows vouches for this certificate and this name. That is normal only for a server you run with a certificate you made.\n\n" +
                                "If this is a public server, or it connected before without this question, someone may be intercepting the connection. Then choose Cancel.\n\n" +
                                "Accept only if this SHA-256 fingerprint is the same as the one you read on the server itself:\n\n" +
                                unknown.chunked(4).joinToString(" "),
                            "Same, accept it",
                        ) { save(e.copy(pin = unknown)) }
                        !e.tls -> ask(
                            "Not encrypted",
                            "Anyone on the way to ${e.host} can see which addresses you own, and can hold back new blocks. Use this only on your own network or a VPN.",
                            "Use it anyway",
                        ) { save(e) }
                        else -> save(e)
                    }
                }
            }
        }
    }

    private fun ask(title: String, message: String, yes: String, ok: () -> Unit) {
        dialog(title, message, yes, "Cancel", ok = ok)
    }

    private fun saveServer(s: Server) {
        val signer = try {
            Aegis.signer()
        } catch (e: Exception) {
            return toast("Set a screen lock first: ${e.message}")
        }
        authenticate("Set the Electrum server", signer) { a ->
            if (a == null) return@authenticate toast("Authentication did not unlock the key.")
            runCatching { Aegis.setServer(a, s) }
                .onFailure { toast("Not saved: ${it.message}") }
                .onSuccess {
                    reset { chain() }
                    syncNow()
                }
        }
    }

    companion object {
        /** The activity the owner sees: a new one after the phone is turned. */
        private var shown: MainActivity? = null
        /** Every wait also runs on the time since the phone started (§3.1). */
        internal const val PHONE_OFF = "Time while the phone is switched off does not count."
        internal const val TAMPERING = "Do not approve this payment on the signer. Treat the computer as compromised."
        /** The wallet-wide caps of the Rules screen: setting and label. */
        internal val CAPS = listOf(
            "fee_rate_cap" to "Fee rate cap (sat/vB)",
            "fee_cap" to "Fee cap (sats)",
            "payment_cap" to "Per-payment cap (sats)",
            "day_cap" to "24-hour cap (sats)",
            "month_cap" to "30-day cap (sats)",
        )
        private val CHECKPOINT = Regex("[0-9]{1,9}:[0-9a-f]{64}")
        /** Sync again before a check when the data is older than this (§5.5
         * allows an hour for locktimes and a day otherwise). */
        internal const val FRESH = 600L
        /** §5.6: a release checks against a chain synced for it. */
        internal const val RELEASE_FRESH = 60L
        private const val REQ_CAMERA = 1
        private const val REQ_NOTIFY = 2
        private const val REQ_OPEN_PSBT = 3
        private const val REQ_OPEN_CHAIN = 4
        internal const val REQ_SAVE_CARD = 5
        internal const val REQ_SAVE_REPORT = 6
    }
}
