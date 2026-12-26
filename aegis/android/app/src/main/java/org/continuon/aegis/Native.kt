package org.continuon.aegis

/**
 * The hand-written JNI surface of `crates/aegis-jni` (src/ffi.rs).
 *
 * Every decision comes from the Rust checker. Results are JSON strings;
 * PSBT and transaction bytes cross as ByteArray. Handles are freed by their
 * owners exactly once. Calls on one app handle are serialized by a mutex in
 * Rust, and [Aegis] serializes them on this side too.
 */
object Native {
    init {
        System.loadLibrary("aegis_jni")
    }

    /** Durable storage the Rust state commits through (see [Vault.Writer]). */
    interface Sink {
        /**
         * Write both documents as one atomic, synced file. [configChanged]
         * means the payee book, rules or account changed: refuse unless the
         * owner has just authenticated. Return true only once on disk.
         */
        fun write(config: ByteArray, configChanged: Boolean, ledger: ByteArray): Boolean
    }

    /** The connection and header store of one sync (see [ElectrumLink]). */
    interface Link {
        /** Up to [max] bytes; empty when the server closed; null on failure. */
        fun read(max: Int): ByteArray?
        /** Send one request; false on failure. */
        fun write(b: ByteArray): Boolean
        /** Keep the header store for the next sync; false if not on disk. */
        fun save(store: ByteArray): Boolean
    }

    // QR transport (aegis-qr)
    @JvmStatic external fun scannerNew(): Long
    @JvmStatic external fun scannerFree(h: Long)
    @JvmStatic external fun scannerReceive(h: Long, frame: String): String
    @JvmStatic external fun urEncoderNew(psbt: ByteArray, maxFragmentLen: Int): Long
    @JvmStatic external fun urEncoderFree(h: Long)
    @JvmStatic external fun urEncoderNext(h: Long): String
    @JvmStatic external fun bbqrFrames(data: ByteArray, isPsbt: Boolean, maxChars: Int): String

    // Checker and state (aegis-check)
    /** [uptime] is the seconds since the phone started, sleep included ([Aegis.uptime]), [boot] which start ([Aegis.boot]). */
    @JvmStatic external fun appOpen(config: ByteArray?, ledger: ByteArray?, uptime: Long, boot: String): Long
    /** Bring the waits up to [uptime]. Nobody can set that clock, unlike `now` (§3.1). */
    @JvmStatic external fun appTick(h: Long, uptime: Long): Boolean
    /** Save how long the waits have run, so that a restart loses little of it. */
    @JvmStatic external fun appSaveTimer(h: Long, sink: Sink): String
    @JvmStatic external fun lastError(): String
    @JvmStatic external fun appFree(h: Long)
    @JvmStatic external fun appView(h: Long, now: Long, mtp: Long): String
    @JvmStatic external fun appEnroll(h: Long, sink: Sink, descriptor: String, network: String, now: Long): String
    @JvmStatic external fun appCheck(h: Long, psbt: ByteArray, chain: String, now: Long, intended: String): String
    @JvmStatic external fun appConfirm(h: Long, sink: Sink, psbt: ByteArray, chain: String, now: Long, intended: String, shown: String): String
    /** The summary of a payment on hold, for the owner to read before the release (§5.6). Changes nothing. */
    @JvmStatic external fun appReview(h: Long, txid: String, chain: String, now: Long): String
    @JvmStatic external fun appRelease(h: Long, sink: Sink, txid: String, chain: String, now: Long): String
    @JvmStatic external fun appCancel(h: Long, sink: Sink, txid: String, now: Long): String
    @JvmStatic external fun appCheckSigned(h: Long, sink: Sink, txid: String, returned: ByteArray, chain: String, now: Long): String
    @JvmStatic external fun appRedisplay(h: Long, sink: Sink, txid: String, chain: String, now: Long): String
    @JvmStatic external fun appObserve(h: Long, sink: Sink, chain: String, now: Long): String
    @JvmStatic external fun appAddPayee(h: Long, sink: Sink, name: String, address: String, method: String, coolingOff: Long, now: Long, chain: String): String
    @JvmStatic external fun appRemovePayee(h: Long, sink: Sink, name: String, now: Long): String
    @JvmStatic external fun appSetRule(h: Long, sink: Sink, setting: String, now: Long, chain: String, dated: Boolean): String
    @JvmStatic external fun appLoosens(h: Long, setting: String, now: Long, chain: String): Boolean
    /** Each call may use up an address (§4.4): call it only when the owner asks for one. */
    @JvmStatic external fun appReceive(h: Long, sink: Sink, chain: String, now: Long): String
    @JvmStatic external fun appEnrollFrame(h: Long, frame: String): String
    @JvmStatic external fun appExposure(h: Long, chain: String, now: Long): String
    @JvmStatic external fun appPayRequest(h: Long, text: String): String
    @JvmStatic external fun appBuild(h: Long, request: String, chain: String, now: Long): String
    @JvmStatic external fun appBackupReset(h: Long): String
    @JvmStatic external fun appBackupFrame(h: Long, sink: Sink, frame: String, now: Long): String
    @JvmStatic external fun appRecoveryCard(h: Long): String
    @JvmStatic external fun appSyncPlan(h: Long): String
    /** Blocks on the network: call it on a background thread only. */
    @JvmStatic external fun chainSync(plan: String, settings: String, store: ByteArray?, now: Long, link: Link): String
    /** The same, to send a signed transaction the phone built (§3.5). */
    @JvmStatic external fun chainBroadcast(plan: String, settings: String, tx: ByteArray, link: Link): String

    // One session with a Trezor on USB (aegis-trezor). Each call answers with
    // a step (src/trezor.rs), which [TrezorRun] carries out.
    @JvmStatic external fun trezorNew(): Long
    @JvmStatic external fun trezorFree(t: Long)
    @JvmStatic external fun trezorEnroll(t: Long, network: String, kind: String, account: Int): String
    /** Sign the released payment [txid] of [h] (from [appOpen]). It is checked again first, as in [appRedisplay]. */
    @JvmStatic external fun trezorSign(t: Long, h: Long, sink: Sink, txid: String, chain: String, now: Long): String
    @JvmStatic external fun trezorReceive(t: Long, packet: ByteArray): String
    @JvmStatic external fun trezorAddressOnScreen(t: Long): String
    @JvmStatic external fun trezorScreensMatched(t: Long, yes: Boolean): String
    @JvmStatic external fun trezorCancel(t: Long): String
    @JvmStatic external fun trezorDisconnected(t: Long): String
    /** Needs the owner's unlock, as [appEnroll] does. */
    @JvmStatic external fun trezorSave(t: Long, h: Long, sink: Sink, now: Long): String

    @JvmStatic external fun freshChain(chain: String, now: Long): Boolean
    @JvmStatic external fun selfTest(): String
}
