package org.continuon.aegis

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.system.Os
import android.system.OsConstants
import android.util.AtomicFile
import android.util.Base64
import org.json.JSONObject
import java.io.File
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * The sealed state file (phone-verifier.md §4.2, §5.2).
 *
 * One file holds both documents the Rust state writes: the **config**
 * (account, payee book, rules) and the **ledger** (approvals, reservations,
 * timed holds). The whole file is encrypted with AES-256-GCM under a
 * Keystore key that needs no authentication, so the app can read its state
 * and cancel a held payment without an unlock (§5.6).
 *
 * The config also carries an ECDSA P-256 signature from a second Keystore
 * key that needs the owner's biometric or device credential for **every**
 * use. Writing a changed config therefore needs a fresh authentication, and
 * a config whose signature does not verify is refused on load. Both keys are
 * StrongBox-backed where available. A separate Keystore alias records the
 * latest commit generation and ciphertext digest. This detects a file-only
 * rollback while the app's Keystore survives. It is not a hardware counter.
 *
 * The app serializes Vault access. Publication is two-phase: a pending
 * marker for the next generation and digest is created first, then the file
 * is written, synced and read back, then the committed marker replaces the
 * pending one. On open, a pending marker whose digest matches the file is
 * promoted (the write landed but the process died before committing it);
 * any other pending marker is dropped (the write never landed). A rollback
 * to the previous file is accepted only in that window, for a write that was
 * never acknowledged.
 */
class Vault(context: Context) {
    private val file = AtomicFile(File(context.filesDir, "aegis.sealed"))
    private val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    /** The decrypted documents, after the config signature checked out. */
    class Loaded(val config: ByteArray?, val ledger: ByteArray?, internal val sig: ByteArray?)

    @Volatile
    private var current: Loaded = Loaded(null, null, null)

    private var marker: String? = null

    private fun generation(alias: String) = alias.removePrefix(PREFIX).substringBefore('.').toLong()

    private fun latest(): String? = ks.aliases().toList()
        .filter { it.startsWith(PREFIX) }
        .maxByOrNull(::generation)

    private fun checkpoint(n: Long, raw: ByteArray): String =
        "$PREFIX$n." + hex(MessageDigest.getInstance("SHA-256").digest(raw))

    // The freeze lives in Keystore (FROZEN), not in memory, so recovery can
    // verify a restored file without restarting the process.
    private fun freeze(): Nothing {
        if (!ks.containsAlias(FROZEN)) generateKey(FROZEN)
        error("HOLD: stored state is missing or rolled back. Restore the latest sealed file and authenticate recovery.")
    }

    // Called on open and again before commands, including read-only redisplay.
    // An absent file is a clean install only before the first seal.
    private fun checkedBytes(): ByteArray? {
        // A write in this process that landed but failed before its commit
        // marker is finished here, before the freeze decision.
        if (resolvePending()) marker = latest()
        if (latest() != marker) freeze()
        val expected = marker
        if (expected == null) {
            // No commit marker yet. The seal key alone is an interrupted first
            // write (the key is made before the file), never a lost state:
            // once anything is committed a marker always exists.
            if (file.baseFile.exists() || ks.containsAlias(FROZEN)) freeze()
            return null
        }
        if (!file.baseFile.exists()) freeze()
        val raw = file.readFully()
        if (checkpoint(generation(expected), raw) != expected) freeze()
        return raw
    }

    fun currentGeneration(): Long = marker?.let(::generation) ?: 0L

    fun ready(): Boolean = try {
        checkedBytes()
        !ks.containsAlias(FROZEN)
    } catch (_: Exception) {
        false
    }

    /** Recovery never adopts an older or unanchored ledger. Only the latest
     * authenticated snapshot, a new chain import and owner presence qualify. */
    /** [reopened] must reopen the app from the file as it is now; the freeze
     * is lifted only after it succeeds, so a failed reopen can be retried. */
    fun recover(signer: Signature, chain: String, reopened: () -> Boolean) {
        checkedBytes()
        val expected = checkNotNull(marker)
        check(ks.containsAlias(FROZEN))
        val data = "Aegis recovery\n$expected\n$chain".toByteArray()
        signer.update(data)
        val sig = signer.sign()
        val verify = Signature.getInstance(SIG_ALG)
        verify.initVerify(ks.getCertificate(CONFIG_ALIAS).publicKey)
        verify.update(data)
        check(verify.verify(sig))
        checkedBytes()
        check(reopened()) { "The restored state did not open; still frozen." }
        ks.deleteEntry(FROZEN)
        check(ready())
    }

    /** Finish or drop a publication interrupted between the two stores.
     * Returns true when a landed write was promoted. */
    private fun resolvePending(): Boolean {
        val pending = ks.aliases().toList().filter { it.startsWith(PENDING) }
        if (pending.isEmpty()) return false
        var promoted = false
        val committed = latest()
        val nextGen = (committed?.let(::generation) ?: 0L) + 1
        val raw = if (file.baseFile.exists()) file.readFully() else null
        for (p in pending) {
            val name = PREFIX + p.removePrefix(PENDING)
            if (raw != null && checkpoint(nextGen, raw) == name) {
                generateKey(name)
                check(ks.containsAlias(name))
                if (committed != null) runCatching { ks.deleteEntry(committed) }
                promoted = true
            }
            runCatching { ks.deleteEntry(p) }
        }
        return promoted
    }

    fun load(): Loaded {
        resolvePending()
        marker = latest()
        val raw = checkedBytes() ?: return current
        require(raw.size > IV_LEN) { "sealed file truncated" }
        val c = Cipher.getInstance(AES_MODE)
        c.init(Cipher.DECRYPT_MODE, sealKey(), GCMParameterSpec(128, raw, 0, IV_LEN))
        val doc = JSONObject(String(c.doFinal(raw, IV_LEN, raw.size - IV_LEN), Charsets.UTF_8))
        val config = Base64.decode(doc.getString("config"), Base64.NO_WRAP)
        val sig = Base64.decode(doc.getString("sig"), Base64.NO_WRAP)
        val ledger = Base64.decode(doc.getString("ledger"), Base64.NO_WRAP)
        val v = Signature.getInstance(SIG_ALG)
        v.initVerify(ks.getCertificate(CONFIG_ALIAS).publicKey)
        v.update(config)
        check(v.verify(sig)) { "The payee book and rules failed their signature check." }
        current = Loaded(config, ledger, sig)
        return current
    }

    /**
     * A [Native.Sink]. Pass the [Signature] that a just-completed
     * BiometricPrompt unlocked to allow one config write; pass null for
     * ledger-only operations (confirm, hold, release, cancel).
     */
    inner class Writer(private var authed: Signature?) : Native.Sink {
        var error: String? = null
            private set

        override fun write(config: ByteArray, configChanged: Boolean, ledger: ByteArray): Boolean =
            try {
                check(ready()) { "HOLD: ledger continuity requires recovery." }
                val sig: ByteArray = if (configChanged) {
                    val s = authed ?: throw IllegalStateException("Unlock the phone to change the payee book or rules.")
                    authed = null // one authentication, one config write
                    s.update(config)
                    s.sign()
                } else {
                    val cur = current
                    if (cur.config == null || !cur.config.contentEquals(config) || cur.sig == null) {
                        throw IllegalStateException("Config bytes differ from the signed copy.")
                    }
                    cur.sig
                }
                seal(config, sig, ledger)
                current = Loaded(config, ledger, sig)
                true
            } catch (e: Exception) {
                error = e.message ?: e.javaClass.simpleName
                false
            }
    }

    private fun seal(config: ByteArray, sig: ByteArray, ledger: ByteArray) {
        val doc = JSONObject()
            .put("config", Base64.encodeToString(config, Base64.NO_WRAP))
            .put("sig", Base64.encodeToString(sig, Base64.NO_WRAP))
            .put("ledger", Base64.encodeToString(ledger, Base64.NO_WRAP))
            .toString()
            .toByteArray(Charsets.UTF_8)
        val c = Cipher.getInstance(AES_MODE)
        c.init(Cipher.ENCRYPT_MODE, sealKey())
        val iv = c.iv
        check(iv.size == IV_LEN)
        val body = c.doFinal(doc)
        val raw = iv + body
        val next = checkpoint(Math.addExact(currentGeneration(), 1L), raw)
        // Phase one: record the intended generation and digest before the file
        // changes, so an interrupted publication can be finished on open.
        val pending = PENDING + next.removePrefix(PREFIX)
        generateKey(pending)
        check(ks.containsAlias(pending))
        val out = file.startWrite()
        try {
            out.write(raw)
            out.fd.sync()
            file.finishWrite(out)
        } catch (e: Exception) {
            file.failWrite(out)
            runCatching { ks.deleteEntry(pending) }
            throw e
        }
        val dir = Os.open(file.baseFile.parent!!, OsConstants.O_RDONLY, 0)
        try {
            Os.fsync(dir)
        } finally {
            Os.close(dir)
        }
        check(file.readFully().contentEquals(raw)) { "Sealed write did not persist." }
        // A marker is published only after the entire encrypted snapshot.
        // If cleanup is interrupted, latest() still selects the highest one.
        val previous = marker
        generateKey(next)
        check(ks.containsAlias(next))
        marker = next
        runCatching { ks.deleteEntry(pending) }
        if (previous != null) runCatching { ks.deleteEntry(previous) }
    }

    /**
     * Seal a chain-source file (the snapshot, the header store or the server
     * settings; [what] keeps them apart) without authentication, so an edit
     * to the file on disk is refused rather than read: injected spends could
     * otherwise void reservations (§5.2).
     *
     * The data is encrypted under a fresh key, and only that key under the
     * Keystore one: secure hardware is far too slow for megabytes of headers.
     */
    fun sealFile(what: String, plain: ByteArray): ByteArray {
        val aad = what.toByteArray()
        val key = (ks.getKey(CHAIN_ALIAS, null) as? SecretKey) ?: generateKey(CHAIN_ALIAS)
        val once = ByteArray(32).also { SecureRandom().nextBytes(it) }
        return encrypt(key, aad, once) + encrypt(SecretKeySpec(once, "AES"), aad, plain)
    }

    /** The contents of a [sealFile] file, or an exception if it was altered. */
    fun openFile(what: String, raw: ByteArray): ByteArray {
        val aad = what.toByteArray()
        val key = checkNotNull(ks.getKey(CHAIN_ALIAS, null) as? SecretKey) { "chain key missing" }
        require(raw.size > WRAPPED_LEN + IV_LEN) { "file truncated" }
        val once = decrypt(key, aad, raw, 0, WRAPPED_LEN)
        return decrypt(SecretKeySpec(once, "AES"), aad, raw, WRAPPED_LEN, raw.size - WRAPPED_LEN)
    }

    private fun encrypt(key: SecretKey, aad: ByteArray, plain: ByteArray): ByteArray {
        val c = Cipher.getInstance(AES_MODE)
        c.init(Cipher.ENCRYPT_MODE, key)
        c.updateAAD(aad)
        check(c.iv.size == IV_LEN)
        return c.iv + c.doFinal(plain)
    }

    private fun decrypt(key: SecretKey, aad: ByteArray, raw: ByteArray, from: Int, len: Int): ByteArray {
        val c = Cipher.getInstance(AES_MODE)
        c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, raw, from, IV_LEN))
        c.updateAAD(aad)
        return c.doFinal(raw, from + IV_LEN, len - IV_LEN)
    }

    /** Sign the chain-source settings with a Signature a BiometricPrompt just
     * unlocked. The prefix keeps this apart from a config or a recovery. */
    fun signServer(authed: Signature, doc: ByteArray): ByteArray {
        authed.update(SERVER_TAG + doc)
        return authed.sign()
    }

    fun serverSigned(doc: ByteArray, sig: ByteArray): Boolean {
        val v = Signature.getInstance(SIG_ALG)
        v.initVerify((ks.getCertificate(CONFIG_ALIAS) ?: return false).publicKey)
        v.update(SERVER_TAG + doc)
        return v.verify(sig)
    }

    /** A Signature for the config key, to be unlocked by a BiometricPrompt. */
    fun configSigner(): Signature {
        configKey()
        val s = Signature.getInstance(SIG_ALG)
        s.initSign(ks.getKey(CONFIG_ALIAS, null) as PrivateKey)
        return s
    }

    private fun sealKey(): SecretKey {
        (ks.getKey(SEAL_ALIAS, null) as? SecretKey)?.let { return it }
        check(marker == null) { "Missing ledger key." }
        return generateKey(SEAL_ALIAS)
    }

    private fun generateKey(alias: String): SecretKey {
        fun gen(strongBox: Boolean): SecretKey {
            val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
            g.init(
                KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .setIsStrongBoxBacked(strongBox)
                    .build()
            )
            return g.generateKey()
        }
        return try { gen(true) } catch (e: StrongBoxUnavailableException) { gen(false) }
    }

    private fun configKey() {
        if (ks.containsAlias(CONFIG_ALIAS)) return
        fun gen(strongBox: Boolean) {
            val g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE)
            g.initialize(
                KeyGenParameterSpec.Builder(CONFIG_ALIAS, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setUserAuthenticationRequired(true)
                    // Timeout 0: authentication is bound to one signing operation.
                    .setUserAuthenticationParameters(
                        0,
                        KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
                    )
                    // Enrolling a new fingerprint must not destroy the payee book;
                    // the device credential can authenticate anyway.
                    .setInvalidatedByBiometricEnrollment(false)
                    .setIsStrongBoxBacked(strongBox)
                    .build()
            )
            g.generateKeyPair()
        }
        try { gen(true) } catch (e: StrongBoxUnavailableException) { gen(false) }
    }

    companion object {
        private const val KEYSTORE = "AndroidKeyStore"
        private const val SEAL_ALIAS = "aegis.seal.v1"
        private const val PREFIX = "aegis.commit.v1."
        private const val PENDING = "aegis.pending.v1."
        private const val FROZEN = "aegis.recovery.v1"
        private const val CONFIG_ALIAS = "aegis.config.v1"
        private const val CHAIN_ALIAS = "aegis.chain.v1"
        private val SERVER_TAG = "Aegis chain server\n".toByteArray()
        private const val AES_MODE = "AES/GCM/NoPadding"
        private const val SIG_ALG = "SHA256withECDSA"
        private const val IV_LEN = 12
        /** A 32-byte key sealed by [encrypt]: IV, key, 16-byte tag. */
        private const val WRAPPED_LEN = IV_LEN + 32 + 16
    }
}
