package org.continuon.aegis

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.AtomicFile
import android.util.Base64
import org.json.JSONObject
import java.io.File
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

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
 * StrongBox-backed where the phone has StrongBox. This stops another app or a
 * copied file from adding a payee; it does not stop malware with full control
 * of the phone (§8.1), and it does not stop an older sealed file being put
 * back (see README.md, open points).
 *
 * Writes go through [AtomicFile], which syncs before it replaces the old
 * file, so [Writer.write] returns true only once the data is on disk.
 */
class Vault(context: Context) {
    private val file = AtomicFile(File(context.filesDir, "aegis.sealed"))
    private val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    /** The decrypted documents, after the config signature checked out. */
    class Loaded(val config: ByteArray?, val ledger: ByteArray?, internal val sig: ByteArray?)

    @Volatile
    private var current: Loaded = Loaded(null, null, null)

    fun load(): Loaded {
        if (!file.baseFile.exists()) {
            current = Loaded(null, null, null)
            return current
        }
        val raw = file.readFully()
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
        val out = file.startWrite()
        try {
            out.write(iv)
            out.write(body)
            file.finishWrite(out) // fsyncs, then renames over the old file
        } catch (e: Exception) {
            file.failWrite(out)
            throw e
        }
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
        fun gen(strongBox: Boolean): SecretKey {
            val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
            g.init(
                KeyGenParameterSpec.Builder(SEAL_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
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
        private const val CONFIG_ALIAS = "aegis.config.v1"
        private const val AES_MODE = "AES/GCM/NoPadding"
        private const val SIG_ALG = "SHA256withECDSA"
        private const val IV_LEN = 12
    }
}
