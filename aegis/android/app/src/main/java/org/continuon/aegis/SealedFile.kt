package org.continuon.aegis

import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * The format of the chain-source files: the data under a fresh AES-256-GCM
 * key, and that key under [wrap], the Keystore one (secure hardware is far too
 * slow for megabytes of headers). The name of the file's kind is authenticated
 * with both parts, so one kind never opens as another.
 *
 * It uses only javax.crypto, so the JNI smoke test runs this same file.
 */
object SealedFile {
    private const val MODE = "AES/GCM/NoPadding"
    private const val IV = 12
    private const val TAG = 16
    private const val KEY = 32
    private const val WRAPPED = IV + KEY + TAG

    fun seal(wrap: SecretKey, what: String, plain: ByteArray): ByteArray {
        val aad = what.toByteArray()
        val once = ByteArray(KEY).also { SecureRandom().nextBytes(it) }
        // One buffer: the header store can be tens of megabytes.
        val out = ByteArray(WRAPPED + IV + plain.size + TAG)
        encrypt(wrap, aad, once, out, 0)
        encrypt(SecretKeySpec(once, "AES"), aad, plain, out, WRAPPED)
        return out
    }

    /** The data [seal] was given, or an exception if anything was altered. */
    fun open(wrap: SecretKey, what: String, raw: ByteArray): ByteArray {
        val aad = what.toByteArray()
        require(raw.size >= WRAPPED + IV + TAG) { "file truncated" }
        val once = decrypt(wrap, aad, raw, 0, WRAPPED)
        return decrypt(SecretKeySpec(once, "AES"), aad, raw, WRAPPED, raw.size - WRAPPED)
    }

    private fun encrypt(key: SecretKey, aad: ByteArray, plain: ByteArray, out: ByteArray, at: Int) {
        val c = Cipher.getInstance(MODE)
        c.init(Cipher.ENCRYPT_MODE, key)
        val iv = c.iv
        check(iv.size == IV)
        iv.copyInto(out, at)
        c.updateAAD(aad)
        check(c.doFinal(plain, 0, plain.size, out, at + IV) == plain.size + TAG)
    }

    private fun decrypt(key: SecretKey, aad: ByteArray, raw: ByteArray, from: Int, len: Int): ByteArray {
        val c = Cipher.getInstance(MODE)
        c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(8 * TAG, raw, from, IV))
        c.updateAAD(aad)
        return c.doFinal(raw, from + IV, len - IV)
    }
}
