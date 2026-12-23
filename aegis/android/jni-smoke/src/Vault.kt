package org.continuon.aegis

import android.content.Context
import java.io.File
import java.security.KeyPairGenerator
import java.security.Signature
import javax.crypto.spec.SecretKeySpec

/**
 * Stands in for the app's Vault.kt, which needs the Android Keystore: the
 * same members with plain files, a software key and no owner's unlock.
 */
class Vault(context: Context) {
    class Loaded(val config: ByteArray?, val ledger: ByteArray?)

    private val config = File(context.filesDir, "config")
    private val ledger = File(context.filesDir, "ledger")
    private val key = SecretKeySpec(ByteArray(32) { 7 }, "AES")
    private var generation = 0L

    fun load() = if (config.exists()) Loaded(config.readBytes(), ledger.readBytes()) else Loaded(null, null)
    fun currentGeneration() = generation
    fun ready() = true
    fun recover(signer: Signature, chain: String, reopened: () -> Boolean): Unit = error("not used here")

    inner class Writer(@Suppress("UNUSED_PARAMETER") authed: Signature?) : Native.Sink {
        val error: String? = null
        override fun write(config: ByteArray, configChanged: Boolean, ledger: ByteArray): Boolean {
            this@Vault.config.writeBytes(config)
            this@Vault.ledger.writeBytes(ledger)
            generation++
            return true
        }
    }

    fun sealFile(what: String, plain: ByteArray) = SealedFile.seal(key, what, plain)
    fun openFile(what: String, raw: ByteArray) = SealedFile.open(key, what, raw)
    fun configSigner(): Signature = Signature.getInstance("SHA256withECDSA")
        .apply { initSign(KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair().private) }
    fun signServer(authed: Signature, doc: ByteArray): ByteArray = authed.run { update(doc); sign() }
    fun serverSigned(doc: ByteArray, sig: ByteArray) = true
}
