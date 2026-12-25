package org.continuon.aegis

import android.content.Context
import java.io.File
import java.security.KeyPairGenerator
import java.security.Signature
import javax.crypto.spec.SecretKeySpec

/**
 * Stands in for the app's Vault.kt, which needs the Android Keystore: the
 * same members with plain files, a software key and no owner's unlock. [fault]
 * makes writes fail: "refused" stores nothing, "landed" stores the bytes but
 * reports a failure, and ready() finds them, as the real one does, and
 * "unheard" saves them all right, but the call fails on its way back. Like the
 * real one, it saves nothing on top of a state that was not read since.
 */
class Vault(context: Context) {
    companion object { var fault: String? = null }
    class Loaded(val config: ByteArray?, val ledger: ByteArray?)

    private val config = File(context.filesDir, "config")
    private val ledger = File(context.filesDir, "ledger")
    private val key = SecretKeySpec(ByteArray(32) { 7 }, "AES")
    private var generation = 0L
    private var landed = false
    private var known = -1L
    val inStep get() = known == generation
    val frozen get() = !ready()
    fun distrust() { known = -1 }

    fun load() = ready().let { known = generation; if (config.exists()) Loaded(config.readBytes(), ledger.readBytes()) else Loaded(null, null) }
    fun currentGeneration() = generation
    fun ready(): Boolean {
        if (landed) generation++
        landed = false
        return true
    }
    fun recover(signer: Signature, chain: String, restored: () -> Unit): Unit = error("not used here")

    inner class Writer(@Suppress("UNUSED_PARAMETER") authed: Signature?) : Native.Sink {
        val error: String? = null
        var used = false
            private set
        override fun write(config: ByteArray, configChanged: Boolean, ledger: ByteArray): Boolean {
            used = true
            if (!inStep) return false
            if (fault == "refused") return false
            this@Vault.config.writeBytes(config)
            this@Vault.ledger.writeBytes(ledger)
            landed = fault == "landed"
            if (landed) return false
            known = ++generation
            if (fault == "unheard") error("saved, but the caller never hears of it")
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
