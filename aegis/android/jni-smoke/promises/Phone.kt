package promises

import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.security.Key
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyPairGeneratorSpi
import java.security.KeyStoreSpi
import java.security.Provider
import java.security.ProviderException
import java.security.PublicKey
import java.security.SecureRandom
import java.security.cert.Certificate
import java.security.spec.AlgorithmParameterSpec
import java.util.Collections
import java.util.Date
import java.util.Enumeration
import java.util.TreeMap
import javax.crypto.KeyGeneratorSpi
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

// The phone under the app: its clocks, its disk and its Keystore. Everything
// that can fail or be interrupted asks [Disk] first.

/** Real time, which nobody in a history can change, and what the phone shows. */
object Clock {
    var real = 0L
    /** What the owner, or someone holding the phone, did to its clock. */
    var skew = 0L
    var booted = 0L
    val wall get() = real + skew

    /** build.gradle.kts puts this where the app reads the system clock. */
    @JvmStatic fun millis() = wall * 1000
}

/** The process died: no `catch (e: Exception)` of the app may see it. */
class Killed : Error("the process died")

enum class Fault { ONCE, LASTING, KILL, POWER }

/**
 * Storage that fails on demand. [arm] sets a fault to happen after [after] more
 * steps. A step is one thing that can fail by itself: opening, writing, syncing,
 * renaming or reading a file, syncing the folder, making or deleting a key.
 */
object Disk {
    @Volatile private var kind: Fault? = null
    private var after = 0
    /** The process is gone: nothing more reaches storage until [Phone.restart]. */
    @Volatile var dead = false
        private set
    /** Something failed since the last [arm] or [calm]. */
    var fired = false
        private set
    /** The steps taken since the last [arm] or [calm], to know how many there are. */
    var steps = 0
        private set

    /** Changes to names that a power cut can undo: the file and what it held before, oldest first. */
    private val unsynced = mutableListOf<Pair<File, ByteArray?>>()

    fun arm(f: Fault, n: Int) { calm(); kind = f; after = n }
    @Synchronized
    fun calm() { kind = null; fired = false; steps = 0 }

    /** Whether this step fails. Throws [Killed] if the process dies here. */
    @Synchronized
    fun fails(): Boolean {
        if (dead) throw Killed()
        steps++
        val f = kind ?: return false
        if (after > 0) { after--; return false }
        fired = true
        when (f) {
            Fault.ONCE -> kind = null
            Fault.LASTING -> {}
            Fault.KILL, Fault.POWER -> { dead = true; throw Killed() }
        }
        return true
    }

    fun renaming(f: File) { unsynced += f to (if (f.exists()) f.readBytes() else null) }
    fun synced() = unsynced.clear()

    /** The process starts again. After a power cut, the last [lost] changes to names are gone. */
    fun revive(lost: Int) {
        repeat(minOf(lost, unsynced.size)) {
            val (f, old) = unsynced.removeAt(unsynced.lastIndex)
            if (old == null) f.delete() else f.writeBytes(old)
        }
        if (lost > 0) unsynced.clear()
        dead = false
        calm()
    }

    fun forget() { unsynced.clear(); dead = false; calm() }
    val armed get() = kind != null
    val lasting get() = fired && kind == Fault.LASTING
    val pendingNames get() = unsynced.size
    val powerCut get() = kind == Fault.POWER
}

/** The Android Keystore: it outlives the process, and keeps what it was given. */
object Keys {
    val keys = TreeMap<String, Key>()
    val certs = TreeMap<String, Certificate>()
    fun install() {
        java.security.Security.removeProvider("AndroidKeyStore")
        java.security.Security.addProvider(Stand())
    }
    private class Stand : Provider("AndroidKeyStore", "1", "in memory") {
        init {
            put("KeyStore.AndroidKeyStore", Store::class.java.name)
            put("KeyGenerator.AES", Aes::class.java.name)
            put("KeyPairGenerator.EC", Ec::class.java.name)
        }
    }

    private class Cert(private val k: PublicKey) : Certificate("X.509") {
        override fun getPublicKey() = k
        override fun getEncoded(): ByteArray = k.encoded
        override fun toString() = "cert"
        override fun verify(key: PublicKey?) {}
        override fun verify(key: PublicKey?, p: String?) {}
    }

    /**
     * Reads can fail too. As in Android 15's AndroidKeyStoreSpi, a Keystore
     * that gives an error is then only logged, and looks empty. Off, except in
     * the history KEYLOST: the app does not stand it yet.
     */
    var readsFail = false
    private fun empty() = readsFail && Disk.fails()

    private fun step() { if (Disk.fails()) throw ProviderException("Keystore busy") }

    class Store : KeyStoreSpi() {
        override fun engineLoad(s: InputStream?, p: CharArray?) {}
        override fun engineGetKey(a: String, p: CharArray?) = keys[a]
        override fun engineGetCertificate(a: String): Certificate? = if (empty()) null else certs[a]
        override fun engineContainsAlias(a: String) = !empty() && a in keys
        override fun engineAliases(): Enumeration<String> = Collections.enumeration(if (empty()) emptyList() else keys.keys.toList())
        override fun engineDeleteEntry(a: String) { step(); keys.remove(a); certs.remove(a) }
        override fun engineSize() = keys.size
        override fun engineGetCertificateChain(a: String): Array<Certificate>? = null
        override fun engineGetCreationDate(a: String) = Date()
        override fun engineSetKeyEntry(a: String, k: Key?, p: CharArray?, c: Array<out Certificate>?) = error("not used")
        override fun engineSetKeyEntry(a: String, k: ByteArray?, c: Array<out Certificate>?) = error("not used")
        override fun engineSetCertificateEntry(a: String, c: Certificate?) = error("not used")
        override fun engineIsKeyEntry(a: String) = a in keys
        override fun engineIsCertificateEntry(a: String) = false
        override fun engineGetCertificateAlias(c: Certificate?): String? = null
        override fun engineStore(s: OutputStream?, p: CharArray?) = error("not used")
    }

    private fun alias(s: AlgorithmParameterSpec) = (s as android.security.keystore.KeyGenParameterSpec).keystoreAlias

    class Aes : KeyGeneratorSpi() {
        private lateinit var name: String
        override fun engineInit(r: SecureRandom?) = error("not used")
        override fun engineInit(n: Int, r: SecureRandom?) = error("not used")
        override fun engineInit(s: AlgorithmParameterSpec, r: SecureRandom?) { name = alias(s) }
        override fun engineGenerateKey(): SecretKey {
            step()
            return SecretKeySpec(ByteArray(32).also { SecureRandom().nextBytes(it) }, "AES").also { keys[name] = it }
        }
    }

    class Ec : KeyPairGeneratorSpi() {
        private lateinit var name: String
        override fun initialize(n: Int, r: SecureRandom?) = error("not used")
        override fun initialize(s: AlgorithmParameterSpec, r: SecureRandom?) { name = alias(s) }
        override fun generateKeyPair(): KeyPair {
            step()
            return KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
                .also { keys[name] = it.private; certs[name] = Cert(it.public) }
        }
    }
}
