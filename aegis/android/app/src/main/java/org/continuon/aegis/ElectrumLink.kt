package org.continuon.aegis

import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

/**
 * The owner's Electrum server: `ssl://host:port` or `tcp://host:port`.
 * [pin] is the SHA-256 of the server's certificate (hex) when the owner
 * accepted that one certificate; null means the phone's own list of
 * authorities and the host name decide.
 */
data class Endpoint(val host: String, val port: Int, val tls: Boolean, val pin: String? = null) {
    override fun toString() =
        (if (tls) "ssl://" else "tcp://") + (if (':' in host) "[$host]" else host) + ":$port"

    companion object {
        private val SHAPE = Regex("(?:(ssl|tcp)://)?(\\[[0-9A-Fa-f:.]+]|[A-Za-z0-9._-]+):([0-9]{1,5})")

        /** Without a scheme the connection is TLS, never silently plain. */
        fun parse(s: String, pin: String? = null): Endpoint? {
            val m = SHAPE.matchEntire(s.trim()) ?: return null
            val (scheme, host, port) = m.destructured
            val p = port.toInt()
            if (p !in 1..65535) return null
            return Endpoint(host.removeSurrounding("[", "]"), p, scheme != "tcp", pin)
        }
    }
}

/**
 * One connection to the owner's server, as the byte stream the Rust sync
 * drives ([Native.Link]). It uses only java.net and javax.net.ssl, so the
 * JNI smoke test runs this same file over real sockets.
 *
 * What the server sends is checked in Rust whatever carries it. TLS keeps
 * the owner's addresses from others on the network and makes it the server
 * the owner chose. A server can also be slow on purpose, and a socket
 * timeout alone restarts with every byte, so a watchdog closes the socket
 * when a request passes [REQUEST_MS] or the whole sync passes [TOTAL_MS].
 */
class ElectrumLink private constructor(
    private val requestMs: Long,
    totalMs: Long,
    private val store: (ByteArray) -> Boolean,
) : Native.Link {
    @Volatile private var raw = Socket()

    @Volatile private var end = 0L
    @Volatile private var busy = true
    @Volatile private var closed = false
    private val last = System.nanoTime() + totalMs * 1_000_000

    /** Why the connection failed, for the owner. */
    @Volatile
    var error: String? = null
        private set

    private var io: Socket = raw

    private fun arm() {
        end = System.nanoTime() + requestMs * 1_000_000
        busy = true
    }

    private fun watch() {
        Thread {
            while (!closed) {
                val now = System.nanoTime()
                // Only while waiting on the server: the phone's own checking
                // time between requests never counts against a request.
                if (now - last > 0 || (busy && now - end > 0)) {
                    if (error == null) error = "The server took too long to answer."
                    close()
                }
                Thread.sleep(50)
            }
        }.apply { isDaemon = true; name = "aegis-link-watchdog" }.start()
    }

    private fun connect(e: Endpoint) {
        arm()
        watch()
        val all = InetAddress.getAllByName(e.host)
        if (closed) throw IOException("closed")
        for ((i, a) in all.withIndex()) {
            try {
                raw.connect(InetSocketAddress(a, e.port), requestMs.toInt())
                break
            } catch (x: IOException) {
                if (closed || i == all.lastIndex) throw x
                // A socket whose connect failed cannot be used again.
                raw.close()
                raw = Socket()
                if (closed) raw.close()
            }
        }
        io = raw
        raw.tcpNoDelay = true
    }

    private fun secure(e: Endpoint, context: SSLContext, checkHost: Boolean) {
        val s = context.socketFactory.createSocket(raw, e.host, e.port, true) as SSLSocket
        // Android 11 to 14 also offer TLS 1.0 and 1.1 unless told not to.
        s.enabledProtocols = arrayOf("TLSv1.3", "TLSv1.2")
        if (checkHost) {
            // Android and the JVM check the host name only when asked to.
            s.sslParameters = s.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
        }
        io = s
        s.startHandshake()
    }

    /** Null when [f] failed or the link was closed under it. */
    private fun <T> guarded(f: () -> T): T? = try {
        if (closed) null else f()
    } catch (x: IOException) {
        if (error == null) error = reason(x)
        null
    } finally {
        busy = false
    }

    override fun write(b: ByteArray): Boolean {
        arm()
        return guarded { io.getOutputStream().run { write(b); flush() }; true } ?: false
    }

    override fun read(max: Int): ByteArray? {
        // The deadline runs from the request, not from this read.
        busy = true
        return guarded {
            val buf = ByteArray(max)
            val n = io.getInputStream().read(buf)
            if (n < 0) {
                if (error == null) error = "The server closed the connection."
                ByteArray(0)
            } else buf.copyOf(n)
        }
    }

    override fun save(store: ByteArray): Boolean = this.store(store)

    /** Close from any thread. Closing the TCP socket ends a blocked read or
     * write at once; closing the TLS one could itself wait on the server. */
    fun close() {
        closed = true
        runCatching { raw.close() }
    }

    fun cancel() {
        error = "Cancelled."
        close()
    }

    companion object {
        const val REQUEST_MS = 15_000L
        const val TOTAL_MS = 10 * 60_000L

        /**
         * Connect and, for TLS, authenticate the server before any request.
         * Throws an IOException with the reason. [context] replaces the
         * phone's list of authorities in tests only. [started] gets the link
         * before it connects, so another thread can cancel that too.
         */
        fun open(
            e: Endpoint,
            context: SSLContext? = null,
            requestMs: Long = REQUEST_MS,
            totalMs: Long = TOTAL_MS,
            started: (ElectrumLink) -> Unit = {},
            save: (ByteArray) -> Boolean,
        ): ElectrumLink {
            val l = ElectrumLink(requestMs, totalMs, save)
            try {
                started(l)
                l.connect(e)
                val pin = e.pin
                when {
                    !e.tls -> {}
                    pin == null -> l.secure(e, context ?: tls(null), true)
                    // The pin names one certificate, and the handshake proves
                    // the server holds its key; the host name adds nothing.
                    else -> l.secure(e, tls(OneCertificate { sha256(it) == pin }), false)
                }
                l.busy = false
                if (l.closed) throw IOException("closed")
                return l
            } catch (x: Exception) {
                l.close()
                l.error?.let { throw IOException(it, x) }
                throw when (x) {
                    is SSLException -> SSLException(reason(x), x) // unknownCertificate asks for the type
                    is IOException -> x
                    else -> IOException(x.message ?: x.javaClass.simpleName, x)
                }
            }
        }

        /**
         * The fingerprint of the certificate [e] presents, or null when the
         * phone already trusts it for that host. No request is sent. The
         * caller shows the fingerprint for the owner to compare. [started] gets
         * each link before it connects, as in [open].
         */
        fun unknownCertificate(
            e: Endpoint,
            context: SSLContext? = null,
            requestMs: Long = REQUEST_MS,
            started: (ElectrumLink) -> Unit = {},
        ): String? {
            check(e.tls)
            try {
                open(e.copy(pin = null), context, requestMs, started = started) { false }.close()
                return null
            } catch (x: SSLException) {
                var seen: String? = null
                // Records the certificate and refuses it, so nothing follows.
                val refuse = tls(OneCertificate { seen = sha256(it); false })
                val l = ElectrumLink(requestMs, requestMs) { false }
                try {
                    started(l)
                    l.connect(e)
                    l.secure(e, refuse, false)
                } catch (_: Exception) {
                } finally {
                    l.close()
                }
                return seen ?: throw x
            }
        }

        /** Why [x] happened, for the owner. A TLS error's own message can quote
         * the names in the server's certificate, which are whatever the server
         * wrote there, so it is never shown. */
        private fun reason(x: Exception): String {
            if (x !is SSLException) return x.message ?: x.javaClass.simpleName
            val causes = generateSequence<Throwable>(x) { it.cause }.take(10).toList()
            return when {
                causes.any { it is NotAccepted } -> "The server's certificate is not the one you accepted."
                causes.any { it is CertificateException || it is SSLPeerUnverifiedException } ->
                    "No authority this phone knows vouches for the server's certificate and name."
                else -> "No encrypted connection to the server. It must offer TLS 1.2 or 1.3 on this port."
            }
        }

        private fun tls(only: X509TrustManager?): SSLContext =
            SSLContext.getInstance("TLS").apply { init(null, only?.let { arrayOf(it) }, null) }

        private fun sha256(c: X509Certificate): String =
            MessageDigest.getInstance("SHA-256").digest(c.encoded).joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }

    private class NotAccepted : CertificateException("not the accepted certificate")

    /** Accepts a server only if [ok] accepts its own (first) certificate. */
    private class OneCertificate(private val ok: (X509Certificate) -> Boolean) : X509TrustManager {
        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
            val c = chain?.firstOrNull() ?: throw CertificateException("no certificate")
            if (!ok(c)) throw NotAccepted()
        }

        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) =
            throw CertificateException("not a server")

        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }
}
