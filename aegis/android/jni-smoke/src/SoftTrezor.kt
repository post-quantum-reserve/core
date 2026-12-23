import org.continuon.aegis.TrezorPipe
import java.io.IOException
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * A software Trezor for [TrezorSmoke], written from aegis/trezor/BRIEF.md. It
 * joins packets into messages, answers each with [answer] and splits the
 * answers into packets. Its account is the BIP 39 "abandon … about" seed's
 * m/84'/1'/0', worked out by a separate script.
 */
class SoftTrezor(private val answer: SoftTrezor.(Int, ByteArray) -> Unit) : TrezorPipe {
    /** The types of the messages the phone sent, in order. */
    val got = java.util.Collections.synchronizedList(ArrayList<Int>())
    private val out = LinkedBlockingQueue<ByteArray>()
    private var partial = ByteArray(0)
    private var type = 0
    private var length = -1

    private var replies = listOf<ByteArray>()
    fun next() { signing(replies.first()); replies = replies.drop(1) }

    @Volatile var gone = false
    @Volatile var closed = false

    override fun write(packet: ByteArray) {
        if (gone) throw IOException("unplugged")
        require(packet.size == 64 && packet[0] == '?'.code.toByte()) { "not a packet" }
        if (length < 0) {
            require(packet[1] == '#'.code.toByte() && packet[2] == '#'.code.toByte()) { "not a first packet" }
            fun at(i: Int) = packet[i].toInt() and 0xff
            type = at(3) * 256 + at(4)
            length = ((at(5) * 256 + at(6)) * 256 + at(7)) * 256 + at(8)
            partial = packet.copyOfRange(9, 64)
        } else {
            partial += packet.copyOfRange(1, 64)
        }
        if (partial.size < length) return
        val body = partial.copyOf(length)
        length = -1
        got += type
        answer(type, body)
    }

    override fun read(ms: Long): ByteArray? {
        if (gone) throw IOException("unplugged")
        return out.poll(ms, TimeUnit.MILLISECONDS)
    }

    override fun close() {
        closed = true
    }

    fun send(type: Int, body: ByteArray = ByteArray(0)) {
        val n = body.size
        val head = byteArrayOf('#'.code.toByte(), '#'.code.toByte(), (type shr 8).toByte(), type.toByte(), (n shr 24).toByte(), (n shr 16).toByte(), (n shr 8).toByte(), n.toByte())
        for (c in (head + body).toList().chunked(63)) out.add((byteArrayOf('?'.code.toByte()) + c.toByteArray()).copyOf(64))
    }

    /** A healthy, unlocked Safe 3 with firmware 2.8.9 and no passphrase. */
    fun features() = send(17, int(2, 2) + int(3, 8) + int(4, 9) + int(8, 0) + int(12, 1) + int(16, 1) + int(30, 17) + bytes(44, "T3B1".toByteArray()))

    fun publicKey() = send(
        12,
        bytes(1, int(1, 3) + int(2, PARENT) + int(3, 0x8000_0000L) + bytes(4, unhex(CHAIN)) + bytes(6, unhex(KEY))) +
            bytes(2, TPUB.toByteArray()) + int(3, 0x73c5da0aL),
    )

    fun address(a: String = FIRST) = send(30, bytes(1, a.toByteArray()))
    fun button(code: Long = 1, pages: Long = 1) = send(26, int(1, code) + int(2, pages))
    fun failure(code: Long) = send(3, int(1, code))

    /** Another account's key, as the whole message body. */
    fun key(body: ByteArray) = send(12, body)
    fun signing(body: ByteArray) = send(21, body)

    /** The value of GetAddress field 3, "show on the device". */
    fun shows(body: ByteArray): Boolean {
        var i = 0
        fun num(): Long {
            var v = 0L
            var shift = 0
            while (true) {
                val b = body[i++].toLong() and 0xff
                v = v or ((b and 0x7f) shl shift)
                shift += 7
                if (b < 0x80) return v
            }
        }
        while (i < body.size) {
            val key = num()
            val v = num()
            if (key == 3L * 8) return v == 1L
            if (key % 8 == 2L) i += v.toInt()
        }
        error("field 3 is missing")
    }

    companion object {
        /**
         * Signs the payment of trezor_payment.json: SignTx makes the owner look,
         * and each TxAck gets the next stored request. [owner] answers for the
         * owner after ButtonAck; by default the owner approves.
         */
        fun signer(fixture: org.json.JSONObject, owner: SoftTrezor.() -> Unit = { next() }) = SoftTrezor { t, _ ->
            when (t) {
                0 -> features()
                11 -> key(unhex(fixture.getString("public_key")))
                15 -> { replies = fixture.getJSONArray("signing").let { a -> List(a.length()) { unhex(a.getString(it)) } }; button() }
                27 -> owner()
                22 -> next()
                20 -> failure(4)
                else -> error("message $t")
            }
        }

        const val TPUB = "tpubDC8msFGeGuwnKG9Upg7DM2b4DaRqg3CUZa5g8v2SRQ6K4NSkxUgd7HsL2XVWbVm39yBA4LAxysQAm397zwQSQoQgewGiYZqrA9DsP4zbQ1M"
        const val FIRST = "bcrt1q6rz28mcfaxtmd6v789l9rrlrusdprr9pz3cppk"
        const val PARENT = 250917295L
        const val CHAIN = "3c8c2037ee4c1621da0d348db51163709a622d0d2838dde6d8419c51f6301c62"
        const val KEY = "03b88e0fbe3f646337ed93bc0c0f3b843fcf7d2589e5ec884754e6402027a890b4"

        fun varint(x: Long): ByteArray {
            var v = x
            val o = ArrayList<Byte>()
            while (v >= 0x80) {
                o += (v and 0x7f or 0x80).toByte()
                v = v shr 7
            }
            return (o + v.toByte()).toByteArray()
        }

        fun int(field: Int, v: Long) = varint(field * 8L) + varint(v)
        fun bytes(field: Int, v: ByteArray) = varint(field * 8L + 2) + varint(v.size.toLong()) + v
    }
}
