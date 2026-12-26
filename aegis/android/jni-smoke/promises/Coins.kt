package promises

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

// Bitcoin as the outside world sees it: keys, addresses, transactions and
// PSBTs, written from the BIPs. It shares no code with the crates, so what the
// machine expects never comes from the code it tests.

fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it.toInt() and 255) }
fun unhex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)
fun sha256d(b: ByteArray) = sha256(sha256(b))
fun hmac(alg: String, key: ByteArray, b: ByteArray): ByteArray = Mac.getInstance(alg).run { init(SecretKeySpec(key, alg)); doFinal(b) }

fun ripemd160(m: ByteArray): ByteArray {
    val r1 = intArrayOf(0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15, 7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8, 3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12, 1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2, 4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13)
    val r2 = intArrayOf(5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12, 6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2, 15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13, 8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14, 12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11)
    val s1 = intArrayOf(11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8, 7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12, 11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5, 11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12, 9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6)
    val s2 = intArrayOf(8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6, 9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11, 9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5, 15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8, 8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11)
    val k1 = intArrayOf(0, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc.toInt(), 0xa953fd4e.toInt())
    val k2 = intArrayOf(0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0)
    fun f(j: Int, x: Int, y: Int, z: Int) = when (j / 16) {
        0 -> x xor y xor z
        1 -> (x and y) or (x.inv() and z)
        2 -> (x or y.inv()) xor z
        3 -> (x and z) or (y and z.inv())
        else -> x xor (y or z.inv())
    }
    val pad = ByteBuffer.allocate((m.size + 8) / 64 * 64 + 64).order(ByteOrder.LITTLE_ENDIAN)
    pad.put(m).put(0x80.toByte()).putLong(pad.capacity() - 8, 8L * m.size)
    var h = intArrayOf(0x67452301, 0xefcdab89.toInt(), 0x98badcfe.toInt(), 0x10325476, 0xc3d2e1f0.toInt())
    for (at in 0 until pad.capacity() step 64) {
        fun line(r: IntArray, s: IntArray, k: IntArray, mirror: Boolean): IntArray {
            var (a, b, c, d, e) = h
            for (j in 0 until 80) {
                val t = (a + f(if (mirror) 79 - j else j, b, c, d) + pad.getInt(at + 4 * r[j]) + k[j / 16]).rotateLeft(s[j]) + e
                a = e; e = d; d = c.rotateLeft(10); c = b; b = t
            }
            return intArrayOf(a, b, c, d, e)
        }
        val x = line(r1, s1, k1, false)
        val y = line(r2, s2, k2, true)
        h = intArrayOf(h[1] + x[2] + y[3], h[2] + x[3] + y[4], h[3] + x[4] + y[0], h[4] + x[0] + y[1], h[0] + x[1] + y[2])
    }
    return ByteBuffer.allocate(20).order(ByteOrder.LITTLE_ENDIAN).also { b -> h.forEach(b::putInt) }.array()
}

fun hash160(b: ByteArray) = ripemd160(sha256(b))

/** secp256k1 with plain numbers. Test keys only: nothing here hides a secret. */
object Curve {
    private val P = BigInteger("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f", 16)
    val N = BigInteger("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)
    private val two = BigInteger.TWO

    /** Jacobian coordinates; z = 0 is infinity. */
    private class Pt(val x: BigInteger, val y: BigInteger, val z: BigInteger)
    private val G = Pt(BigInteger("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", 16),
        BigInteger("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8", 16), BigInteger.ONE)

    private fun twice(p: Pt): Pt {
        if (p.z.signum() == 0) return p
        val a = p.x * p.x % P
        val b = p.y * p.y % P
        val d = p.x * b * BigInteger.valueOf(4) % P
        val e = a * BigInteger.valueOf(3)
        val x = (e * e - d * two).mod(P)
        return Pt(x, (e * (d - x) - b * b * BigInteger.valueOf(8)).mod(P), p.y * p.z * two % P)
    }

    /** [q] has z = 1. */
    private fun plus(p: Pt, q: Pt): Pt {
        if (p.z.signum() == 0) return q
        val zz = p.z * p.z % P
        val h = (q.x * zz - p.x).mod(P)
        val r = (q.y * zz % P * p.z - p.y).mod(P)
        if (h.signum() == 0) return if (r.signum() == 0) twice(p) else Pt(BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO)
        val hh = h * h % P
        val hhh = h * hh % P
        val v = p.x * hh % P
        val x = (r * r - hhh - v * two).mod(P)
        return Pt(x, (r * (v - x) - p.y * hhh).mod(P), h * p.z % P)
    }

    /** k·G as (x, y). */
    fun times(k: BigInteger): Pair<BigInteger, BigInteger> {
        var r = Pt(BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO)
        for (i in k.bitLength() - 1 downTo 0) {
            r = twice(r)
            if (k.testBit(i)) r = plus(r, G)
        }
        val i = r.z.modInverse(P)
        val ii = i * i % P
        return r.x * ii % P to r.y * ii % P * i % P
    }

    fun b32(n: BigInteger): ByteArray = n.toByteArray().let { b -> ByteArray(32).also { o -> b.copyInto(o, maxOf(0, 32 - b.size), maxOf(0, b.size - 32)) } }
    fun pub(k: BigInteger): ByteArray = times(k).let { (x, y) -> byteArrayOf(if (y.testBit(0)) 3 else 2) + b32(x) }

    /** A strict DER signature with low S, and SIGHASH_ALL. */
    fun sign(key: BigInteger, digest: ByteArray, nonce: BigInteger): ByteArray {
        val r = times(nonce).first.mod(N)
        var s = nonce.modInverse(N) * (BigInteger(1, digest) + r * key) % N
        if (s > N.shiftRight(1)) s = N - s
        fun num(n: BigInteger) = n.toByteArray().let { byteArrayOf(2, it.size.toByte()) + it }
        val body = num(r) + num(s)
        return byteArrayOf(0x30, body.size.toByte()) + body + byteArrayOf(1)
    }
}

/** BIP 84's test account on a test network, with its private keys. */
object Account {
    private class Node(val key: BigInteger, val code: ByteArray) {
        fun child(i: Long): Node {
            val hard = i >= 1L shl 31
            val data = (if (hard) byteArrayOf(0) + Curve.b32(key) else Curve.pub(key)) + ByteBuffer.allocate(4).putInt(i.toInt()).array()
            val h = hmac("HmacSHA512", code, data)
            return Node((BigInteger(1, h.copyOf(32)) + key).mod(Curve.N), h.copyOfRange(32, 64))
        }
    }

    const val DESCRIPTOR = "wpkh([73c5da0a/84h/1h/0h]tpubDC8msFGeGuwnKG9Upg7DM2b4DaRqg3CUZa5g8v2SRQ6K4NSkxUgd7HsL2XVWbVm39yBA4LAxysQAm397zwQSQoQgewGiYZqrA9DsP4zbQ1M)"
    val FINGERPRINT = unhex("73c5da0a")
    private const val H = 1L shl 31
    private val account = run {
        val words = "abandon ".repeat(11) + "about"
        val seed = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512")
            .generateSecret(PBEKeySpec(words.toCharArray(), "mnemonic".toByteArray(), 2048, 512)).encoded
        val m = hmac("HmacSHA512", "Bitcoin seed".toByteArray(), seed)
        Node(BigInteger(1, m.copyOf(32)), m.copyOfRange(32, 64)).child(H + 84).child(H + 1).child(H)
    }

    /** One address: [chain] 0 is for receiving, 1 for change. */
    class Own(val chain: Int, val index: Int, val key: BigInteger) {
        val pub = Curve.pub(key)
        val script = byteArrayOf(0, 20) + hash160(pub)
        val hex = hex(script)
    }

    private val branches = listOf(account.child(0), account.child(1))
    private val made = listOf(mutableListOf<Own>(), mutableListOf())
    private val byScript = HashMap<String, Own>()

    fun at(chain: Int, index: Int): Own {
        val l = made[chain]
        while (l.size <= index) l += Own(chain, l.size, branches[chain].child(l.size.toLong()).key).also { byScript[it.hex] = it }
        return l[index]
    }

    /** The address of [script], if it is one of the first [REACH] on either chain. */
    fun find(script: String): Own? { at(0, REACH - 1); at(1, REACH - 1); return byScript[script] }
    const val REACH = 150
}

object Address {
    private const val SET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    /** A witness program's address on regtest (BIP 173 and 350). */
    fun of(script: ByteArray): String {
        val version = if (script[0].toInt() == 0) 0 else script[0] - 0x50
        val five = mutableListOf(version)
        var acc = 0; var bits = 0
        for (b in script.drop(2)) {
            acc = (acc shl 8) or (b.toInt() and 255); bits += 8
            while (bits >= 5) { bits -= 5; five += (acc shr bits) and 31 }
            acc = acc and ((1 shl bits) - 1)
        }
        if (bits > 0) five += (acc shl (5 - bits)) and 31
        val hrp = "bcrt"
        fun polymod(v: List<Int>): Int {
            var c = 1
            for (x in v) {
                val top = c ushr 25
                c = ((c and 0x1ffffff) shl 5) xor x
                listOf(0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3).forEachIndexed { i, g -> if ((top shr i) and 1 == 1) c = c xor g }
            }
            return c
        }
        val head = hrp.map { it.code shr 5 } + 0 + hrp.map { it.code and 31 }
        val sum = polymod(head + five + List(6) { 0 }) xor (if (version == 0) 1 else 0x2bc830a3)
        return hrp + "1" + (five + (0 until 6).map { (sum ushr (5 * (5 - it))) and 31 }).map { SET[it] }.joinToString("")
    }
}

fun compact(n: Int): ByteArray = if (n < 253) byteArrayOf(n.toByte()) else byteArrayOf(253.toByte(), n.toByte(), (n shr 8).toByte())
fun le(n: Long, size: Int) = ByteArray(size) { (n shr (8 * it)).toByte() }

/** [txid] is as shown to people, which is the hash backwards. */
data class Coin(val txid: String, val vout: Int) { val bytes get() = unhex(txid).reversedArray() + le(vout.toLong(), 4) }
class In(val coin: Coin, val sequence: Long = 0xfffffffdL, val witness: List<ByteArray> = emptyList())
class Out(val sats: Long, val script: ByteArray) {
    val hex = hex(script)
    val bytes get() = le(sats, 8) + compact(script.size) + script
}

class Tx(val ins: List<In>, val outs: List<Out>, val lock: Long = 0, val version: Long = 2) {
    val stripped = le(version, 4) + body() + le(lock, 4)
    val txid = hex(sha256d(stripped).reversedArray())
    val full: ByteArray get() = if (ins.all { it.witness.isEmpty() }) stripped else le(version, 4) + byteArrayOf(0, 1) + body() +
        ins.map { i -> i.witness.map { compact(it.size) + it }.fold(compact(i.witness.size), ByteArray::plus) }.fold(ByteArray(0), ByteArray::plus) + le(lock, 4)

    private fun body() = ByteArrayOutputStream().also { o ->
        o.write(compact(ins.size)); ins.forEach { o.write(it.coin.bytes); o.write(0); o.write(le(it.sequence, 4)) }
        o.write(compact(outs.size)); outs.forEach { o.write(it.bytes) }
    }.toByteArray()

    fun with(witnesses: List<List<ByteArray>>) = Tx(ins.mapIndexed { i, x -> In(x.coin, x.sequence, witnesses[i]) }, outs, lock, version)

    /** BIP 143, for a P2WPKH input worth [sats]. */
    fun digest(i: Int, own: Account.Own, sats: Long): ByteArray {
        val x = ins[i]
        val code = unhex("1976a914") + own.script.copyOfRange(2, 22) + unhex("88ac")
        fun all(b: List<ByteArray>) = sha256d(b.fold(ByteArray(0), ByteArray::plus))
        return sha256d(le(version, 4) + all(ins.map { it.coin.bytes }) + all(ins.map { le(it.sequence, 4) }) + x.coin.bytes + code +
            le(sats, 8) + le(x.sequence, 4) + all(outs.map { it.bytes }) + le(lock, 4) + le(1, 4))
    }

    /** The size a fee rate is about, with the usual 71-byte signature (specification §5.2). */
    val vsize: Int get() = (4 * stripped.size + 2 + ins.size * (1 + 1 + 71 + 1 + 33) + 3) / 4

    companion object {
        fun parse(b: ByteArray): Tx {
            val r = ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN)
            fun n() = (r.get().toInt() and 255).let { if (it < 253) it else r.short.toInt() and 0xffff }
            fun take(n: Int) = ByteArray(n).also(r::get)
            val version = r.int.toLong() and 0xffffffffL
            val segwit = r.get(r.position()).toInt() == 0
            if (segwit) take(2)
            val ins = List(n()) { val c = Coin(hex(take(32).reversedArray()), r.int); take(n()); In(c, r.int.toLong() and 0xffffffffL) }
            val outs = List(n()) { Out(r.long, take(n())) }
            val w = if (segwit) ins.map { List(n()) { take(n()) } } else ins.map { emptyList() }
            val t = Tx(ins, outs, r.int.toLong() and 0xffffffffL, version).with(w)
            check(!r.hasRemaining()) { "bytes left over" }
            return t
        }
    }
}

/** PSBT version 0: a list of key-value maps, the first for the transaction, then one for each input and output. */
class Psbt(val maps: List<Map<String, ByteArray>>) {
    val tx get() = Tx.parse(maps[0].getValue("00"))
    val bytes: ByteArray get() = maps.fold("psbt".toByteArray() + 0xff.toByte()) { a, m ->
        m.entries.fold(a) { b, (k, v) -> unhex(k).let { b + compact(it.size) + it } + compact(v.size) + v } + 0
    }

    companion object {
        fun parse(b: ByteArray): Psbt {
            val r = ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN)
            check(hex(ByteArray(5).also(r::get)) == "70736274ff") { "not a PSBT" }
            fun n() = (r.get().toInt() and 255).let { if (it < 253) it else r.short.toInt() and 0xffff }
            val maps = mutableListOf<Map<String, ByteArray>>()
            while (r.hasRemaining()) {
                val m = linkedMapOf<String, ByteArray>()
                while (true) {
                    val k = n()
                    if (k == 0) break
                    val key = hex(ByteArray(k).also(r::get))
                    m[key] = ByteArray(n()).also(r::get)
                }
                maps += m
            }
            return Psbt(maps)
        }

        /** The BIP 32 path of [o], as a PSBT names it. */
        fun origin(o: Account.Own) = Account.FINGERPRINT + le(84 + (1L shl 31), 4) + le(1 + (1L shl 31), 4) + le(1L shl 31, 4) + le(o.chain.toLong(), 4) + le(o.index.toLong(), 4)
    }
}
