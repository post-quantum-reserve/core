package promises

import org.json.JSONArray
import org.json.JSONObject
import java.math.BigInteger
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket

// Everything outside the phone: the blocks, the payments in them, the owner's
// signer, and the server, which can lie.

class Block(val header: ByteArray, val time: Long, val txs: List<Tx>) {
    val hash = sha256d(header)
}

/** What the server does wrong. Everything here needs no proof of work. */
class Lies(
    /** It says the chain ends this many blocks ago. */
    val withheld: Int = 0,
    /** Then it adds these. Only regtest needs no work for them. */
    val forged: List<Block> = emptyList(),
    /** It never mentions these transactions. */
    val hidden: Set<String> = emptySet(),
    /** It lists these as waiting for a block. Nobody else has seen them. */
    val invented: List<Tx> = emptyList(),
    /** It serves these transactions with other witnesses. */
    val altered: Map<String, Tx> = emptyMap(),
    /** It gives this transaction another block. */
    val moved: String? = null,
    /** It hangs up at this request. */
    val hangUp: Int = Int.MAX_VALUE,
    /** It answers this request with nonsense. */
    val nonsense: Int = Int.MAX_VALUE,
) {
    val honest get() = withheld == 0 && forged.isEmpty() && hidden.isEmpty() && invented.isEmpty() && altered.isEmpty() && moved == null
}

class World {
    val blocks = mutableListOf(Block(unhex(GENESIS), 1296688602, emptyList()))
    val waiting = mutableListOf<Tx>()
    /** Every transaction and its block, or null while it waits. */
    val txs = LinkedHashMap<String, Pair<Tx, Int?>>()
    /** Who spends a coin, by the coin. */
    private val spender = HashMap<Coin, String>()
    /** The transactions that pay or spend from a script. */
    private val touching = HashMap<String, LinkedHashSet<String>>()
    @Volatile var lies = Lies()

    val height get() = blocks.size - 1
    /** The median time past of the block at [at], which the rules call the chain's clock. */
    fun mtp(at: Int = height) = (maxOf(0, at - 10)..at).map { blocks[it].time }.sorted().let { it[it.size / 2] }

    fun output(c: Coin): Out? = txs[c.txid]?.first?.outs?.getOrNull(c.vout)
    /** The same, also when its transaction was replaced before it reached a block. */
    fun onceOutput(c: Coin): Out? = output(c) ?: replaced[c.txid]?.outs?.getOrNull(c.vout)
    private val replaced = HashMap<String, Tx>()
    fun confirmations(txid: String) = txs[txid]?.second?.let { height - it + 1 } ?: 0
    fun spentBy(c: Coin): String? = spender[c]

    private fun index(t: Tx, at: Int?) {
        txs[t.txid] = t to at
        t.ins.forEach { i -> spender[i.coin] = t.txid; output(i.coin)?.let { touching.getOrPut(it.hex) { linkedSetOf() } += t.txid } }
        t.outs.forEach { touching.getOrPut(it.hex) { linkedSetOf() } += t.txid }
    }

    /** Hand [t] to the network. False if a coin of it is already spent by a confirmed transaction. A waiting one is replaced. */
    fun send(t: Tx): Boolean {
        if (t.txid in txs) return true
        val rivals = t.ins.mapNotNull { spender[it.coin] }.toSet()
        if (rivals.any { txs.getValue(it).second != null } ) return false
        if (t.ins.any { it.coin.txid !in txs && it.coin.txid !in OUTSIDE }) return false
        rivals.forEach(::drop)
        waiting += t
        index(t, null)
        return true
    }

    private fun drop(txid: String) {
        val (t, _) = txs[txid] ?: return
        t.outs.indices.mapNotNull { spender[Coin(txid, it)] }.forEach(::drop)
        waiting.removeAll { it.txid == txid }
        txs.remove(txid)
        replaced[txid] = t
        t.ins.forEach { spender.remove(it.coin) }
        touching.values.forEach { it.remove(txid) }
    }

    private var outside = 0
    /** Someone else pays [sats] to [script]. */
    fun pay(script: ByteArray, sats: Long): Tx {
        val from = "%064x".format(0xc0ffee0000L + outside++)
        OUTSIDE += from
        val t = Tx(listOf(In(Coin(from, 0), witness = listOf(ByteArray(64) { 7 }))), listOf(Out(5000, OTHERS), Out(sats, script)))
        check(send(t))
        return t
    }

    /** Real time passes, with a block every quarter of an hour. */
    fun pass(seconds: Long) {
        val until = Clock.real + seconds
        // Android writes everything back within a minute.
        if (seconds > 60) Disk.synced()
        // The first block is from 2011.
        if (height == 0) mine(until - 40 * EVERY)
        while (blocks.last().time + EVERY <= until) mine(blocks.last().time + EVERY)
        Clock.real = until
    }

    fun mine(time: Long) {
        val chosen = waiting.toList()
        blocks += block(blocks.last(), blocks.size, time, chosen)
        waiting.clear()
        chosen.forEach { txs[it.txid] = it to height }
    }

    /** The blocks that a server makes up after ours, up to [time]. */
    fun forge(count: Int, time: Long): List<Block> =
        (1..count).runningFold(blocks.last()) { b, n -> block(b, height + n, time - 600L * (count - n), emptyList()) }.drop(1)

    private fun block(before: Block, at: Int, time: Long, chosen: List<Tx>): Block {
        // Pays nobody here, and keeps every block's root different.
        val base = Tx(listOf(In(Coin("0".repeat(64), -1))), listOf(Out(1000, OTHERS)), at.toLong())
        val all = listOf(base) + chosen
        val head = le(0x20000000, 4) + before.hash + root(all.map { unhex(it.txid).reversedArray() }) + le(time, 4) + unhex("ffff7f20") + ByteArray(4)
        var nonce = 0L
        do le(nonce++, 4).copyInto(head, 76) while (sha256d(head)[31] < 0) // regtest: half of all hashes will do
        return Block(head, time, all)
    }

    private fun root(l: List<ByteArray>): ByteArray = if (l.size == 1) l[0] else root(up(l))
    private fun up(l: List<ByteArray>) = l.chunked(2).map { sha256d(it[0] + it.last()) }

    // ------------------------------------------------------------ The owner's wallet, as the computer sees it

    /** The coins of the account that nothing spends, with their addresses. */
    fun coins(confirmedOnly: Boolean = false): List<Triple<Coin, Out, Account.Own>> = txs.values.flatMap { (t, at) ->
        if (confirmedOnly && at == null) emptyList()
        else t.outs.withIndex().mapNotNull { (n, o) ->
            val own = Account.find(o.hex) ?: return@mapNotNull null
            Coin(t.txid, n).takeIf { spender[it] == null }?.let { Triple(it, o, own) }
        }
    }

    /** Whether any transaction, or any in a block, has paid [script]. */
    fun paid(script: String, confirmed: Boolean = false) =
        touching[script].orEmpty().any { id -> txs.getValue(id).let { (t, at) -> (at != null || !confirmed) && t.outs.any { it.hex == script } } }
    fun spentFrom(script: String) = touching[script].orEmpty().any { id -> txs.getValue(id).first.ins.any { output(it.coin)?.hex == script } }

    /** The highest index of [chain] that a block has paid, up to block [at]; −1 if none. */
    fun highest(chain: Int, at: Int = height) = txs.values.filter { (it.second ?: Int.MAX_VALUE) <= at }
        .flatMap { it.first.outs }.mapNotNull { Account.find(it.hex) }.filter { it.chain == chain }.maxOfOrNull { it.index } ?: -1

    // ------------------------------------------------------------ The server

    private var asked = 0
    private fun shown() = height - lies.withheld.coerceAtMost(height - 1)
    private fun listed(id: String) = id !in lies.hidden

    /** The answer to one Electrum request; null hangs up. */
    @Synchronized
    fun answer(q: JSONObject): Any? {
        val p = q.getJSONArray("params")
        val method = q.getString("method")
        if (method == "server.version") asked = 0
        asked++
        if (asked > lies.hangUp) return null
        if (asked == lies.nonsense) return JSONArray().put("nonsense")
        val top = shown()
        val blocks = blocks.take(top + 1) + lies.forged
        return when (method) {
            "server.version" -> JSONArray().put("World 1.0").put("1.4")
            "blockchain.headers.subscribe" -> JSONObject().put("height", blocks.size - 1).put("hex", hex(blocks.last().header))
            "blockchain.block.headers" -> {
                val from = p.getInt(0)
                val got = (from until minOf(blocks.size, from + minOf(2016, p.getInt(1)))).map { blocks[it].header }
                JSONObject().put("count", got.size).put("hex", got.joinToString("", transform = ::hex)).put("max", 2016)
            }
            "blockchain.scripthash.get_history" -> JSONArray().also { l ->
                val script = scripts[p.getString(0)] ?: return l
                for (id in touching[script].orEmpty().filter(::listed)) {
                    var at = txs.getValue(id).second
                    if (at != null && at > top) at = null
                    if (id == lies.moved && at != null) at = maxOf(1, at - 1)
                    l.put(JSONObject().put("tx_hash", id).put("height", at ?: 0))
                }
                for (t in lies.invented) {
                    if (t.outs.any { it.hex == script } || t.ins.any { output(it.coin)?.hex == script }) l.put(JSONObject().put("tx_hash", t.txid).put("height", 0))
                }
            }
            "blockchain.transaction.get" -> p.getString(0).let { id ->
                hex((lies.altered[id] ?: txs[id]?.first ?: lies.invented.first { it.txid == id }).full)
            }
            "blockchain.transaction.get_merkle" -> {
                val id = p.getString(0)
                val at = txs.getValue(id).second!!
                var level = blocks[at].txs.map { unhex(it.txid).reversedArray() }
                var pos = blocks[at].txs.indexOfFirst { it.txid == id }
                val out = JSONObject().put("block_height", at).put("pos", pos)
                val branch = JSONArray()
                while (level.size > 1) {
                    branch.put(hex((level.getOrNull(pos xor 1) ?: level[pos]).reversedArray()))
                    level = up(level); pos /= 2
                }
                out.put("merkle", branch)
            }
            "blockchain.transaction.broadcast" -> Tx.parse(unhex(p.getString(0))).let { t -> if (send(t)) t.txid else null }
            else -> error("unexpected request $method")
        }
    }

    companion object {
        private const val GENESIS = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4adae5494dffff7f2002000000"
        const val EVERY = 900L
        private val OTHERS = byteArrayOf(0, 20) + ByteArray(20) { 0x42 }
        private val OUTSIDE = HashSet<String>()

        /** The account's scripts by the name Electrum gives them. */
        private val scripts = HashMap<String, String>().also { m ->
            for (c in 0..1) for (i in 0 until Account.REACH) Account.at(c, i).let { m[hex(sha256(it.script).reversedArray())] = it.hex }
        }

        @Volatile var current: World? = null
        /** One listening server for the whole run: it speaks for [current]. */
        val port: Int by lazy {
            val s = ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"))
            Thread { while (true) s.accept().let { c -> Thread { runCatching { c.use(::talk) } }.apply { isDaemon = true }.start() } }.apply { isDaemon = true }.start()
            s.localPort
        }

        private fun talk(c: Socket) {
            c.tcpNoDelay = true
            val out = c.getOutputStream()
            c.getInputStream().bufferedReader().forEachLine { line ->
                val q = JSONObject(line)
                val a = runCatching { current!!.answer(q) }.getOrElse { System.err.println("server: $it"); null } ?: return@forEachLine c.close()
                out.write((JSONObject().put("jsonrpc", "2.0").put("id", q.get("id")).put("result", a).toString() + "\n").toByteArray())
                out.flush()
            }
        }
    }
}

/** What the owner's hardware wallet does with a PSBT the phone shows it. */
object Signer {
    enum class Way { HONEST, RAW, OTHER_OUTPUT, BAD_SIGNATURE, SAME_NONCE, MISSING }

    /** A secret number for this key and message, as RFC 6979 means it: never the same for two messages. */
    fun nonce(key: BigInteger, digest: ByteArray) = BigInteger(1, hmac("HmacSHA256", Curve.b32(key), digest)).mod(Curve.N - BigInteger.ONE) + BigInteger.ONE

    /** The secret numbers of an honest signature on [t]. */
    fun nonces(w: World, t: Tx) = t.ins.mapIndexed { i, x ->
        val o = w.output(x.coin)!!
        Account.find(o.hex)!!.let { nonce(it.key, t.digest(i, it, o.sats)) }
    }

    /** Sign [t], which spends the account's coins in [w]. */
    fun sign(w: World, t: Tx, nonce: (BigInteger, ByteArray) -> BigInteger = ::nonce): Tx = t.with(t.ins.mapIndexed { i, x ->
        val o = w.output(x.coin)!!
        val own = Account.find(o.hex)!!
        val d = t.digest(i, own, o.sats)
        listOf(Curve.sign(own.key, d, nonce(own.key, d)), own.pub)
    })

    /** What the signer shows back after it read [p]. [used] is a secret number it has used before. */
    fun reply(w: World, p: Psbt, way: Way, used: BigInteger?): ByteArray {
        val t = p.tx
        val signed = when (way) {
            Way.SAME_NONCE -> sign(w, t) { k, d -> used ?: nonce(k, d) }
            Way.OTHER_OUTPUT -> sign(w, Tx(t.ins, t.outs.dropLast(1) + Out(t.outs.last().sats - 1, t.outs.last().script), t.lock, t.version))
            else -> sign(w, t)
        }
        return when (way) {
            Way.RAW, Way.OTHER_OUTPUT -> signed.full
            Way.BAD_SIGNATURE -> signed.with(signed.ins.map { listOf(it.witness[0].copyOf().also { s -> s[12] = (s[12].toInt() xor 1).toByte() }, it.witness[1]) }).full
            Way.MISSING -> p.bytes
            Way.HONEST, Way.SAME_NONCE -> Psbt(p.maps.mapIndexed { i, m ->
                if (i in 1..t.ins.size) m + ("02" + hex(signed.ins[i - 1].witness[1]) to signed.ins[i - 1].witness[0]) else m
            }).bytes
        }
    }
}
