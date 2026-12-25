package promises

import kotlin.random.Random
import kotlin.system.exitProcess

// The promise machine (README.md). Arguments: breaks, run FIRST COUNT, or show SEED.

private const val STEPS = 60

private fun steps(seed: Int): List<Step> {
    val r = Random(seed)
    val bag = What.entries.flatMap { w -> List(w.weight) { w } }
    // Most histories start with a payee whose day is over.
    val start = if (r.nextInt(3) > 0) listOf(Step(What.ADD_PAYEE, r.nextInt()), Step(What.REST, 0)) else emptyList()
    return start + List(STEPS) { Step(bag.random(r), r.nextInt()) }
}

/** Run [history]; what broke, or null. */
private fun run(history: List<Step>, seen: MutableMap<String, Int>? = null, log: (String) -> Unit = {}): Throwable? = try {
    val m = Machine(Break.entries.toSet(), log)
    try { history.forEach(m::run); m.rest(); null } finally { seen?.let { s -> m.seen.forEach { (k, n) -> s.merge(k, n, Int::plus) } } }
} catch (e: Throwable) { Disk.calm(); e }

private fun same(a: Throwable, b: Throwable?) = b != null && a.javaClass == b.javaClass && (a as? Broken)?.promise == (b as? Broken)?.promise

/** The same break with as few steps as possible, by leaving out ever smaller parts. */
private fun shortest(history: List<Step>, why: Throwable): List<Step> {
    var best = history
    var part = history.size / 2
    while (part > 0) {
        var at = 0
        while (at < best.size) {
            val less = best.take(at) + best.drop(at + part)
            if (same(why, run(less))) best = less else at += part
        }
        part /= 2
    }
    return best
}

private fun breaks(): Boolean {
    var ok = true
    for (b in Break.entries) {
        val lines = mutableListOf<String>()
        val e = try { b.history(Machine(emptySet()) { lines += it }); null } catch (e: Throwable) { e }
        Disk.calm()
        when {
            e is Broken && e.promise == b.promise -> println("$b still breaks promise ${b.promise}: ${e.message}")
            e == null -> { ok = false; println("$b no longer breaks promise ${b.promise}. Remove it from Breaks.kt and from the table in aegis/promises.md.\n" + lines.joinToString("\n")) }
            else -> { ok = false; println("$b should break promise ${b.promise}, but: $e\n" + lines.joinToString("\n") + "\n" + e.stackTraceToString().take(1500)) }
        }
    }
    for (m in Mended.entries) {
        val lines = mutableListOf<String>()
        val e = try { m.history(Machine(emptySet()) { lines += it }); null } catch (e: Throwable) { e }
        Disk.calm()
        if (e != null) { ok = false; println("$m is back: $e\n" + lines.joinToString("\n") + "\n" + e.stackTraceToString().take(1500)) } else println("$m stays fixed")
    }
    return ok
}

private fun random(first: Int, count: Int): Boolean {
    val seen = sortedMapOf<String, Int>()
    for (seed in first until first + count) {
        val why = run(steps(seed), seen) ?: continue
        println("History $seed breaks ${(why as? Broken)?.let { "promise ${it.promise}: ${it.message}" } ?: why.stackTraceToString().take(2500)}\nLooking for its shortest form.")
        val short = shortest(steps(seed), why)
        val again = run(short) { println("  $it") }
        println("  => ${again?.message ?: again}")
        return false
    }
    println("Histories $first to ${first + count - 1}: every promise kept. " + seen.entries.joinToString { "${it.key} ${it.value}" })
    return true
}

fun main(args: Array<String>) {
    Keys.install()
    Runtime.getRuntime().addShutdownHook(Thread { Phone.dir.deleteRecursively() })
    // A process that dies takes its threads with it.
    Thread.setDefaultUncaughtExceptionHandler { _, e -> if (e !is Killed) { e.printStackTrace(); exitProcess(3) } }
    val ok = when (args.firstOrNull()) {
        "breaks" -> breaks()
        "run" -> random(args[1].toInt(), args[2].toInt())
        "show" -> { val e = run(steps(args[1].toInt())) { println(it) }; println("=> ${e ?: "every promise kept"}"); e?.takeIf { it !is Broken }?.printStackTrace(); e == null }
        else -> error("breaks | run FIRST COUNT | show SEED")
    }
    exitProcess(if (ok) 0 else 1)
}
