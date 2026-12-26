import android.content.ContextWrapper
import org.continuon.aegis.Aegis
import org.continuon.aegis.ChainStore
import org.continuon.aegis.Ui
import org.continuon.aegis.Vault
import org.continuon.aegis.refused
import org.json.JSONObject
import java.io.File

// Files that older versions of the app saved, in the app's own code (#725).
// Where they come from, and what the Rust tests do with the rest of them:
// crates/aegis-jni/tests/data/saved/README.md. Every set holds the same: a
// payment of 50,000 sats to a stranger, with 47,919 back and a fee of 2,081,
// refused at 1,799,996,400.

/** Aegis runs in [dir] already. */
fun savedSmoke(dir: File) {
    val sets = File(System.getProperty("aegis.saved")).listFiles { f -> f.isDirectory }!!.sortedBy { it.name }
    check(sets.size >= 5, "the files of ${sets.size} versions")
    val phone = object : ContextWrapper(null) {
        override fun getFilesDir(): File = dir
    }
    val vault = Vault(phone)
    val evidence = File(dir, "evidence")
    for ((i, set) in sets.withIndex()) {
        val refused = File(set, "refused.json").readText()
        // Until the third version a record was plain JSON on several lines.
        val name = "1799996400-tampering." + if (i < 2) "json" else "sealed"
        File(evidence, name).writeBytes(if (i < 2) JSONObject(refused).toString(2).toByteArray() else vault.sealFile("aegis evidence v1", refused.toByteArray()))
        check(name in Aegis.records(), "${set.name}: the record is listed")
        val ui = Ui()
        var offered: JSONObject? = null
        ui.refused(name, checkNotNull(Aegis.record(name)) { "${set.name}: the record opens" }) { offered = it.getJSONObject("report") }
        val said = ui.said.joinToString("\n")
        for (part in listOf("at 1799996400: sign of tampering", "Unknown recipient bc1q ", "Network: mainnet",
            "UNKNOWN RECIPIENT: 50,000 sats (0.00050000 BTC)", "Change: 47,919 sats", "Fee: 2081 sats", "\ntxid ")) {
            check(said.contains(part), "${set.name}: a refused payment says \"${part.trim()}\"")
        }
        // Both inputs carry their whole earlier transaction, and an old record does not say so.
        check(!said.contains("could not check"), "${set.name}: and casts no doubt on its amounts")
        // The report came with the third version.
        check((offered?.has("default") == true) == (i >= 2) && said.contains("No report to share") == (i < 2), "${set.name}: its report")
        File(evidence, name).delete()

        // The snapshot: one from before unconfirmed payments were recorded has no such field.
        val chain = File(set, "chain.json").readText()
        val store = File(dir, set.name).apply { mkdirs() }
        File(store, "chain.sealed").writeBytes(vault.sealFile("aegis chain v2", chain.toByteArray()))
        val c = ChainStore(object : ContextWrapper(null) {
            override fun getFilesDir(): File = store
        }, vault)
        check(c.get() == chain && c.head()?.tip == 200L, "${set.name}: the chain snapshot opens")
        check(c.age(1_800_000_000) == 3600L && c.summary(1_800_000_000) == "Tip 200, synced 60 min ago", "${set.name}: and has its age")
    }
}
