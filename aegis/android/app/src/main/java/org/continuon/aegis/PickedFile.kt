package org.continuon.aegis

import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.InputStream

/** What the owner picked with "Open a file", which may be any file at all. */
object PickedFile {
    /** The largest message Aegis takes (aegis-qr's MAX_MESSAGE_LEN). */
    const val MAX_PSBT = 4 * 1024 * 1024

    /** The same as hex, its longest text form, and a line end. */
    const val MAX_TEXT = 2 * MAX_PSBT + 2

    /** The whole stream, or null when it holds more than [most] bytes. Reads
     * at most one byte more than that. */
    fun read(from: InputStream, most: Int = MAX_TEXT): ByteArray? {
        val out = ByteArrayOutputStream()
        val part = ByteArray(64 * 1024)
        while (true) {
            // Not readNBytes: Android has it only from version 13.
            val n = from.read(part, 0, minOf(part.size, most + 1 - out.size()))
            if (n < 0) return out.toByteArray()
            out.write(part, 0, n)
            if (out.size() > most) return null
        }
    }

    fun isBinaryPsbt(b: ByteArray) = b.size >= 5 && String(b, 0, 5, Charsets.ISO_8859_1) == "psbt\u00ff"

    /** A binary PSBT over what Aegis takes. [read] stops any other file. */
    fun tooLarge(b: ByteArray) = isBinaryPsbt(b) && b.size > MAX_PSBT

    /** The PSBT in a binary file or its Base64 or hex text; null for anything else. */
    fun psbt(b: ByteArray): ByteArray? {
        if (isBinaryPsbt(b)) return b.takeIf { !tooLarge(it) }
        val s = Native.scannerNew()
        val r = JSONObject(Native.scannerReceive(s, String(b).trim()))
        Native.scannerFree(s)
        return if (r.optString("state") == "complete" && r.optString("kind") == "psbt") unhex(r.getString("hex")) else null
    }
}
