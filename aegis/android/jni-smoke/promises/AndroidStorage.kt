@file:Suppress("PackageDirectoryMismatch")

package android.util

import promises.Disk
import java.io.File
import java.io.FileInputStream
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.io.IOException

/**
 * Stands in for Android's class of this name, step by step as in Android 15,
 * so that each step can fail. As there, [finishWrite] reports nothing. A sync
 * that fails is only logged, and the new file still takes the old one's place.
 * After a rename that fails, the old file stays.
 */
class AtomicFile(val baseFile: File) {
    private val fresh = File(baseFile.path + ".new")

    fun startWrite(): FileOutputStream {
        if (Disk.fails()) throw IOException("Failed to create new file $fresh")
        return Slow(fresh)
    }

    /** Writes in two halves, and either can fail. */
    private class Slow(f: File) : FileOutputStream(f) {
        override fun write(b: ByteArray) {
            if (Disk.fails()) throw IOException("No space left on device")
            super.write(b, 0, b.size / 2)
            if (Disk.fails()) throw IOException("No space left on device")
            super.write(b, b.size / 2, b.size - b.size / 2)
        }
    }

    fun finishWrite(out: FileOutputStream?) {
        if (out == null) return
        Disk.fails() // the sync, whose failure changes nothing: the app has synced the file itself
        out.close()
        if (Disk.fails()) return
        Disk.renaming(baseFile)
        java.nio.file.Files.move(fresh.toPath(), baseFile.toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING)
    }

    fun failWrite(out: FileOutputStream?) {
        if (out == null) return
        out.close()
        if (!Disk.fails()) fresh.delete()
    }

    fun delete() {
        if (Disk.fails()) return
        if (baseFile.exists()) Disk.renaming(baseFile)
        baseFile.delete()
        fresh.delete()
    }

    fun readFully(): ByteArray {
        if (Disk.fails()) throw IOException("I/O error")
        if (fresh.exists() && baseFile.exists()) fresh.delete()
        if (!baseFile.exists()) throw FileNotFoundException(baseFile.path)
        return FileInputStream(baseFile).use { it.readBytes() }
    }
}
