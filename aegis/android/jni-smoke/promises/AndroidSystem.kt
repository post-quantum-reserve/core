@file:Suppress("PackageDirectoryMismatch", "UNUSED_PARAMETER")

package android.system

import promises.Disk
import java.io.FileDescriptor
import java.io.IOException

/** The calls Vault.kt makes to sync its folder. Android's own class needs a phone. */
object Os {
    @JvmStatic fun open(path: String, flags: Int, mode: Int): FileDescriptor {
        if (Disk.fails()) throw IOException("open failed: EIO")
        return FileDescriptor()
    }

    @JvmStatic fun fsync(fd: FileDescriptor) {
        if (Disk.fails()) throw IOException("fsync failed: EIO")
        Disk.synced()
    }

    @JvmStatic fun close(fd: FileDescriptor) {}
}

object OsConstants {
    const val O_RDONLY = 0
}
