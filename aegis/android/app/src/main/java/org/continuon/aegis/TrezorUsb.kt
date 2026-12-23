package org.continuon.aegis

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager
import android.hardware.usb.UsbRequest
import java.io.IOException
import java.nio.ByteBuffer
import java.util.concurrent.TimeoutException

// USB for a Trezor (phone-verifier.md §3.4). The device's identifiers and its
// interface are those of aegis/trezor/BRIEF.md §2; the rest is Android's
// documented USB host API.

/** The interface and endpoints packets go through. */
class TrezorPort(val iface: UsbInterface, val input: UsbEndpoint, val output: UsbEndpoint)

object TrezorUsb {
    private const val VENDOR = 0x1209
    private const val PRODUCT = 0x53C1
    const val PACKET = 64
    private const val PERMISSION = "org.continuon.aegis.USB_PERMISSION"

    private fun manager(c: Context) = c.getSystemService(UsbManager::class.java)

    /** False on a phone that cannot be a USB host. */
    fun possible(c: Context) = manager(c) != null

    /** Every Trezor plugged in now. */
    fun devices(c: Context): List<UsbDevice> =
        manager(c)?.deviceList?.values?.filter { it.vendorId == VENDOR && it.productId == PRODUCT } ?: emptyList()

    /** Interface 0 with its two interrupt endpoints, or null if the device
     * does not offer it, as a Model One with firmware before 1.7.0. */
    fun port(d: UsbDevice): TrezorPort? {
        val i = (0 until d.interfaceCount).map { d.getInterface(it) }
            .firstOrNull { it.id == 0 && it.interfaceClass == UsbConstants.USB_CLASS_VENDOR_SPEC } ?: return null
        val ends = (0 until i.endpointCount).map { i.getEndpoint(it) }
            .filter { it.type == UsbConstants.USB_ENDPOINT_XFER_INT && it.maxPacketSize == PACKET }
        val input = ends.singleOrNull { it.direction == UsbConstants.USB_DIR_IN } ?: return null
        val output = ends.singleOrNull { it.direction == UsbConstants.USB_DIR_OUT } ?: return null
        return TrezorPort(i, input, output)
    }

    /**
     * Ask the owner to let this app use [d], if Android has not granted it
     * yet. It is granted until the device is unplugged. [done] runs on the
     * main thread.
     */
    fun permit(context: Context, d: UsbDevice, done: (Boolean) -> Unit) {
        val app = context.applicationContext
        val m = manager(app) ?: return done(false)
        if (m.hasPermission(d)) return done(true)
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context, i: Intent) {
                app.unregisterReceiver(this)
                // Ask Android rather than trust the broadcast's extras.
                done(m.hasPermission(d))
            }
        }
        listen(app, receiver, PERMISSION)
        val answer = Intent(PERMISSION).setPackage(app.packageName)
        m.requestPermission(d, PendingIntent.getBroadcast(app, 0, answer, PendingIntent.FLAG_IMMUTABLE))
    }

    /** Open [d], which must be permitted. Throws [IOException] with what the owner can do. */
    fun open(c: Context, d: UsbDevice): TrezorPipe {
        val p = port(d) ?: throw IOException("This Trezor does not offer the connection Aegis needs. Update its firmware first.")
        val connection = runCatching { manager(c)?.openDevice(d) }.getOrNull()
            ?: throw IOException("Android could not open the Trezor. Unplug it, connect it again and enter its PIN on the Trezor.")
        if (!connection.claimInterface(p.iface, true)) {
            connection.close()
            throw IOException("Another app is using the Trezor. Close it, unplug the Trezor, connect it again and enter its PIN on the Trezor.")
        }
        return try {
            UsbPipe(connection, p)
        } catch (e: IOException) {
            connection.close()
            throw e
        }
    }

    /** Call [gone] when [d] is unplugged. The result stops listening. */
    fun onUnplugged(context: Context, d: UsbDevice, gone: () -> Unit): () -> Unit {
        val app = context.applicationContext
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context, i: Intent) {
                @Suppress("DEPRECATION") // the typed call needs API 33
                val which = i.getParcelableExtra<UsbDevice>(UsbManager.EXTRA_DEVICE)
                if (which?.deviceName == d.deviceName || devices(app).none { it.deviceName == d.deviceName }) gone()
            }
        }
        listen(app, receiver, UsbManager.ACTION_USB_DEVICE_DETACHED)
        return { runCatching { app.unregisterReceiver(receiver) } }
    }

    /** For broadcasts of the system and of this app only. */
    private fun listen(app: Context, r: BroadcastReceiver, action: String) {
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            app.registerReceiver(r, IntentFilter(action), Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            app.registerReceiver(r, IntentFilter(action))
        }
    }
}

/**
 * Packets over the claimed interface. Android moves data on interrupt
 * endpoints only through queued [UsbRequest]s. A read that has not finished
 * when its time is up stays queued for the next call, so no packet is lost.
 */
class UsbPipe(private val connection: UsbDeviceConnection, private val port: TrezorPort) : TrezorPipe {
    private val reader = UsbRequest()
    private val writer = UsbRequest()
    private val incoming = ByteBuffer.allocate(TrezorUsb.PACKET)
    private var reading = false
    private var writing = false
    private var received: ByteArray? = null

    init {
        if (!reader.initialize(connection, port.input) || !writer.initialize(connection, port.output)) {
            reader.close()
            writer.close()
            throw IOException("Android could not open the Trezor. Unplug it, connect it again and enter its PIN on the Trezor.")
        }
    }

    override fun write(packet: ByteArray) {
        val b = ByteBuffer.wrap(packet)
        writing = writer.queue(b)
        if (!writing) throw IOException("not sent")
        val until = System.nanoTime() + WRITE_MS * 1_000_000
        while (writing) {
            // A packet from the device can arrive first; [read] returns it.
            val left = (until - System.nanoTime()) / 1_000_000
            if (left <= 0 || !finish(left)) throw IOException("not sent in time")
        }
        // A request that failed leaves the buffer as it was.
        if (b.hasRemaining()) throw IOException("not sent")
    }

    override fun read(ms: Long): ByteArray? {
        if (received == null) {
            if (!reading) {
                incoming.clear()
                reading = reader.queue(incoming)
                if (!reading) throw IOException("not read")
            }
            finish(ms)
        }
        return received.also { received = null }
    }

    /** Wait for one request to finish. False if none did in time. */
    private fun finish(ms: Long): Boolean {
        val done = try {
            connection.requestWait(ms)
        } catch (e: TimeoutException) {
            return false
        } catch (e: RuntimeException) {
            // More bytes than a packet, or a connection closed underneath.
            throw IOException(e)
        }
        when {
            done === writer -> writing = false
            done === reader -> {
                reading = false
                // No data at all means that the read failed, as when the cable is pulled.
                if (incoming.position() == 0) throw IOException("not read")
                received = incoming.array().copyOf(incoming.position())
            }
            else -> throw IOException("the connection failed")
        }
        return true
    }

    override fun close() {
        // Take queued requests back before their buffers go away.
        if (reading) reader.cancel()
        if (writing) writer.cancel()
        repeat(2) { if (reading || writing) runCatching { finish(CLOSE_MS) } }
        // The connection first: a request that could not be taken back must
        // not lose its buffer while the device can still write to it.
        runCatching { connection.releaseInterface(port.iface) }
        connection.close()
        reader.close()
        writer.close()
    }

    private companion object {
        const val WRITE_MS = 5_000L
        const val CLOSE_MS = 200L
    }
}
