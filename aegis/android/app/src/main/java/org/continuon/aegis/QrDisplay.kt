package org.continuon.aegis

import android.graphics.Bitmap
import android.graphics.Color
import android.os.Handler
import android.os.Looper
import android.widget.ImageView
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import org.json.JSONArray

/**
 * Shows a PSBT (or a signed transaction) as an animated QR for the signer:
 * BC-UR `crypto-psbt` from the Rust `UrEncoder` (an endless fountain), or
 * BBQr hex frames for Coldcard Q, cycled in order.
 */
class QrDisplay(private val view: ImageView) {
    private val main = Handler(Looper.getMainLooper())
    private var encoder = 0L
    private var frames: List<String> = emptyList()
    private var index = 0

    private val tick = object : Runnable {
        override fun run() {
            val text = if (encoder != 0L) Native.urEncoderNext(encoder) else frames.getOrNull(index++ % frames.size.coerceAtLeast(1))
            if (text != null) view.setImageBitmap(render(text))
            main.postDelayed(this, FRAME_MS)
        }
    }

    /** False when the PSBT is over the BC-UR transport limit: nothing is shown. */
    fun showUr(psbt: ByteArray): Boolean {
        stop()
        encoder = Native.urEncoderNew(psbt, UR_FRAGMENT)
        if (encoder == 0L) {
            view.setImageDrawable(null)
            return false
        }
        main.post(tick)
        return true
    }

    /** False when the data cannot be split into BBQr frames: nothing is shown. */
    fun showBbqr(data: ByteArray, isPsbt: Boolean): Boolean {
        stop()
        val a = JSONArray(Native.bbqrFrames(data, isPsbt, BBQR_CHARS))
        frames = (0 until a.length()).map { a.getString(it) }
        index = 0
        if (frames.isEmpty()) {
            view.setImageDrawable(null)
            return false
        }
        main.post(tick)
        return true
    }

    fun stop() {
        main.removeCallbacks(tick)
        if (encoder != 0L) {
            Native.urEncoderFree(encoder)
            encoder = 0L
        }
        frames = emptyList()
    }

    companion object {
        private const val FRAME_MS = 250L
        private const val UR_FRAGMENT = 250
        private const val BBQR_CHARS = 500
        private const val SIZE = 720
        private val writer = QRCodeWriter()

        fun render(text: String): Bitmap {
            val m = writer.encode(
                text,
                BarcodeFormat.QR_CODE,
                SIZE,
                SIZE,
                mapOf(EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.L, EncodeHintType.MARGIN to 2),
            )
            val px = IntArray(m.width * m.height) { i -> if (m.get(i % m.width, i / m.width)) Color.BLACK else Color.WHITE }
            return Bitmap.createBitmap(px, m.width, m.height, Bitmap.Config.ARGB_8888)
        }
    }
}
