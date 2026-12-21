package org.continuon.aegis

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.ImageFormat
import android.graphics.SurfaceTexture
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.hardware.camera2.params.OutputConfiguration
import android.hardware.camera2.params.SessionConfiguration
import android.media.ImageReader
import android.os.Handler
import android.os.HandlerThread
import android.util.Size
import android.view.Surface
import android.view.TextureView
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.ReaderException
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import java.util.concurrent.Executor

/**
 * Camera2 preview plus QR decoding with ZXing. Platform camera APIs only, so
 * the app needs no library beyond ZXing core.
 *
 * Each decoded frame's text goes to [onText] on the main thread. Repeats of
 * the previous text are dropped; the Rust scanner ignores repeated fragments
 * anyway. Nothing here interprets the text.
 */
class CameraScanner(
    private val context: Context,
    private val preview: TextureView,
    private val mainExecutor: Executor,
    private val onText: (String) -> Unit,
) {
    private var thread: HandlerThread? = null
    private var handler: Handler? = null
    private var device: CameraDevice? = null
    private var session: CameraCaptureSession? = null
    private var reader: ImageReader? = null
    // Written by resetLast() on the main thread, read on the camera thread.
    @Volatile private var last: String? = null
    // One token per start(); stop() clears it. A callback acts only while its
    // own run's token is current, so one queued before stop() does nothing,
    // even after a later start(): none touches a closed reader or opens a
    // camera late.
    @Volatile private var run: Any? = null
    private val zxing = MultiFormatReader().apply {
        setHints(
            mapOf(
                DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
                DecodeHintType.TRY_HARDER to true,
            )
        )
    }

    fun start() {
        val token = Any()
        run = token
        val t = HandlerThread("aegis-camera").also { it.start() }
        thread = t
        handler = Handler(t.looper)
        if (preview.isAvailable) open(token) else preview.surfaceTextureListener = object : TextureView.SurfaceTextureListener {
            override fun onSurfaceTextureAvailable(s: SurfaceTexture, w: Int, h: Int) = open(token)
            override fun onSurfaceTextureSizeChanged(s: SurfaceTexture, w: Int, h: Int) {}
            override fun onSurfaceTextureDestroyed(s: SurfaceTexture) = true
            override fun onSurfaceTextureUpdated(s: SurfaceTexture) {}
        }
    }

    /** Between start() and stop(). */
    fun running(): Boolean = run != null

    /** Accept the same text again (after the caller reset its scan). */
    fun resetLast() {
        last = null
    }

    fun stop() {
        run = null
        session?.close(); session = null
        device?.close(); device = null
        val r = reader
        reader = null
        val h = handler
        // Close the reader on the camera thread, after every frame callback
        // queued before it, then let the thread finish.
        if (r != null && (h == null || !h.post { r.close() })) r.close()
        thread?.quitSafely(); thread = null; handler = null
    }

    @SuppressLint("MissingPermission") // the activity checks CAMERA first
    private fun open(token: Any) {
        if (run !== token) return
        val cm = context.getSystemService(CameraManager::class.java)!!
        val id = cm.cameraIdList.firstOrNull {
            cm.getCameraCharacteristics(it).get(CameraCharacteristics.LENS_FACING) == CameraCharacteristics.LENS_FACING_BACK
        } ?: cm.cameraIdList.firstOrNull() ?: return
        val map = cm.getCameraCharacteristics(id).get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP) ?: return
        // A mid-size YUV stream: dense animated QR frames need detail, but
        // decoding every frame must keep up.
        val size = map.getOutputSizes(ImageFormat.YUV_420_888)
            .filter { it.width <= 1920 && it.height <= 1080 }
            .maxByOrNull { it.width * it.height } ?: Size(1280, 720)
        val r = ImageReader.newInstance(size.width, size.height, ImageFormat.YUV_420_888, 2)
        val h = handler
        r.setOnImageAvailableListener({ decode(it, token) }, h)
        reader = r
        cm.openCamera(id, object : CameraDevice.StateCallback() {
            override fun onOpened(d: CameraDevice) {
                if (run !== token) { d.close(); return }
                device = d
                val tex = preview.surfaceTexture ?: return
                tex.setDefaultBufferSize(size.width, size.height)
                val previewSurface = Surface(tex)
                val req = d.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                    addTarget(previewSurface)
                    addTarget(r.surface)
                    set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE)
                }
                val cfg = SessionConfiguration(
                    SessionConfiguration.SESSION_REGULAR,
                    listOf(OutputConfiguration(previewSurface), OutputConfiguration(r.surface)),
                    { cmd -> h?.post(cmd) },
                    object : CameraCaptureSession.StateCallback() {
                        override fun onConfigured(s: CameraCaptureSession) {
                            if (run !== token) { s.close(); return }
                            session = s
                            s.setRepeatingRequest(req.build(), null, h)
                        }

                        override fun onConfigureFailed(s: CameraCaptureSession) {}
                    },
                )
                d.createCaptureSession(cfg)
            }

            override fun onDisconnected(d: CameraDevice) { d.close() }
            override fun onError(d: CameraDevice, error: Int) { d.close() }
        }, h)
    }

    private fun decode(r: ImageReader, token: Any) {
        if (run !== token) return
        val img = try {
            r.acquireLatestImage()
        } catch (e: IllegalStateException) {
            null // the reader was closed
        } ?: return
        try {
            val plane = img.planes[0] // luminance
            val w = img.width
            val h = img.height
            val stride = plane.rowStride
            val buf = plane.buffer
            val data = ByteArray(stride * h)
            buf.get(data, 0, minOf(data.size, buf.remaining()))
            val src = PlanarYUVLuminanceSource(data, stride, h, 0, 0, w, h, false)
            val text = try {
                zxing.decodeWithState(BinaryBitmap(HybridBinarizer(src))).text
            } catch (e: ReaderException) {
                null
            } finally {
                zxing.reset()
            }
            if (text != null && text != last) {
                last = text
                // stop() runs on the main thread, so a frame queued before it
                // is dropped here rather than reaching a closed screen.
                mainExecutor.execute { if (run === token) onText(text) }
            }
        } finally {
            img.close()
        }
    }
}
