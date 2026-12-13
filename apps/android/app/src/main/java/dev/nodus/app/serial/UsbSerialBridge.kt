package dev.nodus.app.serial

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbManager
import kotlin.concurrent.thread

data class UsbSerialDeviceInfo(
    val deviceName: String,
    val vendorId: Int,
    val productId: Int,
    val productName: String
)

class UsbSerialBridge(private val context: Context) {
    private val usbManager = context.getSystemService(Context.USB_SERVICE) as UsbManager
    private var conn: UsbDeviceConnection? = null
    private var inEp: UsbEndpoint? = null
    private var outEp: UsbEndpoint? = null
    @Volatile
    private var running = false

    fun listDevices(): List<UsbSerialDeviceInfo> =
        usbManager.deviceList.values.map { d ->
            UsbSerialDeviceInfo(
                deviceName = d.deviceName,
                vendorId = d.vendorId,
                productId = d.productId,
                productName = d.productName ?: "USB Serial (${d.vendorId}:${d.productId})"
            )
        }

    fun hasPermission(device: UsbDevice): Boolean = usbManager.hasPermission(device)

    fun requestPermission(device: UsbDevice, action: String) {
        val intent = PendingIntent.getBroadcast(
            context,
            0,
            Intent(action),
            PendingIntent.FLAG_IMMUTABLE
        )
        usbManager.requestPermission(device, intent)
    }

    fun openFirstAvailable(baudRate: Int, onBytes: (ByteArray) -> Unit): Boolean {
        val dev = usbManager.deviceList.values.firstOrNull { usbManager.hasPermission(it) } ?: return false
        val connection = usbManager.openDevice(dev) ?: return false
        for (i in 0 until dev.interfaceCount) {
            val intf = dev.getInterface(i)
            var epIn: UsbEndpoint? = null
            var epOut: UsbEndpoint? = null
            for (j in 0 until intf.endpointCount) {
                val ep = intf.getEndpoint(j)
                if (ep.type == UsbConstants.USB_ENDPOINT_XFER_BULK) {
                    if (ep.direction == UsbConstants.USB_DIR_IN) epIn = ep else epOut = ep
                }
            }
            if (epIn != null && epOut != null && connection.claimInterface(intf, true)) {
                // CDC-ACM SET_LINE_CODING control transfer (8N1 at baudRate)
                val coding = byteArrayOf(
                    (baudRate and 0xff).toByte(),
                    ((baudRate ushr 8) and 0xff).toByte(),
                    ((baudRate ushr 16) and 0xff).toByte(),
                    ((baudRate ushr 24) and 0xff).toByte(),
                    0, 0, 8
                )
                connection.controlTransfer(0x21, 0x20, 0, 0, coding, coding.size, 500)
                conn = connection
                inEp = epIn
                outEp = epOut
                running = true
                thread(isDaemon = true) {
                    val buf = ByteArray(1024)
                    while (running) {
                        val n = connection.bulkTransfer(epIn, buf, buf.size, 250)
                        if (n > 0) {
                            onBytes(buf.copyOf(n))
                        }
                    }
                }
                return true
            }
        }
        connection.close()
        return false
    }

    fun write(bytes: ByteArray): Int {
        val c = conn ?: return -1
        val ep = outEp ?: return -1
        return c.bulkTransfer(ep, bytes, bytes.size, 500)
    }

    fun close() {
        running = false
        conn?.close()
        conn = null
    }
}
