package dev.nodus.app

import org.junit.Assert.assertEquals
import org.junit.Test

class NodusAndroidUnitTest {
    @Test
    fun packageAndBaudRateCalculationsAreValid() {
        val baudRate = 115200
        val lowByte = (baudRate and 0xff).toByte()
        assertEquals(0x00.toByte(), lowByte)
        assertEquals("dev.nodus.app", MainActivity::class.java.`package`?.name)
    }
}
