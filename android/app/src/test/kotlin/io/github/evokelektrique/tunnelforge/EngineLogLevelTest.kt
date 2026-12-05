package io.github.evokelektrique.tunnelforge

import android.util.Log
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EngineLogLevelTest {
    @Test
    fun fromWireValueDefaultsToDebug() {
        assertEquals(EngineLogLevel.DEBUG, EngineLogLevel.fromWireValue(null))
        assertEquals(EngineLogLevel.DEBUG, EngineLogLevel.fromWireValue("unknown"))
        assertEquals(EngineLogLevel.DEBUG, EngineLogLevel.fromWireValue("debug"))
        assertEquals(EngineLogLevel.ERROR, EngineLogLevel.fromWireValue("error"))
        assertEquals(EngineLogLevel.WARNING, EngineLogLevel.fromWireValue("warning"))
        assertEquals(EngineLogLevel.INFO, EngineLogLevel.fromWireValue("info"))
    }

    @Test
    fun infoLevelForwardsOnlyInfo() {
        EngineLogPolicy.update(EngineLogLevel.INFO)

        assertFalse(VpnTunnelEvents.shouldForwardEngineLog(Log.DEBUG))
        assertTrue(VpnTunnelEvents.shouldForwardEngineLog(Log.INFO))
        assertFalse(VpnTunnelEvents.shouldForwardEngineLog(Log.WARN))
        assertFalse(VpnTunnelEvents.shouldForwardEngineLog(Log.ERROR))
    }

    @Test
    fun warningLevelForwardsOnlyWarning() {
        EngineLogPolicy.update(EngineLogLevel.WARNING)

        assertFalse(VpnTunnelEvents.shouldForwardEngineLog(Log.DEBUG))
        assertFalse(VpnTunnelEvents.shouldForwardEngineLog(Log.INFO))
        assertTrue(VpnTunnelEvents.shouldForwardEngineLog(Log.WARN))
        assertFalse(VpnTunnelEvents.shouldForwardEngineLog(Log.ERROR))
    }

    @Test
    fun errorLevelForwardsOnlyError() {
        EngineLogPolicy.update(EngineLogLevel.ERROR)

        assertFalse(VpnTunnelEvents.shouldForwardEngineLog(Log.DEBUG))
        assertFalse(VpnTunnelEvents.shouldForwardEngineLog(Log.INFO))
        assertFalse(VpnTunnelEvents.shouldForwardEngineLog(Log.WARN))
        assertTrue(VpnTunnelEvents.shouldForwardEngineLog(Log.ERROR))
    }

    @Test
    fun debugLevelForwardsEverything() {
        EngineLogPolicy.update(EngineLogLevel.DEBUG)

        assertTrue(VpnTunnelEvents.shouldForwardEngineLog(Log.DEBUG))
        assertTrue(VpnTunnelEvents.shouldForwardEngineLog(Log.INFO))
        assertTrue(VpnTunnelEvents.shouldForwardEngineLog(Log.WARN))
        assertTrue(VpnTunnelEvents.shouldForwardEngineLog(Log.ERROR))
    }
}
