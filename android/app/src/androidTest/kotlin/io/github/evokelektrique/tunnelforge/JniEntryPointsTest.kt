package io.github.evokelektrique.tunnelforge

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.lang.reflect.Modifier

/**
 * Widget/integration tests mock the VPN channel, so they never exercise JNI. These calls stay on
 * low-risk native entrypoints and should fail immediately if library loading or RegisterNatives is broken.
 */
@RunWith(AndroidJUnit4::class)
class JniEntryPointsTest {
    @Test
    fun nativeCodeCanStillResolveKotlinJniPeers() {
        val protect =
            TunnelVpnService::class.java.getDeclaredMethod(
                "protectSocketFd",
                Int::class.javaPrimitiveType,
            )
        assertTrue(Modifier.isStatic(protect.modifiers))
        protect.isAccessible = true
        assertTrue(protect.invoke(null, -1) is Boolean)

        val bind =
            ProxyTunnelService::class.java.getDeclaredMethod(
                "bindSocketToPhysicalNetwork",
                Int::class.javaPrimitiveType,
            )
        assertTrue(Modifier.isStatic(bind.modifiers))
        assertEquals(false, bind.invoke(null, -1))

        val ready =
            TunnelVpnService::class.java.getDeclaredMethod(
                "onNativeTunnelReady",
                String::class.java,
            )
        assertTrue(Modifier.isStatic(ready.modifiers))
        ready.isAccessible = true
        assertNull(ready.invoke(null, "TUN interface ready; tunnel loop active"))
    }

    @Test
    fun nativeBridgeMethodsAreRegisteredAndCallable() {
        assertTrue(VpnBridge.nativeWaitProxyLoopReady(0) <= 0)
        VpnBridge.nativeStopTunnel()
    }

    @Test
    fun nativeBridgeStartsAndStopsThePackagedGoStack() {
        val gen = VpnBridge.nativeGvisorStart(intArrayOf(192, 0, 2, 1), true, null, 0, false, 1500)
        assertTrue("expected positive stack generation, got $gen", gen > 0L)
        try {
            assertEquals(0, VpnBridge.nativeWaitProxyLoopReady(0))
            val stats = VpnBridge.nativeGvisorStats()
            assertEquals(20, stats.size)
            assertEquals(1L, stats[0])
            val udpHandle = VpnBridge.nativeGvisorUdpOpen(gen, 4)
            assertTrue("expected positive UDP handle, got $udpHandle", udpHandle > 0L)
            assertEquals(0, VpnBridge.nativeGvisorUdpClose(udpHandle))
        } finally {
            VpnBridge.nativeGvisorStop()
        }
        assertEquals(0L, VpnBridge.nativeGvisorStats()[0])
        assertEquals(-1, VpnBridge.nativeWaitProxyLoopReady(0))
    }
}
