package io.github.evokelektrique.tunnelforge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ProxyExposurePlannerTest {

    @Test
    fun lanDisabledFallsBackToLoopback() {
        val exposure =
            ProxyExposurePlanner.choose(
                httpPort = 8080,
                socksPort = 1080,
                lanRequested = false,
                candidates =
                    listOf(
                        ProxyInterfaceCandidate(
                            interfaceName = "wlan0",
                            address = "192.168.1.24",
                            transport = ProxyInterfaceTransport.WIFI,
                            isActive = true,
                            isPrivateAddress = true,
                        ),
                    ),
            )

        assertFalse(exposure.lanActive)
        assertEquals("127.0.0.1", exposure.displayAddress)
        assertEquals(listOf("127.0.0.1"), exposure.displayAddresses())
        assertEquals(listOf("127.0.0.1"), exposure.copy(ipv6LoopbackAvailable = false).listenerBindAddresses())
        assertEquals(listOf("127.0.0.1", "::1"), exposure.copy(ipv6LoopbackAvailable = true).listenerBindAddresses())
        assertEquals("HTTP 127.0.0.1:8080, SOCKS5 127.0.0.1:1080", exposure.endpointSummary())
    }

    @Test
    fun prefersHotspotAddressOverCellularUplink() {
        val exposure =
            ProxyExposurePlanner.choose(
                httpPort = 8080,
                socksPort = 1080,
                lanRequested = true,
                candidates =
                    listOf(
                        ProxyInterfaceCandidate(
                            interfaceName = "rmnet_data0",
                            address = "10.15.18.4",
                            transport = ProxyInterfaceTransport.CELLULAR,
                            isActive = true,
                            isPrivateAddress = true,
                        ),
                        ProxyInterfaceCandidate(
                            interfaceName = "ap0",
                            address = "192.168.43.1",
                            transport = ProxyInterfaceTransport.HOTSPOT,
                            isActive = false,
                            isPrivateAddress = true,
                        ),
                    ),
            )

        assertTrue(exposure.lanActive)
        assertEquals("192.168.43.1", exposure.displayAddress)
        assertEquals(listOf("127.0.0.1", "192.168.43.1"), exposure.displayAddresses())
        assertEquals(
            "HTTP 127.0.0.1:8080, 192.168.43.1:8080; SOCKS5 127.0.0.1:1080, 192.168.43.1:1080",
            exposure.endpointSummary(),
        )
    }

    @Test
    fun fallsBackToLoopbackWhenNoShareableCandidateExists() {
        val exposure =
            ProxyExposurePlanner.choose(
                httpPort = 8080,
                socksPort = 1080,
                lanRequested = true,
                candidates =
                    listOf(
                        ProxyInterfaceCandidate(
                            interfaceName = "rmnet_data0",
                            address = "100.72.1.5",
                            transport = ProxyInterfaceTransport.CELLULAR,
                            isActive = true,
                            isPrivateAddress = false,
                        ),
                    ),
            )

        assertFalse(exposure.lanActive)
        assertEquals("127.0.0.1", exposure.displayAddress)
        assertEquals(listOf("127.0.0.1"), exposure.displayAddresses())
        assertEquals(ProxyExposurePlanner.LAN_UNAVAILABLE_WARNING, exposure.warning)
    }

    @Test
    fun rejectsCellularPrivateAndPublicWifiCandidates() {
        val exposure =
            ProxyExposurePlanner.choose(
                httpPort = 8080,
                socksPort = 1080,
                lanRequested = true,
                candidates =
                    listOf(
                        ProxyInterfaceCandidate(
                            interfaceName = "rmnet_data0",
                            address = "10.0.0.1",
                            transport = ProxyInterfaceTransport.CELLULAR,
                            isActive = true,
                            isPrivateAddress = true,
                        ),
                        ProxyInterfaceCandidate(
                            interfaceName = "wlan0",
                            address = "8.8.8.8",
                            transport = ProxyInterfaceTransport.WIFI,
                            isActive = true,
                            isPrivateAddress = false,
                        ),
                    ),
            )

        assertFalse(exposure.lanActive)
        assertEquals("127.0.0.1", exposure.displayAddress)
    }

    @Test
    fun exposesLanIpv6UlaWithBracketsAndRejectsGlobalIpv6() {
        val exposure =
            ProxyExposurePlanner.choose(
                httpPort = 8080,
                socksPort = 1080,
                lanRequested = true,
                candidates =
                    listOf(
                        ProxyInterfaceCandidate(
                            interfaceName = "wlan0",
                            address = "192.168.1.24",
                            transport = ProxyInterfaceTransport.WIFI,
                            isActive = true,
                            isPrivateAddress = true,
                        ),
                        ProxyInterfaceCandidate(
                            interfaceName = "wlan0",
                            address = "fd12:3456:789a::1",
                            transport = ProxyInterfaceTransport.WIFI,
                            isActive = true,
                            isPrivateAddress = true,
                        ),
                        ProxyInterfaceCandidate(
                            interfaceName = "wlan0",
                            address = "2001:db8::99",
                            transport = ProxyInterfaceTransport.WIFI,
                            isActive = true,
                            isPrivateAddress = false,
                        ),
                    ),
            )

        assertTrue(exposure.lanActive)
        assertEquals("192.168.1.24", exposure.displayAddress)
        assertEquals("fd12:3456:789a::1", exposure.lanIpv6Address)
        assertEquals(
            listOf("127.0.0.1", "::1", "192.168.1.24", "fd12:3456:789a::1"),
            exposure.copy(ipv6LoopbackAvailable = true).listenerBindAddresses(),
        )
        assertEquals(
            listOf("127.0.0.1", "192.168.1.24", "fd12:3456:789a::1"),
            exposure.copy(ipv6LoopbackAvailable = false).listenerBindAddresses(),
        )
        assertEquals(
            listOf("127.0.0.1", "192.168.1.24", "fd12:3456:789a::1"),
            exposure.displayAddresses(),
        )
        assertEquals(
            "HTTP 127.0.0.1:8080, 192.168.1.24:8080, [fd12:3456:789a::1]:8080; " +
                "SOCKS5 127.0.0.1:1080, 192.168.1.24:1080, [fd12:3456:789a::1]:1080",
            exposure.endpointSummary(),
        )

        val guaOnly =
            ProxyExposurePlanner.choose(
                httpPort = 8080,
                socksPort = 1080,
                lanRequested = true,
                candidates =
                    listOf(
                        ProxyInterfaceCandidate(
                            interfaceName = "wlan0",
                            address = "2001:db8::99",
                            transport = ProxyInterfaceTransport.WIFI,
                            isActive = true,
                            isPrivateAddress = false,
                        ),
                    ),
            )
        assertFalse(guaOnly.lanActive)
        assertEquals(null, guaOnly.lanIpv6Address)
    }

    @Test
    fun classifiesStackedAndVendorCellularInterfacesWithoutCapabilities() {
        val cellularNames =
            listOf(
                "rmnet_data0",
                "v4-rmnet_data0",
                "ccmni0",
                "v4-ccmni0",
                "pdp0",
                "v4-pdp0",
                "seth_lte0",
                "v4-seth_lte0",
                "wwan0",
                "v4-wwan0",
                "epdg0",
                "radio0",
            )
        for (iface in cellularNames) {
            assertEquals(
                "Expected $iface to classify as CELLULAR",
                ProxyInterfaceTransport.CELLULAR,
                resolveTransport(iface, capabilities = null),
            )
        }
        assertEquals(ProxyInterfaceTransport.WIFI, resolveTransport("wlan0", capabilities = null))
        assertEquals(ProxyInterfaceTransport.HOTSPOT, resolveTransport("ap0", capabilities = null))
    }
}
