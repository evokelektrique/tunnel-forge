package io.github.evokelektrique.tunnelforge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

class VpnRoutePlannerTest {
    @Test
    fun `full tunnel mode routes all active families without LAN bypass`() {
        val v4Peer = InetAddress.getByName("198.51.100.10")
        val v6Peer = InetAddress.getByName("2001:db8::10")

        val api33Plan =
            VpnRoutePlanner.planRoutes(
                hasIpv4 = true,
                hasIpv6 = true,
                allowDirectLan = false,
                supportsExcludeRoute = true,
                vpnDnsServers = listOf(InetAddress.getByName("10.0.0.1"), InetAddress.getByName("fd00:7466::53")),
                excludedServerPeers = listOf(v4Peer, v6Peer),
            )
        assertEquals(
            listOf(cidr("0.0.0.0", 0), cidr("::", 0)),
            api33Plan.includedRoutes,
        )
        assertEquals(
            listOf(IpCidr(v4Peer, 32), IpCidr(v6Peer, 128)),
            api33Plan.excludedRoutes,
        )

        val api28Plan =
            VpnRoutePlanner.planRoutes(
                hasIpv4 = true,
                hasIpv6 = false,
                allowDirectLan = false,
                supportsExcludeRoute = false,
                vpnDnsServers = listOf(InetAddress.getByName("10.0.0.1")),
                excludedServerPeers = listOf(v4Peer, v6Peer),
            )
        assertEquals(listOf(cidr("0.0.0.0", 0)), api28Plan.includedRoutes)
        assertTrue(api28Plan.excludedRoutes.isEmpty())
    }

    @Test
    fun `API 33+ direct LAN bypass excludes RFC ranges, retains private DNS, and honors server exclusion`() {
        val publicPeer = InetAddress.getByName("198.51.100.20")
        val privatePeer = InetAddress.getByName("192.168.1.1")
        val plan =
            VpnRoutePlanner.planRoutes(
                hasIpv4 = true,
                hasIpv6 = true,
                allowDirectLan = true,
                supportsExcludeRoute = true,
                vpnDnsServers =
                    listOf(
                        InetAddress.getByName("10.0.0.1"),
                        InetAddress.getByName("192.168.1.53"),
                        InetAddress.getByName("192.168.1.1"), // matches excluded peer: must stay excluded
                        InetAddress.getByName("1.1.1.1"), // public: already covered by 0.0.0.0/0
                        InetAddress.getByName("127.0.0.1"), // loopback: never retained
                        InetAddress.getByName("255.255.255.255"), // exact broadcast: never retained
                        InetAddress.getByName("fd00:7466::53"),
                        InetAddress.getByName("2606:4700:4700::1111"), // public v6
                        InetAddress.getByName("::1"), // loopback v6
                    ),
                excludedServerPeers = listOf(publicPeer, privatePeer),
            )

        assertEquals(
            listOf(
                cidr("0.0.0.0", 0),
                cidr("::", 0),
                cidr("10.0.0.1", 32),
                cidr("192.168.1.53", 32),
                cidr("fd00:7466::53", 128),
            ),
            plan.includedRoutes,
        )
        assertEquals(
            VpnRoutePlanner.LAN_BYPASS_IPV4_CIDRS +
                listOf(IpCidr(publicPeer, 32)) +
                VpnRoutePlanner.LAN_BYPASS_IPV6_CIDRS,
            plan.excludedRoutes,
        )
    }

    @Test
    fun `API 33+ gates included and excluded routes by active IP families`() {
        val v4Only =
            VpnRoutePlanner.planRoutes(
                hasIpv4 = true,
                hasIpv6 = false,
                allowDirectLan = true,
                supportsExcludeRoute = true,
                vpnDnsServers = listOf(InetAddress.getByName("fd00:7466::53"), InetAddress.getByName("10.0.0.1")),
                excludedServerPeers = listOf(InetAddress.getByName("2001:db8::1")),
            )
        assertEquals(listOf(cidr("0.0.0.0", 0), cidr("10.0.0.1", 32)), v4Only.includedRoutes)
        assertEquals(VpnRoutePlanner.LAN_BYPASS_IPV4_CIDRS, v4Only.excludedRoutes)

        val v6Only =
            VpnRoutePlanner.planRoutes(
                hasIpv4 = false,
                hasIpv6 = true,
                allowDirectLan = true,
                supportsExcludeRoute = true,
                vpnDnsServers = listOf(InetAddress.getByName("fd00:7466::53"), InetAddress.getByName("10.0.0.1")),
                excludedServerPeers = listOf(InetAddress.getByName("198.51.100.1")),
            )
        assertEquals(listOf(cidr("::", 0), cidr("fd00:7466::53", 128)), v6Only.includedRoutes)
        assertEquals(VpnRoutePlanner.LAN_BYPASS_IPV6_CIDRS, v6Only.excludedRoutes)
    }

    @Test
    fun `API 28-32 IPv4 complement exactly partitions entire 32-bit address space without overlap or gaps`() {
        val plan =
            VpnRoutePlanner.planRoutes(
                hasIpv4 = true,
                hasIpv6 = false,
                allowDirectLan = true,
                supportsExcludeRoute = false,
                vpnDnsServers = emptyList(),
                excludedServerPeers = emptyList(),
            )
        assertTrue(plan.excludedRoutes.isEmpty())

        val included = plan.includedRoutes
        assertTrue(included.isNotEmpty())
        for (cidr in included) {
            assertTrue(cidr.address is Inet4Address)
            assertFalse("Base address must not be loopback: $cidr", cidr.address.isLoopbackAddress)
            val v4 = ipv4ToLong(cidr.address as Inet4Address)
            val hostBits = 32 - cidr.prefixLength
            val hostMask = if (hostBits == 32) 0xFFFF_FFFFL else (1L shl hostBits) - 1L
            assertEquals("Host bits must be zero for $cidr", 0L, v4 and hostMask)
        }

        val combinedIntervals =
            (included + VpnRoutePlanner.LAN_BYPASS_IPV4_CIDRS)
                .map { ipv4Range(it) }
                .sortedWith(compareBy<Pair<Long, Long>>({ it.first }, { it.second }))

        assertEquals(0L, combinedIntervals.first().first)
        for (i in 0 until combinedIntervals.lastIndex) {
            val current = combinedIntervals[i]
            val next = combinedIntervals[i + 1]
            assertTrue(
                "Intervals must not overlap or leave gaps: $current vs $next",
                current.second + 1L == next.first,
            )
        }
        assertEquals(0xFFFF_FFFFL, combinedIntervals.last().second)

        // Boundary assertions: bypassed ranges vs VPN-routed ranges (including CGNAT 100.64.0.0/10)
        assertFalse(isIncludedV4("10.0.0.1", included))
        assertFalse(isIncludedV4("10.255.255.255", included))
        assertTrue(isIncludedV4("9.255.255.255", included))
        assertTrue(isIncludedV4("11.0.0.0", included))

        assertFalse(isIncludedV4("169.254.0.1", included))
        assertTrue(isIncludedV4("169.253.255.255", included))
        assertTrue(isIncludedV4("169.255.0.0", included))

        assertFalse(isIncludedV4("172.16.0.1", included))
        assertFalse(isIncludedV4("172.31.255.254", included))
        assertTrue(isIncludedV4("172.15.255.255", included))
        assertTrue(isIncludedV4("172.32.0.0", included))

        assertFalse(isIncludedV4("192.168.1.1", included))
        assertTrue(isIncludedV4("192.167.255.255", included))
        assertTrue(isIncludedV4("192.169.0.0", included))

        assertFalse(isIncludedV4("224.0.0.251", included))
        assertFalse(isIncludedV4("239.255.255.250", included))
        assertTrue(isIncludedV4("223.255.255.255", included))
        assertTrue(isIncludedV4("240.0.0.0", included))

        assertFalse(isIncludedV4("255.255.255.255", included))
        assertTrue(isIncludedV4("255.255.255.254", included))

        // RFC 6598 CGNAT must stay routed through VPN
        assertTrue(isIncludedV4("100.64.0.1", included))
        assertTrue(isIncludedV4("100.127.255.254", included))
    }

    @Test
    fun `API 28-32 IPv6 complement emits 8 prefixes and partitions entire 128-bit space`() {
        val plan =
            VpnRoutePlanner.planRoutes(
                hasIpv4 = false,
                hasIpv6 = true,
                allowDirectLan = true,
                supportsExcludeRoute = false,
                vpnDnsServers = emptyList(),
                excludedServerPeers = emptyList(),
            )
        assertTrue(plan.excludedRoutes.isEmpty())

        val included = plan.includedRoutes
        assertEquals(8, included.size)
        for (cidr in included) {
            assertTrue(cidr.address is Inet6Address)
            assertFalse("Base address must not be loopback: $cidr", cidr.address.isLoopbackAddress)
            val v6 = BigInteger(1, cidr.address.address)
            val hostBits = 128 - cidr.prefixLength
            val hostMask = BigInteger.ONE.shiftLeft(hostBits).subtract(BigInteger.ONE)
            assertEquals("Host bits must be zero for $cidr", BigInteger.ZERO, v6.and(hostMask))
        }

        val combinedIntervals =
            (included + VpnRoutePlanner.LAN_BYPASS_IPV6_CIDRS)
                .map { ipv6Range(it) }
                .sortedWith(compareBy<Pair<BigInteger, BigInteger>>({ it.first }, { it.second }))

        assertEquals(BigInteger.ZERO, combinedIntervals.first().first)
        for (i in 0 until combinedIntervals.lastIndex) {
            val current = combinedIntervals[i]
            val next = combinedIntervals[i + 1]
            assertEquals(current.second.add(BigInteger.ONE), next.first)
        }
        assertEquals(
            BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE),
            combinedIntervals.last().second,
        )

        assertFalse(isIncludedV6("fc00::1", included))
        assertFalse(isIncludedV6("fd00:7466::53", included))
        assertTrue(isIncludedV6("fbff:ffff::1", included))
        assertTrue(isIncludedV6("fe00::1", included))

        assertFalse(isIncludedV6("fe80::1", included))
        assertFalse(isIncludedV6("febf::1", included))
        assertTrue(isIncludedV6("fe7f:ffff::1", included))
        assertTrue(isIncludedV6("fec0::1", included))

        assertFalse(isIncludedV6("ff02::fb", included))
        assertTrue(isIncludedV6("feff:ffff::1", included))
    }

    @Test
    fun `API 28-32 retains private DNS host routes and respects server peer exclusion`() {
        val plan =
            VpnRoutePlanner.planRoutes(
                hasIpv4 = true,
                hasIpv6 = true,
                allowDirectLan = true,
                supportsExcludeRoute = false,
                vpnDnsServers =
                    listOf(
                        InetAddress.getByName("10.0.0.1"),
                        InetAddress.getByName("192.168.1.1"),
                        InetAddress.getByName("fd00:7466::53"),
                    ),
                excludedServerPeers = listOf(InetAddress.getByName("192.168.1.1")),
            )

        assertTrue(plan.includedRoutes.contains(cidr("10.0.0.1", 32)))
        assertTrue(plan.includedRoutes.contains(cidr("fd00:7466::53", 128)))
        assertFalse(plan.includedRoutes.contains(cidr("192.168.1.1", 32)))
    }

    @Test
    fun `blocking kill-switch TUN plan honors allowDirectLan without DNS routes`() {
        val blockingOff =
            VpnRoutePlanner.planRoutes(
                hasIpv4 = true,
                hasIpv6 = true,
                allowDirectLan = false,
                supportsExcludeRoute = true,
                vpnDnsServers = emptyList(),
                excludedServerPeers = emptyList(),
            )
        assertEquals(listOf(cidr("0.0.0.0", 0), cidr("::", 0)), blockingOff.includedRoutes)
        assertTrue(blockingOff.excludedRoutes.isEmpty())

        val blockingOnApi33 =
            VpnRoutePlanner.planRoutes(
                hasIpv4 = true,
                hasIpv6 = true,
                allowDirectLan = true,
                supportsExcludeRoute = true,
                vpnDnsServers = emptyList(),
                excludedServerPeers = emptyList(),
            )
        assertEquals(listOf(cidr("0.0.0.0", 0), cidr("::", 0)), blockingOnApi33.includedRoutes)
        assertEquals(
            VpnRoutePlanner.LAN_BYPASS_IPV4_CIDRS + VpnRoutePlanner.LAN_BYPASS_IPV6_CIDRS,
            blockingOnApi33.excludedRoutes,
        )

        val blockingOnApi28 =
            VpnRoutePlanner.planRoutes(
                hasIpv4 = true,
                hasIpv6 = true,
                allowDirectLan = true,
                supportsExcludeRoute = false,
                vpnDnsServers = emptyList(),
                excludedServerPeers = emptyList(),
            )
        assertFalse(blockingOnApi28.includedRoutes.contains(cidr("10.0.0.1", 32)))
        assertFalse(blockingOnApi28.includedRoutes.contains(cidr("fd00:7466::53", 128)))
        assertTrue(blockingOnApi28.includedRoutes.contains(cidr("255.255.255.254", 32)))
        assertFalse(blockingOnApi28.includedRoutes.any { it.prefixLength == 128 })
        assertTrue(blockingOnApi28.excludedRoutes.isEmpty())
    }

    private fun isIncludedV4(host: String, routes: List<IpCidr>): Boolean {
        val addr = ipv4ToLong(InetAddress.getByName(host) as Inet4Address)
        return routes.any { cidr ->
            val (start, end) = ipv4Range(cidr)
            addr in start..end
        }
    }

    private fun isIncludedV6(host: String, routes: List<IpCidr>): Boolean {
        val addr = BigInteger(1, (InetAddress.getByName(host) as Inet6Address).address)
        return routes.any { cidr ->
            val (start, end) = ipv6Range(cidr)
            addr >= start && addr <= end
        }
    }

    private fun ipv4Range(cidr: IpCidr): Pair<Long, Long> {
        val addr = ipv4ToLong(cidr.address as Inet4Address)
        val hostBits = 32 - cidr.prefixLength
        if (hostBits == 32) return 0L to 0xFFFF_FFFFL
        val mask = ((0xFFFF_FFFFL ushr hostBits) shl hostBits) and 0xFFFF_FFFFL
        val start = addr and mask
        val end = start or ((1L shl hostBits) - 1L)
        return start to end
    }

    private fun ipv6Range(cidr: IpCidr): Pair<BigInteger, BigInteger> {
        val addr = BigInteger(1, (cidr.address as Inet6Address).address)
        val hostBits = 128 - cidr.prefixLength
        val maxV6 = BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE)
        if (hostBits == 128) return BigInteger.ZERO to maxV6
        val hostMask = BigInteger.ONE.shiftLeft(hostBits).subtract(BigInteger.ONE)
        val netMask = maxV6.xor(hostMask)
        val start = addr.and(netMask)
        val end = start.or(hostMask)
        return start to end
    }

    private fun ipv4ToLong(addr: Inet4Address): Long {
        val b = addr.address
        return ((b[0].toLong() and 0xFFL) shl 24) or
            ((b[1].toLong() and 0xFFL) shl 16) or
            ((b[2].toLong() and 0xFFL) shl 8) or
            (b[3].toLong() and 0xFFL)
    }

    private fun cidr(host: String, prefixLength: Int): IpCidr =
        IpCidr(InetAddress.getByName(host), prefixLength)
}
