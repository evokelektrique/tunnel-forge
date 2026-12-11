package io.github.evokelektrique.tunnelforge

import java.math.BigInteger
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

/** Network prefix represented as a canonical network address and prefix length. */
internal data class IpCidr(
    val address: InetAddress,
    val prefixLength: Int,
) {
    override fun toString(): String = "${address.hostAddress}/$prefixLength"
}

/** Included and excluded VPN TUN routes for a single interface configuration. */
internal data class VpnRoutePlan(
    val includedRoutes: List<IpCidr>,
    val excludedRoutes: List<IpCidr>,
)

/**
 * Pure JVM route planner for Android VpnService TUN configuration.
 *
 * Computes full-tunnel or direct-LAN-bypass route plans across API 33+ (`excludeRoute`)
 * and API 28-32 (exact complement CIDRs) while preserving active VPN DNS reachability
 * and VPN server peer exclusions.
 */
internal object VpnRoutePlanner {
    val LAN_BYPASS_IPV4_CIDRS: List<IpCidr> =
        listOf(
            cidr("10.0.0.0", 8),
            cidr("169.254.0.0", 16),
            cidr("172.16.0.0", 12),
            cidr("192.168.0.0", 16),
            cidr("224.0.0.0", 4),
            cidr("255.255.255.255", 32),
        )

    val LAN_BYPASS_IPV6_CIDRS: List<IpCidr> =
        listOf(
            cidr("fc00::", 7),
            cidr("fe80::", 10),
            cidr("ff00::", 8),
        )

    private val DEFAULT_IPV4 = cidr("0.0.0.0", 0)
    private val DEFAULT_IPV6 = cidr("::", 0)

    private const val IPV4_MAX = 0xFFFF_FFFFL
    private val IPV6_MAX = BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE)

    private val COMPLEMENT_IPV4_CIDRS: List<IpCidr> by lazy {
        computeIpv4Complement(LAN_BYPASS_IPV4_CIDRS)
    }

    private val COMPLEMENT_IPV6_CIDRS: List<IpCidr> by lazy {
        computeIpv6Complement(LAN_BYPASS_IPV6_CIDRS)
    }

    fun planRoutes(
        hasIpv4: Boolean,
        hasIpv6: Boolean,
        allowDirectLan: Boolean,
        supportsExcludeRoute: Boolean,
        vpnDnsServers: List<InetAddress>,
        excludedServerPeers: List<InetAddress>,
    ): VpnRoutePlan {
        val excludedV4 =
            if (hasIpv4) {
                excludedServerPeers.filterIsInstance<Inet4Address>().distinctBy { ipv4ToLong(it) }
            } else {
                emptyList()
            }
        val excludedV6 =
            if (hasIpv6) {
                excludedServerPeers.filterIsInstance<Inet6Address>().distinctBy { ipv6ToBigInt(it) }
            } else {
                emptyList()
            }

        if (!allowDirectLan) {
            val included =
                buildList {
                    if (hasIpv4) add(DEFAULT_IPV4)
                    if (hasIpv6) add(DEFAULT_IPV6)
                }
            val excluded =
                if (supportsExcludeRoute) {
                    buildList {
                        excludedV4.forEach { add(IpCidr(it, 32)) }
                        excludedV6.forEach { add(IpCidr(it, 128)) }
                    }
                } else {
                    emptyList()
                }
            return VpnRoutePlan(includedRoutes = included, excludedRoutes = excluded)
        }

        val excludedV4Set = excludedV4.mapTo(HashSet()) { ipv4ToLong(it) }
        val excludedV6Set = excludedV6.mapTo(HashSet()) { ipv6ToBigInt(it) }

        val retainedDnsRoutes =
            buildList {
                val seenV4 = HashSet<Long>()
                val seenV6 = HashSet<BigInteger>()
                for (dns in vpnDnsServers) {
                    if (dns.isLoopbackAddress) continue
                    when (dns) {
                        is Inet4Address -> {
                            if (!hasIpv4) continue
                            val v4 = ipv4ToLong(dns)
                            if (v4 in excludedV4Set) continue
                            if (isExactHostBypassV4(v4)) continue
                            if (isInIpv4Cidrs(v4, LAN_BYPASS_IPV4_CIDRS) && seenV4.add(v4)) {
                                add(IpCidr(dns, 32))
                            }
                        }

                        is Inet6Address -> {
                            if (!hasIpv6) continue
                            val v6 = ipv6ToBigInt(dns)
                            if (v6 in excludedV6Set) continue
                            if (isExactHostBypassV6(v6)) continue
                            if (isInIpv6Cidrs(v6, LAN_BYPASS_IPV6_CIDRS) && seenV6.add(v6)) {
                                add(IpCidr(dns, 128))
                            }
                        }
                    }
                }
            }

        if (supportsExcludeRoute) {
            val included =
                buildList {
                    if (hasIpv4) add(DEFAULT_IPV4)
                    if (hasIpv6) add(DEFAULT_IPV6)
                    addAll(retainedDnsRoutes)
                }
            val excluded =
                buildList {
                    if (hasIpv4) {
                        addAll(LAN_BYPASS_IPV4_CIDRS)
                        for (peer in excludedV4) {
                            if (!isInIpv4Cidrs(ipv4ToLong(peer), LAN_BYPASS_IPV4_CIDRS)) {
                                add(IpCidr(peer, 32))
                            }
                        }
                    }
                    if (hasIpv6) {
                        addAll(LAN_BYPASS_IPV6_CIDRS)
                        for (peer in excludedV6) {
                            if (!isInIpv6Cidrs(ipv6ToBigInt(peer), LAN_BYPASS_IPV6_CIDRS)) {
                                add(IpCidr(peer, 128))
                            }
                        }
                    }
                }
            return VpnRoutePlan(includedRoutes = included, excludedRoutes = excluded)
        }

        val included =
            buildList {
                if (hasIpv4) addAll(COMPLEMENT_IPV4_CIDRS)
                if (hasIpv6) addAll(COMPLEMENT_IPV6_CIDRS)
                addAll(retainedDnsRoutes)
            }
        return VpnRoutePlan(includedRoutes = included, excludedRoutes = emptyList())
    }

    private fun isExactHostBypassV4(addr: Long): Boolean =
        LAN_BYPASS_IPV4_CIDRS.any { cidr ->
            cidr.prefixLength == 32 && ipv4ToLong(cidr.address as Inet4Address) == addr
        }

    private fun isExactHostBypassV6(addr: BigInteger): Boolean =
        LAN_BYPASS_IPV6_CIDRS.any { cidr ->
            cidr.prefixLength == 128 && ipv6ToBigInt(cidr.address as Inet6Address) == addr
        }

    private fun isInIpv4Cidrs(addr: Long, cidrs: List<IpCidr>): Boolean =
        cidrs.any { cidr ->
            val (start, end) = ipv4Range(cidr)
            addr in start..end
        }

    private fun isInIpv6Cidrs(addr: BigInteger, cidrs: List<IpCidr>): Boolean =
        cidrs.any { cidr ->
            val (start, end) = ipv6Range(cidr)
            addr >= start && addr <= end
        }

    private fun computeIpv4Complement(excluded: List<IpCidr>): List<IpCidr> {
        val sorted =
            excluded
                .map { ipv4Range(it) }
                .sortedWith(compareBy<Pair<Long, Long>>({ it.first }, { it.second }))
        val merged = mutableListOf<Pair<Long, Long>>()
        for (range in sorted) {
            if (merged.isEmpty() || range.first > merged.last().second + 1L) {
                merged.add(range)
            } else {
                val prev = merged.removeAt(merged.lastIndex)
                merged.add(prev.first to maxOf(prev.second, range.second))
            }
        }
        val complementRanges = mutableListOf<Pair<Long, Long>>()
        var cursor = 0L
        for ((exStart, exEnd) in merged) {
            if (cursor < exStart) {
                complementRanges.add(cursor to (exStart - 1L))
            }
            cursor = exEnd + 1L
        }
        if (cursor <= IPV4_MAX) {
            complementRanges.add(cursor to IPV4_MAX)
        }
        val out = mutableListOf<IpCidr>()
        for ((rangeStart, rangeEnd) in complementRanges) {
            var current = rangeStart
            while (current <= rangeEnd) {
                val maxAlignBits = if (current == 0L) 32 else minOf(32, java.lang.Long.numberOfTrailingZeros(current))
                val remaining = rangeEnd - current + 1L
                val maxSizeBits = 63 - java.lang.Long.numberOfLeadingZeros(remaining)
                val blockBits = minOf(maxAlignBits, maxSizeBits)
                out.add(IpCidr(longToIpv4(current), 32 - blockBits))
                current += (1L shl blockBits)
            }
        }
        return out
    }

    private fun computeIpv6Complement(excluded: List<IpCidr>): List<IpCidr> {
        val sorted =
            excluded
                .map { ipv6Range(it) }
                .sortedWith(compareBy<Pair<BigInteger, BigInteger>>({ it.first }, { it.second }))
        val merged = mutableListOf<Pair<BigInteger, BigInteger>>()
        for (range in sorted) {
            if (merged.isEmpty() || range.first > merged.last().second.add(BigInteger.ONE)) {
                merged.add(range)
            } else {
                val prev = merged.removeAt(merged.lastIndex)
                merged.add(prev.first to prev.second.max(range.second))
            }
        }
        val complementRanges = mutableListOf<Pair<BigInteger, BigInteger>>()
        var cursor = BigInteger.ZERO
        for ((exStart, exEnd) in merged) {
            if (cursor < exStart) {
                complementRanges.add(cursor to exStart.subtract(BigInteger.ONE))
            }
            cursor = exEnd.add(BigInteger.ONE)
        }
        if (cursor <= IPV6_MAX) {
            complementRanges.add(cursor to IPV6_MAX)
        }
        val out = mutableListOf<IpCidr>()
        for ((rangeStart, rangeEnd) in complementRanges) {
            var current = rangeStart
            while (current <= rangeEnd) {
                val maxAlignBits = if (current.signum() == 0) 128 else minOf(128, current.lowestSetBit)
                val remaining = rangeEnd.subtract(current).add(BigInteger.ONE)
                val maxSizeBits = remaining.bitLength() - 1
                val blockBits = minOf(maxAlignBits, maxSizeBits)
                out.add(IpCidr(bigIntToIpv6(current), 128 - blockBits))
                current = current.add(BigInteger.ONE.shiftLeft(blockBits))
            }
        }
        return out
    }

    private fun ipv4Range(cidr: IpCidr): Pair<Long, Long> {
        val addr = ipv4ToLong(cidr.address as Inet4Address)
        val hostBits = 32 - cidr.prefixLength
        if (hostBits == 32) return 0L to IPV4_MAX
        val mask = ((IPV4_MAX ushr hostBits) shl hostBits) and IPV4_MAX
        val start = addr and mask
        val end = start or ((1L shl hostBits) - 1L)
        return start to end
    }

    private fun ipv6Range(cidr: IpCidr): Pair<BigInteger, BigInteger> {
        val addr = ipv6ToBigInt(cidr.address as Inet6Address)
        val hostBits = 128 - cidr.prefixLength
        if (hostBits == 128) return BigInteger.ZERO to IPV6_MAX
        val hostMask = BigInteger.ONE.shiftLeft(hostBits).subtract(BigInteger.ONE)
        val netMask = IPV6_MAX.xor(hostMask)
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

    private fun longToIpv4(value: Long): InetAddress {
        val bytes =
            byteArrayOf(
                ((value ushr 24) and 0xFFL).toByte(),
                ((value ushr 16) and 0xFFL).toByte(),
                ((value ushr 8) and 0xFFL).toByte(),
                (value and 0xFFL).toByte(),
            )
        return InetAddress.getByAddress(bytes)
    }

    private fun ipv6ToBigInt(addr: Inet6Address): BigInteger = BigInteger(1, addr.address)

    private fun bigIntToIpv6(value: BigInteger): InetAddress {
        val raw = value.toByteArray()
        val bytes = ByteArray(16)
        val srcOffset = if (raw.size > 16) raw.size - 16 else 0
        val copyLen = minOf(raw.size, 16)
        System.arraycopy(raw, srcOffset, bytes, 16 - copyLen, copyLen)
        return InetAddress.getByAddress(bytes)
    }

    private fun cidr(host: String, prefixLength: Int): IpCidr =
        IpCidr(InetAddress.getByName(host), prefixLength)
}
