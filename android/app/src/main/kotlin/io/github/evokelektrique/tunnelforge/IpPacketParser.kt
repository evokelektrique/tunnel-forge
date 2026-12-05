package io.github.evokelektrique.tunnelforge

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

data class ParsedIpv4Packet(
    val sourceIp: String,
    val destinationIp: String,
    val protocol: Int,
    val payloadOffset: Int,
    val totalLength: Int,
)

data class ParsedIpv6Packet(
    val sourceIp: String,
    val destinationIp: String,
    val protocol: Int,
    val payloadOffset: Int,
    val totalLength: Int,
)

data class ParsedTcpSegment(
    val sourcePort: Int,
    val destinationPort: Int,
    val sequenceNumber: Long,
    val acknowledgementNumber: Long,
    val flags: Int,
    val windowSize: Int,
    val headerLength: Int,
    val payloadOffset: Int,
    val payloadLength: Int,
)

data class ParsedUdpDatagram(
    val sourcePort: Int,
    val destinationPort: Int,
    val length: Int,
    val payloadOffset: Int,
    val payloadLength: Int,
)

data class ParsedIcmpPacket(
    val type: Int,
    val code: Int,
    val nextHopMtu: Int?,
    val payloadOffset: Int,
    val payloadLength: Int,
    val quotedIpv4: ParsedIpv4Packet? = null,
    val quotedTcp: ParsedTcpSegment? = null,
)

object IpPacketParser {
    const val IP_PROTOCOL_ICMP = 1
    const val IP_PROTOCOL_TCP = 6
    const val IP_PROTOCOL_UDP = 17
    private const val IPV6_HEADER_LEN = 40
    private const val IPV6_PROTO_HOPOPT = 0
    private const val IPV6_PROTO_ROUTING = 43
    private const val IPV6_PROTO_FRAGMENT = 44
    private const val IPV6_PROTO_DSTOPTS = 60

    fun parseIpv4(packet: ByteArray): ParsedIpv4Packet? {
        if (packet.size < 20) return null
        val version = (packet[0].toInt() ushr 4) and 0x0f
        if (version != 4) return null
        val ihlWords = packet[0].toInt() and 0x0f
        val headerLength = ihlWords * 4
        if (headerLength < 20 || packet.size < headerLength) return null
        val totalLength = ((packet[2].toInt() and 0xff) shl 8) or (packet[3].toInt() and 0xff)
        if (totalLength < headerLength || totalLength > packet.size) return null
        val protocol = packet[9].toInt() and 0xff
        val sourceIp = InetAddress.getByAddress(packet.copyOfRange(12, 16)).hostAddress ?: return null
        val destinationIp = InetAddress.getByAddress(packet.copyOfRange(16, 20)).hostAddress ?: return null
        return ParsedIpv4Packet(
            sourceIp = sourceIp,
            destinationIp = destinationIp,
            protocol = protocol,
            payloadOffset = headerLength,
            totalLength = totalLength,
        )
    }

    fun parseIpv6(packet: ByteArray): ParsedIpv6Packet? {
        if (packet.size < IPV6_HEADER_LEN) return null
        val version = (packet[0].toInt() ushr 4) and 0x0f
        if (version != 6) return null
        val payloadLen = ((packet[4].toInt() and 0xff) shl 8) or (packet[5].toInt() and 0xff)
        val totalLength = IPV6_HEADER_LEN + payloadLen
        if (totalLength > packet.size) return null
        var nextHdr = packet[6].toInt() and 0xff
        var offset = IPV6_HEADER_LEN
        for (depth in 0 until 8) {
            when (nextHdr) {
                IPV6_PROTO_HOPOPT, IPV6_PROTO_ROUTING, IPV6_PROTO_DSTOPTS -> {
                    if (offset + 2 > totalLength) return null
                    val extLen = ((packet[offset + 1].toInt() and 0xff) + 1) * 8
                    if (extLen > totalLength - offset) return null
                    nextHdr = packet[offset].toInt() and 0xff
                    offset += extLen
                }
                IPV6_PROTO_FRAGMENT -> {
                    if (offset + 8 > totalLength) return null
                    val fragField = ((packet[offset + 2].toInt() and 0xff) shl 8) or (packet[offset + 3].toInt() and 0xff)
                    if ((fragField and 0xfff8) != 0) return null
                    nextHdr = packet[offset].toInt() and 0xff
                    offset += 8
                }
                else -> break
            }
        }
        if (nextHdr == IPV6_PROTO_HOPOPT || nextHdr == IPV6_PROTO_ROUTING || nextHdr == IPV6_PROTO_FRAGMENT ||
            nextHdr == IPV6_PROTO_DSTOPTS
        ) {
            return null
        }
        val sourceIp = packet.copyOfRange(8, 24).toRfc5952Ipv6Literal()
        val destinationIp = packet.copyOfRange(24, 40).toRfc5952Ipv6Literal()
        return ParsedIpv6Packet(
            sourceIp = sourceIp,
            destinationIp = destinationIp,
            protocol = nextHdr,
            payloadOffset = offset,
            totalLength = totalLength,
        )
    }

    fun parseTcp(packet: ByteArray, ipv4: ParsedIpv4Packet): ParsedTcpSegment? {
        if (ipv4.protocol != IP_PROTOCOL_TCP) return null
        return parseTcpAt(packet, ipv4.payloadOffset, ipv4.totalLength)
    }

    fun parseTcp(packet: ByteArray, ipv6: ParsedIpv6Packet): ParsedTcpSegment? {
        if (ipv6.protocol != IP_PROTOCOL_TCP) return null
        return parseTcpAt(packet, ipv6.payloadOffset, ipv6.totalLength)
    }

    private fun parseTcpAt(packet: ByteArray, base: Int, totalLength: Int): ParsedTcpSegment? {
        if (totalLength < base + 20 || packet.size < base + 20) return null
        val sourcePort = ((packet[base].toInt() and 0xff) shl 8) or (packet[base + 1].toInt() and 0xff)
        val destinationPort = ((packet[base + 2].toInt() and 0xff) shl 8) or (packet[base + 3].toInt() and 0xff)
        val sequenceNumber = readUint32(packet, base + 4)
        val acknowledgementNumber = readUint32(packet, base + 8)
        val headerLength = ((packet[base + 12].toInt() ushr 4) and 0x0f) * 4
        if (headerLength < 20 || packet.size < base + headerLength || base + headerLength > totalLength) return null
        val flags = packet[base + 13].toInt() and 0xff
        val windowSize = ((packet[base + 14].toInt() and 0xff) shl 8) or (packet[base + 15].toInt() and 0xff)
        val payloadOffset = base + headerLength
        val payloadLength = totalLength - base - headerLength
        return ParsedTcpSegment(
            sourcePort = sourcePort,
            destinationPort = destinationPort,
            sequenceNumber = sequenceNumber,
            acknowledgementNumber = acknowledgementNumber,
            flags = flags,
            windowSize = windowSize,
            headerLength = headerLength,
            payloadOffset = payloadOffset,
            payloadLength = if (payloadLength >= 0) payloadLength else 0,
        )
    }

    fun parseUdp(packet: ByteArray, ipv4: ParsedIpv4Packet): ParsedUdpDatagram? {
        if (ipv4.protocol != IP_PROTOCOL_UDP) return null
        return parseUdpAt(packet, ipv4.payloadOffset, ipv4.totalLength)
    }

    fun parseUdp(packet: ByteArray, ipv6: ParsedIpv6Packet): ParsedUdpDatagram? {
        if (ipv6.protocol != IP_PROTOCOL_UDP) return null
        return parseUdpAt(packet, ipv6.payloadOffset, ipv6.totalLength)
    }

    private fun parseUdpAt(packet: ByteArray, base: Int, totalLength: Int): ParsedUdpDatagram? {
        if (totalLength < base + 8 || packet.size < base + 8) return null
        val sourcePort = ((packet[base].toInt() and 0xff) shl 8) or (packet[base + 1].toInt() and 0xff)
        val destinationPort = ((packet[base + 2].toInt() and 0xff) shl 8) or (packet[base + 3].toInt() and 0xff)
        val length = ((packet[base + 4].toInt() and 0xff) shl 8) or (packet[base + 5].toInt() and 0xff)
        if (length < 8) return null
        val payloadOffset = base + 8
        val availableLength = totalLength - base
        if (length > availableLength) return null
        return ParsedUdpDatagram(
            sourcePort = sourcePort,
            destinationPort = destinationPort,
            length = length,
            payloadOffset = payloadOffset,
            payloadLength = length - 8,
        )
    }

    fun parseIcmp(packet: ByteArray, ipv4: ParsedIpv4Packet): ParsedIcmpPacket? {
        if (ipv4.protocol != IP_PROTOCOL_ICMP) return null
        if (packet.size < ipv4.payloadOffset + 8) return null
        val base = ipv4.payloadOffset
        val type = packet[base].toInt() and 0xff
        val code = packet[base + 1].toInt() and 0xff
        val payloadOffset = base + 8
        val payloadLength = ipv4.totalLength - ipv4.payloadOffset - 8
        if (payloadLength < 0) return null
        val nextHopMtu =
            if (type == 3 && code == 4) {
                ((packet[base + 6].toInt() and 0xff) shl 8) or (packet[base + 7].toInt() and 0xff)
            } else {
                null
            }
        val quotedBytes =
            if (payloadLength > 0) {
                packet.copyOfRange(payloadOffset, payloadOffset + payloadLength)
            } else {
                null
            }
        val quotedIpv4 = quotedBytes?.let(::parseIpv4)
        val quotedTcp = if (quotedBytes != null && quotedIpv4 != null) parseTcp(quotedBytes, quotedIpv4) else null
        return ParsedIcmpPacket(
            type = type,
            code = code,
            nextHopMtu = nextHopMtu,
            payloadOffset = payloadOffset,
            payloadLength = payloadLength,
            quotedIpv4 = quotedIpv4,
            quotedTcp = quotedTcp,
        )
    }

    private fun readUint32(packet: ByteArray, offset: Int): Long {
        return ((packet[offset].toLong() and 0xff) shl 24) or
            ((packet[offset + 1].toLong() and 0xff) shl 16) or
            ((packet[offset + 2].toLong() and 0xff) shl 8) or
            (packet[offset + 3].toLong() and 0xff)
    }
}

internal fun String.toIpv4LiteralOrNull(): String? {
    val parts = trim().split('.')
    if (parts.size != 4) return null
    val parsed = parts.map { it.toIntOrNull() }
    if (parsed.any { it == null || it !in 0..255 }) return null
    return "${parsed[0]}.${parsed[1]}.${parsed[2]}.${parsed[3]}"
}

internal fun ByteArray.toRfc5952Ipv6Literal(): String {
    require(size == 16)
    val hextets = IntArray(8) { i -> ((this[i * 2].toInt() and 0xff) shl 8) or (this[i * 2 + 1].toInt() and 0xff) }
    var bestStart = -1
    var bestLen = 0
    var curStart = -1
    for (i in 0 until 8) {
        if (hextets[i] == 0) {
            if (curStart < 0) curStart = i
            val curLen = i - curStart + 1
            if (curLen > bestLen) {
                bestLen = curLen
                bestStart = curStart
            }
        } else {
            curStart = -1
        }
    }
    if (bestLen < 2) {
        bestStart = -1
        bestLen = 0
    }
    val sb = StringBuilder(39)
    var i = 0
    while (i < 8) {
        if (i == bestStart) {
            sb.append("::")
            i += bestLen
            continue
        }
        if (i > 0 && i != bestStart + bestLen) {
            sb.append(':')
        }
        sb.append(hextets[i].toString(16))
        i++
    }
    return sb.toString()
}

internal fun String.toIpv6BytesOrNull(): ByteArray? {
    val trimmed = trim()
    if (trimmed.isEmpty()) return null
    val unwrapped =
        if (trimmed.startsWith('[') && trimmed.endsWith(']') && trimmed.length > 2) {
            trimmed.substring(1, trimmed.length - 1)
        } else {
            trimmed
        }
    if (!unwrapped.contains(':')) return null
    if (unwrapped.any { it.isWhitespace() || it == '/' || it == '?' || it == '#' || it == '%' }) return null
    val parsed =
        try {
            InetAddress.getByName(unwrapped)
        } catch (_: Exception) {
            null
        }
    return (parsed as? Inet6Address)?.address
}

internal fun String.toIpv6LiteralOrNull(): String? {
    val bytes = toIpv6BytesOrNull() ?: return null
    return bytes.toRfc5952Ipv6Literal()
}

internal fun String.toIpAddressOrNull(): InetAddress? {
    toIpv4LiteralOrNull()?.let { v4 ->
        val octets = v4.split('.').map { it.toInt().toByte() }.toByteArray()
        return InetAddress.getByAddress(octets) as Inet4Address
    }
    toIpv6BytesOrNull()?.let { bytes ->
        return InetAddress.getByAddress(bytes) as Inet6Address
    }
    return null
}

internal fun String.toIpLiteralOrNull(): String? = toIpv4LiteralOrNull() ?: toIpv6LiteralOrNull()
