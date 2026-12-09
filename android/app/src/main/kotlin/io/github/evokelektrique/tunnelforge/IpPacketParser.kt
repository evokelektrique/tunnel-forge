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
    val trimmed = trim()
    if (trimmed.isEmpty() || trimmed.contains(':')) return null
    val parts = trimmed.split('.')
    if (parts.size != 4) return null
    val octets = IntArray(4)
    for (i in 0..3) {
        val part = parts[i]
        if (part.isEmpty() || part.length > 3 || !part.all { it in '0'..'9' }) return null
        if (part.length > 1 && part[0] == '0') return null
        val octet = part.toIntOrNull() ?: return null
        if (octet !in 0..255) return null
        octets[i] = octet
    }
    return "${octets[0]}.${octets[1]}.${octets[2]}.${octets[3]}"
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
    if (unwrapped.any { it !in '0'..'9' && it !in 'a'..'f' && it !in 'A'..'F' && it != ':' && it != '.' }) {
        return null
    }
    val doubleColonIdx = unwrapped.indexOf("::")
    val leftStr: String
    val rightStr: String?
    if (doubleColonIdx >= 0) {
        if (unwrapped.indexOf("::", doubleColonIdx + 2) >= 0) return null
        leftStr = unwrapped.substring(0, doubleColonIdx)
        rightStr = unwrapped.substring(doubleColonIdx + 2)
    } else {
        leftStr = unwrapped
        rightStr = null
    }

    val leftHextets = mutableListOf<Int>()
    if (!parseIpv6Side(leftStr, allowIpv4Tail = rightStr == null, outHextets = leftHextets)) return null

    val allHextets = IntArray(8)
    if (rightStr == null) {
        if (leftHextets.size != 8) return null
        for (i in 0 until 8) allHextets[i] = leftHextets[i]
    } else {
        val rightHextets = mutableListOf<Int>()
        if (!parseIpv6Side(rightStr, allowIpv4Tail = true, outHextets = rightHextets)) return null
        val totalExplicit = leftHextets.size + rightHextets.size
        if (totalExplicit >= 8) return null
        var idx = 0
        for (h in leftHextets) allHextets[idx++] = h
        idx += 8 - totalExplicit
        for (h in rightHextets) allHextets[idx++] = h
    }

    return ByteArray(16).also { out ->
        for (i in 0 until 8) {
            out[i * 2] = ((allHextets[i] ushr 8) and 0xff).toByte()
            out[i * 2 + 1] = (allHextets[i] and 0xff).toByte()
        }
    }
}

private fun parseIpv6Side(
    side: String,
    allowIpv4Tail: Boolean,
    outHextets: MutableList<Int>,
): Boolean {
    if (side.isEmpty()) return true
    val tokens = side.split(':')
    for ((idx, tok) in tokens.withIndex()) {
        if (tok.isEmpty()) return false
        if (tok.contains('.')) {
            if (!allowIpv4Tail || idx != tokens.lastIndex) return false
            val ipv4 = tok.toIpv4LiteralOrNull() ?: return false
            val octets = ipv4.split('.').map { it.toInt() }
            outHextets.add((octets[0] shl 8) or octets[1])
            outHextets.add((octets[2] shl 8) or octets[3])
        } else {
            if (tok.length !in 1..4 || !tok.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
                return false
            }
            outHextets.add(tok.toInt(16))
        }
    }
    return true
}

internal fun isUsableDnsIpv4(ip: String): Boolean {
    val canonical = ip.toIpv4LiteralOrNull() ?: return false
    val parts = canonical.split('.')
    val a = parts[0].toInt()
    val b = parts[1].toInt()
    return !(a == 0 || a == 127 || (a == 169 && b == 254) || a >= 224)
}

internal fun isUsableDnsIpv6(ip: String): Boolean {
    val bytes = ip.toIpv6BytesOrNull() ?: return false
    var top80Zero = true
    for (i in 0 until 10) {
        if (bytes[i] != 0.toByte()) {
            top80Zero = false
            break
        }
    }
    if (top80Zero &&
        ((bytes[10] == 0.toByte() && bytes[11] == 0.toByte()) ||
            (bytes[10] == 0xff.toByte() && bytes[11] == 0xff.toByte()))
    ) {
        return false
    }
    val b0 = bytes[0].toInt() and 0xff
    val b1 = bytes[1].toInt() and 0xff
    if (b0 == 0xfe && (b1 and 0xc0) == 0x80) return false
    if (b0 == 0xff) return false
    return true
}

internal fun String.isUsableDnsIpLiteral(): Boolean = isUsableDnsIpv4(this) || isUsableDnsIpv6(this)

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
