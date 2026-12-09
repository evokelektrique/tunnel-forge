package io.github.evokelektrique.tunnelforge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class IpPacketParserTest {

    @Test
    fun parsesIpv4TcpPacket() {
        val packet =
            byteArrayOf(
                0x45,
                0x00,
                0x00,
                0x28,
                0x00,
                0x01,
                0x00,
                0x00,
                0x40,
                0x06,
                0x00,
                0x00,
                10,
                0,
                0,
                1,
                93.toByte(),
                184.toByte(),
                216.toByte(),
                34,
                0x30,
                0x39,
                0x01,
                0xbb.toByte(),
                0x00,
                0x00,
                0x00,
                0x01,
                0x00,
                0x00,
                0x00,
                0x00,
                0x50,
                0x02,
                0x20,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
            )

        val ipv4 = IpPacketParser.parseIpv4(packet)
        assertNotNull(ipv4)
        assertEquals("10.0.0.1", ipv4!!.sourceIp)
        assertEquals("93.184.216.34", ipv4.destinationIp)
        val tcp = IpPacketParser.parseTcp(packet, ipv4)
        assertNotNull(tcp)
        assertEquals(12345, tcp!!.sourcePort)
        assertEquals(443, tcp.destinationPort)
        assertEquals(0x02, tcp.flags)
    }

    @Test
    fun rejectsNonIpv4Packet() {
        val packet = byteArrayOf(0x60, 0x00, 0x00, 0x00)
        assertNull(IpPacketParser.parseIpv4(packet))
    }

    @Test
    fun parsesIpv4UdpPacket() {
        val packet =
            UdpPacketBuilder.buildIpv4UdpPacket(
                sourceIp = "10.0.0.1",
                destinationIp = "1.1.1.1",
                sourcePort = 53000,
                destinationPort = 53,
                payload = byteArrayOf(0x01, 0x02, 0x03, 0x04),
            )

        val ipv4 = IpPacketParser.parseIpv4(packet)
        assertNotNull(ipv4)
        assertEquals("10.0.0.1", ipv4!!.sourceIp)
        assertEquals("1.1.1.1", ipv4.destinationIp)
        val udp = IpPacketParser.parseUdp(packet, ipv4)
        assertNotNull(udp)
        assertEquals(53000, udp!!.sourcePort)
        assertEquals(53, udp.destinationPort)
        assertEquals(4, udp.payloadLength)
    }

    @Test
    fun buildsAndParsesIpv6UdpPacketWithRfc5952AndNonZeroChecksum() {
        val packet =
            UdpPacketBuilder.buildIpv6UdpPacket(
                sourceIp = "2001:0db8:0000:0000::0001",
                destinationIp = "2606:4700:4700::1111",
                sourcePort = 54321,
                destinationPort = 53,
                payload = byteArrayOf(0x12, 0x34, 0x01, 0x00),
            )

        val ipv6 = IpPacketParser.parseIpv6(packet)
        assertNotNull(ipv6)
        assertEquals("2001:db8::1", ipv6!!.sourceIp)
        assertEquals("2606:4700:4700::1111", ipv6.destinationIp)
        assertEquals(IpPacketParser.IP_PROTOCOL_UDP, ipv6.protocol)

        val udp = IpPacketParser.parseUdp(packet, ipv6)
        assertNotNull(udp)
        assertEquals(54321, udp!!.sourcePort)
        assertEquals(53, udp.destinationPort)
        assertEquals(4, udp.payloadLength)
        val checksum = ((packet[46].toInt() and 0xff) shl 8) or (packet[47].toInt() and 0xff)
        assertEquals(true, checksum != 0)
    }

    @Test
    fun parsesIpv6ExtensionHeaderChainAndRejectsExcessiveDepth() {
        // IPv6 header (40B) + Hop-by-Hop (8B, next=43) + Routing (8B, next=6) + minimal TCP (20B)
        val payloadLen = 8 + 8 + 20
        val packet = ByteArray(40 + payloadLen)
        packet[0] = 0x60
        packet[4] = ((payloadLen ushr 8) and 0xff).toByte()
        packet[5] = (payloadLen and 0xff).toByte()
        packet[6] = 0 // Hop-by-Hop
        packet[7] = 64
        // src = 2001:db8::1, dst = 2001:db8::2
        packet[8] = 0x20
        packet[9] = 0x01
        packet[10] = 0x0d
        packet[11] = 0xb8.toByte()
        packet[23] = 0x01
        packet[24] = 0x20
        packet[25] = 0x01
        packet[26] = 0x0d
        packet[27] = 0xb8.toByte()
        packet[39] = 0x02
        // Hop-by-Hop header at 40: next=43 (Routing), len=0 (8 bytes)
        packet[40] = 43
        packet[41] = 0
        // Routing header at 48: next=6 (TCP), len=0 (8 bytes)
        packet[48] = 6
        packet[49] = 0
        // TCP header at 56: sport=12345, dport=443, dataOffset=5, SYN
        packet[56] = 0x30
        packet[57] = 0x39
        packet[58] = 0x01
        packet[59] = 0xbb.toByte()
        packet[68] = 0x50
        packet[69] = 0x02

        val ipv6 = IpPacketParser.parseIpv6(packet)
        assertNotNull(ipv6)
        assertEquals(6, ipv6!!.protocol)
        assertEquals(56, ipv6.payloadOffset)
        val tcp = IpPacketParser.parseTcp(packet, ipv6)
        assertNotNull(tcp)
        assertEquals(12345, tcp!!.sourcePort)
        assertEquals(443, tcp.destinationPort)

        // 9 Hop-by-Hop headers exceeds max depth of 8 and must be rejected
        val deepPayloadLen = 9 * 8 + 20
        val deep = ByteArray(40 + deepPayloadLen)
        deep[0] = 0x60
        deep[4] = ((deepPayloadLen ushr 8) and 0xff).toByte()
        deep[5] = (deepPayloadLen and 0xff).toByte()
        deep[6] = 0
        deep[7] = 64
        for (i in 0 until 9) {
            deep[40 + i * 8] = if (i < 8) 0 else 6
            deep[40 + i * 8 + 1] = 0
        }
        assertNull(IpPacketParser.parseIpv6(deep))
    }

    @Test
    fun canonicalizesIpv6LiteralsAndRejectsZoneIds() {
        assertEquals("2001:db8::1", "2001:0DB8:0000:0000::0001".toIpv6LiteralOrNull())
        assertEquals("2001:db8::1", "[2001:0db8::1]".toIpv6LiteralOrNull())
        assertEquals("2001:db8:0:1:1:1:1:1", "2001:db8:0:1:1:1:1:1".toIpv6LiteralOrNull())
        assertEquals("::ffff:101:101", "::ffff:1.1.1.1".toIpv6LiteralOrNull())
        assertNull("fe80::1%wlan0".toIpv6LiteralOrNull())
        assertNull("[fe80::1%eth0]".toIpv6LiteralOrNull())
        assertNull("example.com:53".toIpv6BytesOrNull())
        assertNull(":::1".toIpv6BytesOrNull())
        assertNull("1:2:3:4::5:6:7:8".toIpv6BytesOrNull())
    }

    @Test
    fun rejectsSignedAndLeadingZeroIpv4Literals() {
        assertEquals("1.0.0.1", "1.0.0.1".toIpv4LiteralOrNull())
        assertNull("+1.1.1.1".toIpv4LiteralOrNull())
        assertNull("-0.1.1.1".toIpv4LiteralOrNull())
        assertNull("01.1.1.1".toIpv4LiteralOrNull())
        assertNull("0001.1.1.1".toIpv4LiteralOrNull())
        assertEquals("127.0.0.1", "::ffff:127.0.0.1".toIpAddressOrNull()?.hostAddress)
    }
}
