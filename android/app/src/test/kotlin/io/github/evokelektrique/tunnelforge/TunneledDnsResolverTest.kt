package io.github.evokelektrique.tunnelforge

import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TunneledDnsResolverTest {
    @Test
    fun `handleInboundPacket ignores mismatched TxID and accepts matching TxID`() {
        val resolverRef = AtomicReference<TunneledDnsResolver>()
        var mismatchedAccepted = true
        var matchingAccepted = false
        val bridge =
            object : TunneledOutboundPacketSink {
                override fun queueOutboundPacket(packet: ByteArray): Boolean {
                    val resolver = resolverRef.get() ?: return false
                    val ipv4 = IpPacketParser.parseIpv4(packet) ?: return false
                    val udp = IpPacketParser.parseUdp(packet, ipv4) ?: return false
                    val query = packet.copyOfRange(udp.payloadOffset, udp.payloadOffset + udp.payloadLength)
                    val txId = ((query[0].toInt() and 0xff) shl 8) or (query[1].toInt() and 0xff)
                    val wrongTxId = txId xor 0x00ff

                    val wrongReply =
                        UdpPacketBuilder.buildIpv4UdpPacket(
                            sourceIp = ipv4.destinationIp,
                            destinationIp = ipv4.sourceIp,
                            sourcePort = udp.destinationPort,
                            destinationPort = udp.sourcePort,
                            payload = buildDnsAResponse(query, wrongTxId, byteArrayOf(1, 2, 3, 4)),
                        )
                    val wrongIpv4 = IpPacketParser.parseIpv4(wrongReply)!!
                    val wrongUdp = IpPacketParser.parseUdp(wrongReply, wrongIpv4)!!
                    mismatchedAccepted = resolver.handleInboundPacket(wrongIpv4, wrongUdp, wrongReply)

                    val okReply =
                        UdpPacketBuilder.buildIpv4UdpPacket(
                            sourceIp = ipv4.destinationIp,
                            destinationIp = ipv4.sourceIp,
                            sourcePort = udp.destinationPort,
                            destinationPort = udp.sourcePort,
                            payload = buildDnsAResponse(query, txId, byteArrayOf(93, 184.toByte(), 216.toByte(), 34)),
                        )
                    val okIpv4 = IpPacketParser.parseIpv4(okReply)!!
                    val okUdp = IpPacketParser.parseUdp(okReply, okIpv4)!!
                    matchingAccepted = resolver.handleInboundPacket(okIpv4, okUdp, okReply)
                    return true
                }
            }

        val resolver =
            TunneledDnsResolver(
                bridge = bridge,
                clientIpv4 = "10.0.0.2",
                dnsServers =
                    listOf(
                        ResolvedDnsServerConfig(
                            host = "1.1.1.1",
                            protocol = DnsProtocol.dnsOverUdp,
                            resolvedIpv4 = "1.1.1.1",
                        ),
                    ),
                openTunneledSocket = { Socket() },
                logger = { _, _ -> },
            )
        resolverRef.set(resolver)

        val resolved = resolver.resolve("example.com")
        assertFalse(mismatchedAccepted)
        assertTrue(matchingAccepted)
        assertEquals("93.184.216.34", resolved)
    }

    @Test
    fun `resolveCandidates over IPv6 DNS returns IPv4 first then IPv6 and honors family hint`() {
        val resolverRef = AtomicReference<TunneledDnsResolver>()
        val bridge =
            object : TunneledOutboundPacketSink {
                override fun queueOutboundPacket(packet: ByteArray): Boolean {
                    val resolver = resolverRef.get() ?: return false
                    val ipv6 = IpPacketParser.parseIpv6(packet) ?: return false
                    val udp = IpPacketParser.parseUdp(packet, ipv6) ?: return false
                    val query = packet.copyOfRange(udp.payloadOffset, udp.payloadOffset + udp.payloadLength)
                    val txId = ((query[0].toInt() and 0xff) shl 8) or (query[1].toInt() and 0xff)
                    val qEnd = findQuestionEnd(query)
                    val qType = ((query[qEnd - 4].toInt() and 0xff) shl 8) or (query[qEnd - 3].toInt() and 0xff)
                    val payload =
                        if (qType == 28) {
                            buildDnsAaaaResponse(
                                query,
                                txId,
                                byteArrayOf(0x20, 0x01, 0x0d, 0xb8.toByte(), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x22),
                            )
                        } else {
                            buildDnsAResponse(query, txId, byteArrayOf(93, 184.toByte(), 216.toByte(), 34))
                        }
                    val reply =
                        UdpPacketBuilder.buildIpv6UdpPacket(
                            sourceIp = ipv6.destinationIp,
                            destinationIp = ipv6.sourceIp,
                            sourcePort = udp.destinationPort,
                            destinationPort = udp.sourcePort,
                            payload = payload,
                        )
                    val replyV6 = IpPacketParser.parseIpv6(reply)!!
                    val replyUdp = IpPacketParser.parseUdp(reply, replyV6)!!
                    resolver.handleInboundPacket(replyV6, replyUdp, reply)
                    return true
                }
            }

        val resolver =
            TunneledDnsResolver(
                bridge = bridge,
                clientIpv4 = "10.0.0.2",
                clientIpv6 = "2001:db8::1",
                dnsServers =
                    listOf(
                        ResolvedDnsServerConfig(
                            host = "2606:4700:4700::1111",
                            protocol = DnsProtocol.dnsOverUdp,
                            resolvedIp = "2606:4700:4700::1111",
                            resolvedIpCandidates = listOf("2606:4700:4700::1111"),
                        ),
                    ),
                openTunneledSocket = { Socket() },
                logger = { _, _ -> },
            )
        resolverRef.set(resolver)

        assertEquals(
            listOf("93.184.216.34", "2001:db8::22"),
            resolver.resolveCandidates("dual.example", ProxyIpFamily.AUTO).map {
                it.hostAddress?.toIpv6LiteralOrNull() ?: it.hostAddress
            },
        )
        assertEquals(
            listOf("2001:db8::22"),
            resolver.resolveCandidates("dual.example", ProxyIpFamily.IPV6).map {
                it.hostAddress?.toIpv6LiteralOrNull() ?: it.hostAddress
            },
        )
        assertEquals(
            listOf("93.184.216.34"),
            resolver.resolveCandidates("dual.example", ProxyIpFamily.IPV4).map {
                it.hostAddress?.toIpv6LiteralOrNull() ?: it.hostAddress
            },
        )
    }

    @Test
    fun `resolveCandidates handles custom UDP port, TC=1 failover, TCP via openTunneledSocket, and slow AAAA`() {
        val resolverRef = AtomicReference<TunneledDnsResolver>()
        val slowAaaaGate = CountDownLatch(1)
        val sawCustomPort = AtomicBoolean(false)
        val bridge =
            object : TunneledOutboundPacketSink {
                override fun queueOutboundPacket(packet: ByteArray): Boolean {
                    val resolver = resolverRef.get() ?: return false
                    val ipv4 = IpPacketParser.parseIpv4(packet) ?: return false
                    val udp = IpPacketParser.parseUdp(packet, ipv4) ?: return false
                    if (udp.destinationPort == 5353) {
                        sawCustomPort.set(true)
                    }
                    val query = packet.copyOfRange(udp.payloadOffset, udp.payloadOffset + udp.payloadLength)
                    val txId = ((query[0].toInt() and 0xff) shl 8) or (query[1].toInt() and 0xff)
                    val qEnd = findQuestionEnd(query)
                    val qType = ((query[qEnd - 4].toInt() and 0xff) shl 8) or (query[qEnd - 3].toInt() and 0xff)
                    if (qType == 28) {
                        slowAaaaGate.await(1, TimeUnit.SECONDS)
                        return true
                    }
                    val replyPayload =
                        if (ipv4.destinationIp == "1.1.1.1") {
                            // Truncated response (TC=1, 0 answers) must fail over to secondary server.
                            buildDnsTruncatedResponse(query, txId)
                        } else {
                            buildDnsAResponse(query, txId, byteArrayOf(93, 184.toByte(), 216.toByte(), 34))
                        }
                    val reply =
                        UdpPacketBuilder.buildIpv4UdpPacket(
                            sourceIp = ipv4.destinationIp,
                            destinationIp = ipv4.sourceIp,
                            sourcePort = udp.destinationPort,
                            destinationPort = udp.sourcePort,
                            payload = replyPayload,
                        )
                    val replyV4 = IpPacketParser.parseIpv4(reply)!!
                    val replyUdp = IpPacketParser.parseUdp(reply, replyV4)!!
                    resolver.handleInboundPacket(replyV4, replyUdp, reply)
                    return true
                }
            }

        val resolver =
            TunneledDnsResolver(
                bridge = bridge,
                clientIpv4 = "10.0.0.2",
                clientIpv6 = "2001:db8::1",
                dnsServers =
                    listOf(
                        ResolvedDnsServerConfig(
                            host = "1.1.1.1",
                            protocol = DnsProtocol.dnsOverUdp,
                            resolvedIpv4 = "1.1.1.1",
                            overridePort = 5353,
                        ),
                        ResolvedDnsServerConfig(
                            host = "8.8.8.8",
                            protocol = DnsProtocol.dnsOverUdp,
                            resolvedIpv4 = "8.8.8.8",
                            overridePort = 5353,
                        ),
                    ),
                openTunneledSocket = { Socket() },
                logger = { _, _ -> },
            )
        resolverRef.set(resolver)

        val startMs = System.currentTimeMillis()
        val addrs = resolver.resolveCandidates("fast-v4.example", ProxyIpFamily.AUTO)
        val elapsedMs = System.currentTimeMillis() - startMs
        slowAaaaGate.countDown()

        assertTrue(sawCustomPort.get())
        assertEquals(listOf("93.184.216.34"), addrs.map { it.hostAddress })
        assertTrue("Expected concurrent resolution to return promptly (<900ms), took ${elapsedMs}ms", elapsedMs < 900L)

        // Verify TCP DNS resolution via openTunneledSocket (GvisorTcpSocket path).
        ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { tcpServer ->
            val serverThread =
                Thread {
                    tcpServer.accept().use { s ->
                        val q = readFramedDnsMessage(s.getInputStream())!!
                        val txId = ((q[0].toInt() and 0xff) shl 8) or (q[1].toInt() and 0xff)
                        writeFramedDnsMessage(
                            s.getOutputStream(),
                            buildDnsAResponse(q, txId, byteArrayOf(198.toByte(), 51, 100, 77)),
                        )
                        s.getOutputStream().flush()
                    }
                }.also { it.start() }

            val tcpResolver =
                TunneledDnsResolver(
                    bridge = bridge,
                    clientIpv4 = "10.0.0.2",
                    dnsServers =
                        listOf(
                            ResolvedDnsServerConfig(
                                host = "127.0.0.1",
                                protocol = DnsProtocol.dnsOverTcp,
                                resolvedIpv4 = "127.0.0.1",
                                overridePort = tcpServer.localPort,
                            ),
                        ),
                    openTunneledSocket = { cfg -> Socket("127.0.0.1", cfg.port) },
                    logger = { _, _ -> },
                )
            assertEquals("198.51.100.77", tcpResolver.resolve("tcp.example", ProxyIpFamily.IPV4))
            serverThread.join(2_000)
        }
    }

    @Test
    fun `GvisorTcpSocket streams bytes and closes underlying backend session`() {
        val written = mutableListOf<ByteArray>()
        val closedId = AtomicInteger(0)
        val readCalls = AtomicInteger(0)
        val backend =
            object : GvisorTcpBackend {
                override fun open(openId: Int, af: Int, remoteIp: ByteArray, port: Int, timeoutMs: Int): Int = 42

                override fun read(sessionId: Int, maxLen: Int, timeoutMs: Int): ByteArray? =
                    when (readCalls.getAndIncrement()) {
                        0 -> "hello-".toByteArray()
                        1 -> "world".toByteArray()
                        else -> ByteArray(0)
                    }

                override fun write(sessionId: Int, bytes: ByteArray, timeoutMs: Int): Int {
                    written.add(bytes.copyOf())
                    return bytes.size
                }

                override fun close(sessionId: Int) {
                    closedId.set(sessionId)
                }
            }
        val socket =
            openGvisorTunneledSocket(
                server = ResolvedDnsServerConfig(host = "1.1.1.1", protocol = DnsProtocol.dnsOverTcp, resolvedIpv4 = "1.1.1.1"),
                backend = backend,
                openIdCounter = AtomicInteger(10),
                allowIpv4 = true,
                allowIpv6 = false,
            )
        socket.use { s ->
            assertTrue(s.isConnected)
            s.getOutputStream().write("ping".toByteArray())
            val buf = ByteArray(16)
            val n1 = s.getInputStream().read(buf, 0, 16)
            val n2 = s.getInputStream().read(buf, n1, 16 - n1)
            val n3 = s.getInputStream().read(buf, 0, 1)
            assertEquals("hello-world", String(buf, 0, n1 + n2))
            assertEquals(-1, n3)
        }
        assertArrayEquals("ping".toByteArray(), written.single())
        assertEquals(42, closedId.get())

        // Verify openTlsSocket wraps GvisorTcpSocket and writes TLS ClientHello bytes without SocketImpl errors.
        val tlsWritten = mutableListOf<ByteArray>()
        val tlsClosed = AtomicInteger(0)
        val tlsBackend =
            object : GvisorTcpBackend {
                override fun open(openId: Int, af: Int, remoteIp: ByteArray, port: Int, timeoutMs: Int): Int = 43

                override fun read(sessionId: Int, maxLen: Int, timeoutMs: Int): ByteArray = ByteArray(0)

                override fun write(sessionId: Int, bytes: ByteArray, timeoutMs: Int): Int {
                    tlsWritten.add(bytes.copyOf())
                    return bytes.size
                }

                override fun close(sessionId: Int) {
                    tlsClosed.set(sessionId)
                }
            }
        val dotServer =
            ResolvedDnsServerConfig(
                host = "dns.example",
                protocol = DnsProtocol.dnsOverTls,
                resolvedIpv4 = "1.1.1.1",
            )
        openGvisorTunneledSocket(
            server = dotServer,
            backend = tlsBackend,
            openIdCounter = AtomicInteger(20),
            allowIpv4 = true,
            allowIpv6 = false,
        ).use { plain ->
            runCatching { withTlsStreams(plain, dotServer) { _, _ -> } }
        }
        assertTrue(tlsWritten.isNotEmpty())
        assertEquals(0x16, tlsWritten.first()[0].toInt() and 0xff)
        assertEquals(0x03, tlsWritten.first()[1].toInt() and 0xff)
        assertEquals(43, tlsClosed.get())
    }

    private fun buildDnsTruncatedResponse(query: ByteArray, txId: Int): ByteArray {
        val questionEnd = findQuestionEnd(query)
        val headerAndQuestion = query.copyOf(questionEnd)
        headerAndQuestion[0] = ((txId ushr 8) and 0xff).toByte()
        headerAndQuestion[1] = (txId and 0xff).toByte()
        headerAndQuestion[2] = 0x83.toByte() // QR=1, TC=1, RD=1
        headerAndQuestion[3] = 0x80.toByte()
        headerAndQuestion[6] = 0x00
        headerAndQuestion[7] = 0x00
        return headerAndQuestion
    }

    private fun buildDnsAaaaResponse(query: ByteArray, txId: Int, ipv6Bytes: ByteArray): ByteArray {
        val questionEnd = findQuestionEnd(query)
        val headerAndQuestion = query.copyOf(questionEnd)
        headerAndQuestion[0] = ((txId ushr 8) and 0xff).toByte()
        headerAndQuestion[1] = (txId and 0xff).toByte()
        headerAndQuestion[2] = 0x81.toByte()
        headerAndQuestion[3] = 0x80.toByte()
        headerAndQuestion[6] = 0x00
        headerAndQuestion[7] = 0x01
        val answer =
            byteArrayOf(
                0xc0.toByte(), 0x0c,
                0x00, 0x1c,
                0x00, 0x01,
                0x00, 0x00, 0x00, 0x3c,
                0x00, 0x10,
                *ipv6Bytes,
            )
        return headerAndQuestion + answer
    }

    private fun buildDnsAResponse(query: ByteArray, txId: Int, ipv4Bytes: ByteArray): ByteArray {
        val questionEnd = findQuestionEnd(query)
        val headerAndQuestion = query.copyOf(questionEnd)
        headerAndQuestion[0] = ((txId ushr 8) and 0xff).toByte()
        headerAndQuestion[1] = (txId and 0xff).toByte()
        headerAndQuestion[2] = 0x81.toByte()
        headerAndQuestion[3] = 0x80.toByte()
        headerAndQuestion[6] = 0x00
        headerAndQuestion[7] = 0x01
        val answer =
            byteArrayOf(
                0xc0.toByte(), 0x0c,
                0x00, 0x01,
                0x00, 0x01,
                0x00, 0x00, 0x00, 0x3c,
                0x00, 0x04,
                ipv4Bytes[0], ipv4Bytes[1], ipv4Bytes[2], ipv4Bytes[3],
            )
        return headerAndQuestion + answer
    }

    private fun findQuestionEnd(query: ByteArray): Int {
        var i = 12
        while (i < query.size) {
            val len = query[i].toInt() and 0xff
            if (len == 0) return i + 5
            i += 1 + len
        }
        return query.size
    }
}
