package io.github.evokelektrique.tunnelforge

import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TunneledDnsResolverTest {
    @Test
    fun `UDP exchange ignores mismatched TxID and accepts matching reply`() {
        val backend = FakeUdpDnsBackend { _, dstIp, dstPort, query ->
            val txId = ((query[0].toInt() and 0xff) shl 8) or (query[1].toInt() and 0xff)
            val wrongTxId = txId xor 0x00ff
            listOf(
                Triple(dstIp, dstPort, buildDnsAResponse(query, wrongTxId, byteArrayOf(1, 2, 3, 4))),
                Triple(dstIp, dstPort, buildDnsAResponse(query, txId, byteArrayOf(93, 184.toByte(), 216.toByte(), 34))),
            )
        }
        TunneledDnsResolver(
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
            udpBackend = backend,
            stackGeneration = 5L,
            hasIpv4 = true,
            hasIpv6 = false,
        ).use { resolver ->
            assertEquals("93.184.216.34", resolver.resolve("example.com"))
        }
        assertEquals(listOf(5L), backend.openedGenerations)
        assertTrue(backend.closedHandles.isNotEmpty())
    }

    @Test
    fun `resolveCandidates over IPv6 DNS returns IPv4 first then IPv6 and honors family hint`() {
        val backend = FakeUdpDnsBackend { _, dstIp, dstPort, query ->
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
            listOf(Triple(dstIp, dstPort, payload))
        }
        TunneledDnsResolver(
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
            udpBackend = backend,
            hasIpv4 = true,
            hasIpv6 = true,
        ).use { resolver ->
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
    }

    @Test
    fun `resolveCandidates handles custom UDP port, TC=1 failover, TCP via openTunneledSocket, and slow AAAA`() {
        val slowAaaaGate = CountDownLatch(1)
        val sawCustomPort = AtomicBoolean(false)
        val backend = FakeUdpDnsBackend { _, dstIp, dstPort, query ->
            if (dstPort == 5353) sawCustomPort.set(true)
            val txId = ((query[0].toInt() and 0xff) shl 8) or (query[1].toInt() and 0xff)
            val qEnd = findQuestionEnd(query)
            val qType = ((query[qEnd - 4].toInt() and 0xff) shl 8) or (query[qEnd - 3].toInt() and 0xff)
            if (qType == 28) {
                slowAaaaGate.await(1, TimeUnit.SECONDS)
                return@FakeUdpDnsBackend emptyList()
            }
            val payload =
                if (dstIp == "1.1.1.1") {
                    buildDnsTruncatedResponse(query, txId)
                } else {
                    buildDnsAResponse(query, txId, byteArrayOf(93, 184.toByte(), 216.toByte(), 34))
                }
            listOf(Triple(dstIp, dstPort, payload))
        }

        TunneledDnsResolver(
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
            udpBackend = backend,
            hasIpv4 = true,
            hasIpv6 = true,
        ).use { resolver ->
            val startMs = System.currentTimeMillis()
            val addrs = resolver.resolveCandidates("fast-v4.example", ProxyIpFamily.AUTO)
            val elapsedMs = System.currentTimeMillis() - startMs
            slowAaaaGate.countDown()

            assertTrue(sawCustomPort.get())
            assertEquals(listOf("93.184.216.34"), addrs.map { it.hostAddress })
            assertTrue("Expected concurrent resolution to return promptly (<900ms), took ${elapsedMs}ms", elapsedMs < 900L)
        }

        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { tcpServer ->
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

            TunneledDnsResolver(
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
                udpBackend = backend,
                hasIpv4 = true,
                hasIpv6 = false,
            ).use { tcpResolver ->
                assertEquals("198.51.100.77", tcpResolver.resolve("tcp.example", ProxyIpFamily.IPV4))
            }
            serverThread.join(2_000)
        }
    }

    @Test
    fun `GvisorTcpSocket streams bytes, calls closeWrite on shutdownOutput, and closes underlying backend session`() {
        val written = mutableListOf<ByteArray>()
        val closedId = AtomicLong(0L)
        val closeWriteId = AtomicLong(0L)
        val readCalls = AtomicInteger(0)
        val backend =
            object : GvisorTcpBackend {
                override fun open(
                    expectedGen: Long,
                    openId: Long,
                    af: Int,
                    remoteIp: ByteArray,
                    port: Int,
                    timeoutMs: Int,
                ): Long = 42L

                override fun read(sessionId: Long, maxLen: Int, timeoutMs: Int): ByteArray? =
                    when (readCalls.getAndIncrement()) {
                        0 -> "hello-".toByteArray()
                        1 -> "world".toByteArray()
                        else -> ByteArray(0)
                    }

                override fun write(sessionId: Long, bytes: ByteArray, offset: Int, length: Int, timeoutMs: Int): Int {
                    written.add(bytes.copyOfRange(offset, offset + length))
                    return length
                }

                override fun closeWrite(sessionId: Long): Int {
                    closeWriteId.set(sessionId)
                    return 0
                }

                override fun close(sessionId: Long) {
                    closedId.set(sessionId)
                }
            }
        val socket =
            openGvisorTunneledSocket(
                server = ResolvedDnsServerConfig(host = "1.1.1.1", protocol = DnsProtocol.dnsOverTcp, resolvedIpv4 = "1.1.1.1"),
                backend = backend,
                stackGeneration = 9L,
                openIdCounter = AtomicInteger(10),
                allowIpv4 = true,
                allowIpv6 = false,
            )
        socket.use { s ->
            assertTrue(s.isConnected)
            s.getOutputStream().write("ping".toByteArray())
            s.shutdownOutput()
            val buf = ByteArray(16)
            val n1 = s.getInputStream().read(buf, 0, 16)
            val n2 = s.getInputStream().read(buf, n1, 16 - n1)
            val n3 = s.getInputStream().read(buf, 0, 1)
            assertEquals("hello-world", String(buf, 0, n1 + n2))
            assertEquals(-1, n3)
        }
        assertArrayEquals("ping".toByteArray(), written.single())
        assertEquals(42L, closeWriteId.get())
        assertEquals(42L, closedId.get())

        val tlsWritten = mutableListOf<ByteArray>()
        val tlsClosed = AtomicLong(0L)
        val tlsBackend =
            object : GvisorTcpBackend {
                override fun open(
                    expectedGen: Long,
                    openId: Long,
                    af: Int,
                    remoteIp: ByteArray,
                    port: Int,
                    timeoutMs: Int,
                ): Long = 43L

                override fun read(sessionId: Long, maxLen: Int, timeoutMs: Int): ByteArray = ByteArray(0)

                override fun write(sessionId: Long, bytes: ByteArray, offset: Int, length: Int, timeoutMs: Int): Int {
                    tlsWritten.add(bytes.copyOfRange(offset, offset + length))
                    return length
                }

                override fun close(sessionId: Long) {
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
            stackGeneration = 9L,
            openIdCounter = AtomicInteger(20),
            allowIpv4 = true,
            allowIpv6 = false,
        ).use { plain ->
            runCatching { withTlsStreams(plain, dotServer) { _, _ -> } }
        }
        assertTrue(tlsWritten.isNotEmpty())
        assertEquals(0x16, tlsWritten.first()[0].toInt() and 0xff)
        assertEquals(0x03, tlsWritten.first()[1].toInt() and 0xff)
        assertEquals(43L, tlsClosed.get())
    }

    internal class FakeUdpDnsBackend(
        private val responder: (af: Int, dstIp: String, dstPort: Int, query: ByteArray) -> List<Triple<String, Int, ByteArray>>,
    ) : GvisorUdpBackend {
        private val nextHandle = AtomicLong(100L)
        private val queues = ConcurrentHashMap<Long, ConcurrentLinkedQueue<Triple<String, Int, ByteArray>>>()
        private val handleAf = ConcurrentHashMap<Long, Int>()
        val openedGenerations = mutableListOf<Long>()
        val closedHandles = mutableListOf<Long>()
        val queryCount = AtomicInteger(0)

        override fun open(expectedGen: Long, ipFamily: Int): Long {
            synchronized(openedGenerations) { openedGenerations.add(expectedGen) }
            val h = nextHandle.getAndIncrement()
            queues[h] = ConcurrentLinkedQueue()
            handleAf[h] = ipFamily
            return h
        }

        override fun sendTo(
            handle: Long,
            dstIp: String,
            dstPort: Int,
            data: ByteArray,
            offset: Int,
            length: Int,
            timeoutMs: Int,
        ): Int {
            queryCount.incrementAndGet()
            val af = handleAf[handle] ?: return -2
            val q = data.copyOfRange(offset, offset + length)
            val replies = responder(af, dstIp, dstPort, q)
            queues[handle]?.addAll(replies)
            return length
        }

        override fun recvFrom(handle: Long, outBuf: ByteArray, timeoutMs: Int): GvisorUdpRecvResult? {
            val queue = queues[handle] ?: return null
            val item = queue.poll() ?: return null
            val len = minOf(item.third.size, outBuf.size)
            item.third.copyInto(outBuf, destinationOffset = 0, startIndex = 0, endIndex = len)
            return GvisorUdpRecvResult(length = len, sourceIp = item.first, sourcePort = item.second)
        }

        override fun close(handle: Long): Int {
            synchronized(closedHandles) { closedHandles.add(handle) }
            queues.remove(handle)
            handleAf.remove(handle)
            return 0
        }
    }

    internal fun buildDnsTruncatedResponse(query: ByteArray, txId: Int): ByteArray {
        val questionEnd = findQuestionEnd(query)
        val headerAndQuestion = query.copyOf(questionEnd)
        headerAndQuestion[0] = ((txId ushr 8) and 0xff).toByte()
        headerAndQuestion[1] = (txId and 0xff).toByte()
        headerAndQuestion[2] = 0x83.toByte()
        headerAndQuestion[3] = 0x80.toByte()
        headerAndQuestion[6] = 0x00
        headerAndQuestion[7] = 0x00
        return headerAndQuestion
    }

    internal fun buildDnsAaaaResponse(query: ByteArray, txId: Int, ipv6Bytes: ByteArray, ttlSeconds: Int = 60): ByteArray {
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
                ((ttlSeconds ushr 24) and 0xff).toByte(),
                ((ttlSeconds ushr 16) and 0xff).toByte(),
                ((ttlSeconds ushr 8) and 0xff).toByte(),
                (ttlSeconds and 0xff).toByte(),
                0x00, 0x10,
                *ipv6Bytes,
            )
        return headerAndQuestion + answer
    }

    internal fun buildDnsAResponse(query: ByteArray, txId: Int, ipv4Bytes: ByteArray, ttlSeconds: Int = 60): ByteArray {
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
                ((ttlSeconds ushr 24) and 0xff).toByte(),
                ((ttlSeconds ushr 16) and 0xff).toByte(),
                ((ttlSeconds ushr 8) and 0xff).toByte(),
                (ttlSeconds and 0xff).toByte(),
                0x00, 0x04,
                ipv4Bytes[0], ipv4Bytes[1], ipv4Bytes[2], ipv4Bytes[3],
            )
        return headerAndQuestion + answer
    }

    internal fun findQuestionEnd(query: ByteArray): Int {
        var i = 12
        while (i < query.size) {
            val len = query[i].toInt() and 0xff
            if (len == 0) return i + 5
            i += 1 + len
        }
        return query.size
    }

    @Test
    fun `UDP exchange validates source IP port and echoed question`() {
        val backend = FakeUdpDnsBackend { _, dstIp, dstPort, query ->
            val txId = ((query[0].toInt() and 0xff) shl 8) or (query[1].toInt() and 0xff)
            val wrongQuestion =
                buildDnsAResponseForHost(query, txId, "evil.example", byteArrayOf(1, 2, 3, 4), ttlSeconds = 60)
            val ok = buildDnsAResponse(query, txId, byteArrayOf(93, 184.toByte(), 216.toByte(), 34), ttlSeconds = 60)
            listOf(
                Triple("198.51.100.99", dstPort, ok),
                Triple(dstIp, 9999, ok),
                Triple(dstIp, dstPort, wrongQuestion),
                Triple(dstIp, dstPort, ok),
            )
        }
        TunneledDnsResolver(
            dnsServers = listOf(ResolvedDnsServerConfig(host = "1.1.1.1", protocol = DnsProtocol.dnsOverUdp, resolvedIpv4 = "1.1.1.1")),
            openTunneledSocket = { Socket() },
            logger = { _, _ -> },
            udpBackend = backend,
            hasIpv4 = true,
            hasIpv6 = false,
        ).use { resolver ->
            assertEquals("93.184.216.34", resolver.resolve("example.com"))
        }
    }

    @Test
    fun `positive TTL caching honors zero TTL expiry and clear on close`() {
        val nowMs = AtomicLong(1_000L)
        var ttl = 0
        val backend = FakeUdpDnsBackend { _, dstIp, dstPort, query ->
            val txId = ((query[0].toInt() and 0xff) shl 8) or (query[1].toInt() and 0xff)
            listOf(Triple(dstIp, dstPort, buildDnsAResponse(query, txId, byteArrayOf(93, 184.toByte(), 216.toByte(), 34), ttlSeconds = ttl)))
        }
        val resolver =
            TunneledDnsResolver(
                dnsServers = listOf(ResolvedDnsServerConfig(host = "1.1.1.1", protocol = DnsProtocol.dnsOverUdp, resolvedIpv4 = "1.1.1.1")),
                openTunneledSocket = { Socket() },
                logger = { _, _ -> },
                udpBackend = backend,
                hasIpv4 = true,
                hasIpv6 = false,
                clockMs = { nowMs.get() },
            )
        resolver.use {
            // TTL == 0 must not cache.
            assertEquals("93.184.216.34", it.resolve("zero.example"))
            assertEquals("93.184.216.34", it.resolve("zero.example"))
            assertEquals(2, backend.queryCount.get())

            // TTL == 10 caches until clock advances past 10s.
            ttl = 10
            assertEquals("93.184.216.34", it.resolve("cached.example"))
            assertEquals("93.184.216.34", it.resolve("cached.example"))
            assertEquals(3, backend.queryCount.get())
            nowMs.addAndGet(11_000L)
            assertEquals("93.184.216.34", it.resolve("cached.example"))
            assertEquals(4, backend.queryCount.get())
        }
    }

    @Test
    fun `RFC 2308 negative caching requires SOA with positive min TTL and never caches SERVFAIL`() {
        val nowMs = AtomicLong(1_000L)
        var mode = "nxdomain_soa"
        val backend = FakeUdpDnsBackend { _, dstIp, dstPort, query ->
            val txId = ((query[0].toInt() and 0xff) shl 8) or (query[1].toInt() and 0xff)
            val reply =
                when (mode) {
                    "nxdomain_soa" -> buildDnsNegativeResponse(query, txId, rcode = 3, includeSoa = true, soaRrTtl = 30, soaMinimum = 20)
                    "nxdomain_no_soa" -> buildDnsNegativeResponse(query, txId, rcode = 3, includeSoa = false, soaRrTtl = 0, soaMinimum = 0)
                    "nxdomain_zero_min" -> buildDnsNegativeResponse(query, txId, rcode = 3, includeSoa = true, soaRrTtl = 30, soaMinimum = 0)
                    "nodata_soa" -> buildDnsNegativeResponse(query, txId, rcode = 0, includeSoa = true, soaRrTtl = 15, soaMinimum = 60)
                    else -> buildDnsNegativeResponse(query, txId, rcode = 2, includeSoa = true, soaRrTtl = 60, soaMinimum = 60)
                }
            listOf(Triple(dstIp, dstPort, reply))
        }
        TunneledDnsResolver(
            dnsServers = listOf(ResolvedDnsServerConfig(host = "1.1.1.1", protocol = DnsProtocol.dnsOverUdp, resolvedIpv4 = "1.1.1.1")),
            openTunneledSocket = { Socket() },
            logger = { _, _ -> },
            udpBackend = backend,
            hasIpv4 = true,
            hasIpv6 = false,
            clockMs = { nowMs.get() },
        ).use { r ->
            // NXDOMAIN with SOA cached for min(30, 20) = 20s.
            assertTrue(runCatching { r.resolve("nx1.example") }.isFailure)
            assertTrue(runCatching { r.resolve("nx1.example") }.isFailure)
            assertEquals(1, backend.queryCount.get())
            nowMs.addAndGet(21_000L)
            assertTrue(runCatching { r.resolve("nx1.example") }.isFailure)
            assertEquals(2, backend.queryCount.get())

            // NXDOMAIN without SOA must not cache.
            mode = "nxdomain_no_soa"
            assertTrue(runCatching { r.resolve("nx2.example") }.isFailure)
            assertTrue(runCatching { r.resolve("nx2.example") }.isFailure)
            assertEquals(4, backend.queryCount.get())

            // NXDOMAIN with SOA MINIMUM == 0 must not cache.
            mode = "nxdomain_zero_min"
            assertTrue(runCatching { r.resolve("nx3.example") }.isFailure)
            assertTrue(runCatching { r.resolve("nx3.example") }.isFailure)
            assertEquals(6, backend.queryCount.get())

            // NODATA with SOA cached.
            mode = "nodata_soa"
            assertTrue(runCatching { r.resolve("nodata.example") }.isFailure)
            assertTrue(runCatching { r.resolve("nodata.example") }.isFailure)
            assertEquals(7, backend.queryCount.get())

            // SERVFAIL never cached.
            mode = "servfail"
            assertTrue(runCatching { r.resolve("sf.example") }.isFailure)
            assertTrue(runCatching { r.resolve("sf.example") }.isFailure)
            assertEquals(9, backend.queryCount.get())
        }
    }

    @Test
    fun `in-flight request coalescing sends a single query for concurrent callers`() {
        val queryEntered = CountDownLatch(1)
        val allowReply = CountDownLatch(1)
        val backend = FakeUdpDnsBackend { _, dstIp, dstPort, query ->
            queryEntered.countDown()
            allowReply.await(2, TimeUnit.SECONDS)
            val txId = ((query[0].toInt() and 0xff) shl 8) or (query[1].toInt() and 0xff)
            listOf(Triple(dstIp, dstPort, buildDnsAResponse(query, txId, byteArrayOf(93, 184.toByte(), 216.toByte(), 34), ttlSeconds = 0)))
        }
        TunneledDnsResolver(
            dnsServers = listOf(ResolvedDnsServerConfig(host = "1.1.1.1", protocol = DnsProtocol.dnsOverUdp, resolvedIpv4 = "1.1.1.1")),
            openTunneledSocket = { Socket() },
            logger = { _, _ -> },
            udpBackend = backend,
            hasIpv4 = true,
            hasIpv6 = false,
        ).use { r ->
            val r1 = java.util.concurrent.atomic.AtomicReference<String>()
            val r2 = java.util.concurrent.atomic.AtomicReference<String>()
            val t1 = Thread { r1.set(r.resolve("coal.example")) }.apply { start() }
            assertTrue(queryEntered.await(2, TimeUnit.SECONDS))
            val t2 = Thread { r2.set(r.resolve("coal.example")) }.apply { start() }
            Thread.sleep(50)
            allowReply.countDown()
            t1.join(2_000)
            t2.join(2_000)
            assertEquals("93.184.216.34", r1.get())
            assertEquals("93.184.216.34", r2.get())
            assertEquals(1, backend.queryCount.get())
        }
    }

    private fun buildDnsAResponseForHost(
        query: ByteArray,
        txId: Int,
        host: String,
        ipv4Bytes: ByteArray,
        ttlSeconds: Int,
    ): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        out.write((txId ushr 8) and 0xff)
        out.write(txId and 0xff)
        out.write(byteArrayOf(0x81.toByte(), 0x80.toByte(), 0, 1, 0, 1, 0, 0, 0, 0))
        for (label in host.split('.')) {
            val b = label.toByteArray(Charsets.US_ASCII)
            out.write(b.size)
            out.write(b)
        }
        out.write(byteArrayOf(0, 0, 1, 0, 1))
        out.write(
            byteArrayOf(
                0xc0.toByte(), 0x0c, 0, 1, 0, 1,
                ((ttlSeconds ushr 24) and 0xff).toByte(),
                ((ttlSeconds ushr 16) and 0xff).toByte(),
                ((ttlSeconds ushr 8) and 0xff).toByte(),
                (ttlSeconds and 0xff).toByte(),
                0, 4, *ipv4Bytes,
            ),
        )
        return out.toByteArray()
    }

    private fun buildDnsNegativeResponse(
        query: ByteArray,
        txId: Int,
        rcode: Int,
        includeSoa: Boolean,
        soaRrTtl: Int,
        soaMinimum: Int,
    ): ByteArray {
        val questionEnd = findQuestionEnd(query)
        val headerAndQuestion = query.copyOf(questionEnd)
        headerAndQuestion[0] = ((txId ushr 8) and 0xff).toByte()
        headerAndQuestion[1] = (txId and 0xff).toByte()
        headerAndQuestion[2] = 0x81.toByte()
        headerAndQuestion[3] = (0x80 or (rcode and 0x0f)).toByte()
        headerAndQuestion[6] = 0
        headerAndQuestion[7] = 0
        headerAndQuestion[8] = 0
        headerAndQuestion[9] = if (includeSoa) 1 else 0
        if (!includeSoa) return headerAndQuestion
        val mname = byteArrayOf(2, 'n'.code.toByte(), 's'.code.toByte(), 0)
        val rname = byteArrayOf(1, 'a'.code.toByte(), 0)
        val timers =
            byteArrayOf(
                0, 0, 0, 1, // serial
                0, 0, 0, 1, // refresh
                0, 0, 0, 1, // retry
                0, 0, 0, 1, // expire
                ((soaMinimum ushr 24) and 0xff).toByte(),
                ((soaMinimum ushr 16) and 0xff).toByte(),
                ((soaMinimum ushr 8) and 0xff).toByte(),
                (soaMinimum and 0xff).toByte(),
            )
        val rdata = mname + rname + timers
        val soaRr =
            byteArrayOf(
                0xc0.toByte(), 0x0c,
                0x00, 0x06, // TYPE SOA
                0x00, 0x01, // CLASS IN
                ((soaRrTtl ushr 24) and 0xff).toByte(),
                ((soaRrTtl ushr 16) and 0xff).toByte(),
                ((soaRrTtl ushr 8) and 0xff).toByte(),
                (soaRrTtl and 0xff).toByte(),
                ((rdata.size ushr 8) and 0xff).toByte(),
                (rdata.size and 0xff).toByte(),
            ) + rdata
        return headerAndQuestion + soaRr
    }

    @Test
    fun `single family burst is capped at 16 active lookups and bounded queue fails fast on overload`() {
        val inFlight = AtomicInteger(0)
        val maxInFlight = AtomicInteger(0)
        val sixteenActive = CountDownLatch(16)
        val overloadedSeen = CountDownLatch(1)
        val overloadedCount = AtomicInteger(0)
        val successCount = AtomicInteger(0)
        val releaseGate = CountDownLatch(1)
        val backend = FakeUdpDnsBackend { _, dstIp, dstPort, query ->
            val current = inFlight.incrementAndGet()
            maxInFlight.accumulateAndGet(current, ::maxOf)
            sixteenActive.countDown()
            try {
                releaseGate.await(3, TimeUnit.SECONDS)
            } finally {
                inFlight.decrementAndGet()
            }
            val txId = ((query[0].toInt() and 0xff) shl 8) or (query[1].toInt() and 0xff)
            listOf(Triple(dstIp, dstPort, buildDnsAResponse(query, txId, byteArrayOf(93, 184.toByte(), 216.toByte(), 34), ttlSeconds = 0)))
        }
        TunneledDnsResolver(
            dnsServers = listOf(ResolvedDnsServerConfig(host = "1.1.1.1", protocol = DnsProtocol.dnsOverUdp, resolvedIpv4 = "1.1.1.1")),
            openTunneledSocket = { Socket() },
            logger = { _, _ -> },
            udpBackend = backend,
            hasIpv4 = true,
            hasIpv6 = false,
        ).use { resolver ->
            val threads =
                (0 until 90).map { i ->
                    Thread {
                        try {
                            resolver.resolve("burst-$i.example", ProxyIpFamily.IPV4)
                            successCount.incrementAndGet()
                        } catch (e: java.io.IOException) {
                            if (e.message?.contains("overloaded") == true) {
                                overloadedCount.incrementAndGet()
                                overloadedSeen.countDown()
                            }
                        }
                    }.apply { start() }
                }
            assertTrue("Expected 16 active lookups", sixteenActive.await(2, TimeUnit.SECONDS))
            assertTrue("Expected bounded queue to reject excess lookups", overloadedSeen.await(2, TimeUnit.SECONDS))
            assertTrue("Expected active lookups <= 16, got ${maxInFlight.get()}", maxInFlight.get() <= 16)
            releaseGate.countDown()
            threads.forEach { it.join(5_000) }
        }
        assertTrue("Expected at least one overloaded rejection", overloadedCount.get() >= 1)
        assertTrue("Expected active lookups <= 16, got ${maxInFlight.get()}", maxInFlight.get() <= 16)
        assertTrue("Expected queued lookups to drain cleanly, got ${successCount.get()}", successCount.get() > 16)
    }

    @Test
    fun `stale generation rejects UDP and TCP DNS queries`() {
        val observedUdpGen = AtomicLong(-1L)
        val staleUdpBackend =
            object : GvisorUdpBackend {
                override fun open(expectedGen: Long, ipFamily: Int): Long {
                    observedUdpGen.set(expectedGen)
                    return -2L
                }

                override fun sendTo(
                    handle: Long,
                    dstIp: String,
                    dstPort: Int,
                    data: ByteArray,
                    offset: Int,
                    length: Int,
                    timeoutMs: Int,
                ): Int = -2

                override fun recvFrom(handle: Long, outBuf: ByteArray, timeoutMs: Int): GvisorUdpRecvResult? = null

                override fun close(handle: Long): Int = -2
            }
        TunneledDnsResolver(
            dnsServers = listOf(ResolvedDnsServerConfig(host = "1.1.1.1", protocol = DnsProtocol.dnsOverUdp, resolvedIpv4 = "1.1.1.1")),
            openTunneledSocket = { Socket() },
            logger = { _, _ -> },
            udpBackend = staleUdpBackend,
            stackGeneration = 7L,
            hasIpv4 = true,
            hasIpv6 = false,
        ).use { resolver ->
            val err = runCatching { resolver.resolve("stale-udp.example", ProxyIpFamily.IPV4) }.exceptionOrNull()
            assertTrue(err is java.io.IOException)
            assertTrue("Expected code=-2 in message, got ${err?.message}", err?.message?.contains("code=-2") == true)
        }
        assertEquals(7L, observedUdpGen.get())

        val observedTcpGen = AtomicLong(-1L)
        val staleTcpBackend =
            object : GvisorTcpBackend {
                override fun open(
                    expectedGen: Long,
                    openId: Long,
                    af: Int,
                    remoteIp: ByteArray,
                    port: Int,
                    timeoutMs: Int,
                ): Long {
                    observedTcpGen.set(expectedGen)
                    return -2L
                }

                override fun read(sessionId: Long, maxLen: Int, timeoutMs: Int): ByteArray? = null

                override fun write(sessionId: Long, bytes: ByteArray, offset: Int, length: Int, timeoutMs: Int): Int = -2

                override fun close(sessionId: Long) = Unit
            }
        TunneledDnsResolver(
            dnsServers = listOf(ResolvedDnsServerConfig(host = "1.1.1.1", protocol = DnsProtocol.dnsOverTcp, resolvedIpv4 = "1.1.1.1")),
            openTunneledSocket = { server ->
                openGvisorTunneledSocket(
                    server = server,
                    backend = staleTcpBackend,
                    stackGeneration = 7L,
                    openIdCounter = AtomicInteger(1),
                    allowIpv4 = true,
                    allowIpv6 = false,
                )
            },
            logger = { _, _ -> },
            udpBackend = staleUdpBackend,
            stackGeneration = 7L,
            hasIpv4 = true,
            hasIpv6 = false,
        ).use { resolver ->
            val err = runCatching { resolver.resolve("stale-tcp.example", ProxyIpFamily.IPV4) }.exceptionOrNull()
            assertTrue(err is java.io.IOException)
            assertTrue("Expected code=-2 in message, got ${err?.message}", err?.message?.contains("code=-2") == true)
        }
        assertEquals(7L, observedTcpGen.get())
    }
}
