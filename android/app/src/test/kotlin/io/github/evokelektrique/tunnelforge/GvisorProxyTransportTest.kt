package io.github.evokelektrique.tunnelforge

import java.io.IOException
import java.net.InetAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class GvisorProxyTransportTest {
    @Test
    fun idleReadTimeoutDoesNotCloseSession() {
        val backend =
            FakeGvisorTcpBackend(
                openResult = 7L,
                readResult = null,
            )
        val session =
            GvisorProxyTransport(
                tunneledResolver = { "93.184.216.34" },
                backend = backend,
                stackGeneration = 3L,
            ).openTcpSession(ProxyConnectRequest("example.com", 443, "http-connect"))

        session.awaitConnected(1_000)

        assertNull(session.readRemoteBytes(1024, 50))
        assertEquals(0, backend.closeCount.get())
    }

    @Test
    fun remoteEofReturnsEmptyBytesAndMarksTearingDown() {
        val backend =
            FakeGvisorTcpBackend(
                openResult = 7L,
                readResult = ByteArray(0),
            )
        val session =
            GvisorProxyTransport(
                tunneledResolver = { "93.184.216.34" },
                backend = backend,
            ).openTcpSession(ProxyConnectRequest("example.com", 443, "http-connect"))

        session.awaitConnected(1_000)

        assertArrayEquals(ByteArray(0), session.readRemoteBytes(1024, 50))
        assertArrayEquals(ByteArray(0), session.readRemoteBytes(1024, 50))
    }

    @Test
    fun openTimeoutCodeMapsToUpstreamTimeout() {
        val session =
            GvisorProxyTransport(
                tunneledResolver = { "93.184.216.34" },
                backend = FakeGvisorTcpBackend(openResult = -4L),
            ).openTcpSession(ProxyConnectRequest("example.com", 443, "http-connect"))

        val thrown =
            runCatching { session.awaitConnected(1_000) }
                .exceptionOrNull() as ProxyTransportException

        assertEquals(ProxyTransportFailureReason.upstreamTimeout, thrown.failureReason)
    }

    @Test
    fun formatGvisorStatsIncludesDropAndUdpCounters() {
        assertEquals(
            "gvisorStats running=1 activeTcp=2 outboundQueued=3 openAttempts=4 openOk=5 openFailed=6 " +
                "outboundPackets=7 inboundPackets=8 pendingOpens=9 openTimeouts=10 openImmediate=11 " +
                "openResets=12 openInternal=13 openCanceled=14 openSynOut=15 openSynAckIn=16 " +
                "openRstIn=17 outboundDrops=18 inboundDrops=19 activeUdp=20",
            formatGvisorStats((1L..20L).toList().toLongArray()),
        )
    }

    @Test
    fun openFailureLogMessageCarriesNativeDiagnostics() {
        val session =
            GvisorProxyTransport(
                tunneledResolver = { "93.184.216.34" },
                backend =
                    FakeGvisorTcpBackend(
                        openResult = -4L,
                        openDiagnostics = "openDiag openId=1 localPort=42000 syn=3 synAck=0 rst=0",
                    ),
            ).openTcpSession(ProxyConnectRequest("example.com", 443, "http-connect"))

        val thrown =
            runCatching { session.awaitConnected(1_000) }
                .exceptionOrNull() as ProxyTransportException

        assertEquals(ProxyTransportFailureReason.upstreamTimeout, thrown.failureReason)
        assertEquals(
            "gVisor TCP connect failed code=-4. openDiag openId=1 localPort=42000 syn=3 synAck=0 rst=0",
            thrown.message,
        )
    }

    @Test
    fun closeWhileOpenPendingCancelsNativeOpenWithExpectedGeneration() {
        val openEntered = CountDownLatch(1)
        val cancelCalled = CountDownLatch(1)
        var canceledGen = -1L
        val backend =
            object : FakeGvisorTcpBackend(openResult = -7L) {
                override fun open(
                    expectedGen: Long,
                    openId: Long,
                    af: Int,
                    remoteIp: ByteArray,
                    port: Int,
                    timeoutMs: Int,
                ): Long {
                    openEntered.countDown()
                    assertTrue(cancelCalled.await(2, TimeUnit.SECONDS))
                    return -7L
                }

                override fun cancelOpen(expectedGen: Long, openId: Long): Int {
                    canceledGen = expectedGen
                    super.cancelOpen(expectedGen, openId)
                    cancelCalled.countDown()
                    return 0
                }
            }
        val session =
            GvisorProxyTransport(
                tunneledResolver = { "93.184.216.34" },
                backend = backend,
                stackGeneration = 42L,
            ).openTcpSession(ProxyConnectRequest("example.com", 443, "http-connect"))
        val thread = Thread {
            runCatching { session.awaitConnected(5_000) }
        }
        thread.start()
        assertTrue(openEntered.await(2, TimeUnit.SECONDS))

        session.close()
        thread.join(2_000)

        assertEquals(1, backend.cancelCount.get())
        assertEquals(42L, canceledGen)
    }

    @Test
    fun closeRacingWithOpenSuccessClosesReturnedNativeSessionId() {
        val openReturnedGate = CountDownLatch(1)
        val closedDuringRace = CountDownLatch(1)
        lateinit var session: ProxyTransportSession
        val backend =
            object : FakeGvisorTcpBackend(openResult = 99L) {
                override fun open(
                    expectedGen: Long,
                    openId: Long,
                    af: Int,
                    remoteIp: ByteArray,
                    port: Int,
                    timeoutMs: Int,
                ): Long {
                    openReturnedGate.countDown()
                    assertTrue(closedDuringRace.await(2, TimeUnit.SECONDS))
                    return 99L
                }
            }
        session =
            GvisorProxyTransport(
                tunneledResolver = { "93.184.216.34" },
                backend = backend,
            ).openTcpSession(ProxyConnectRequest("example.com", 443, "http-connect"))

        val t = Thread { runCatching { session.awaitConnected(2_000) } }.apply { start() }
        assertTrue(openReturnedGate.await(2, TimeUnit.SECONDS))
        session.close()
        closedDuringRace.countDown()
        t.join(2_000)

        assertEquals(1, backend.closeCount.get())
    }

    @Test
    fun localProxyHostStopRacingStartStopsNewlyStartedRuntime() {
        val started = CountDownLatch(1)
        val allowFinish = CountDownLatch(1)
        val runtimeStopped = AtomicInteger(0)
        val host =
            LocalProxyHost(
                exposureResolver = { h, s, lan -> ProxyExposureInfo.loopback(h, s, lan) },
                bindFailure = { _, _ -> null },
                emitExposure = {},
                logger = { _, _ -> },
            )
        val runtime =
            object : LocalProxyRuntime {
                override fun start() {
                    started.countDown()
                    allowFinish.await(2, TimeUnit.SECONDS)
                }

                override fun stop() {
                    runtimeStopped.incrementAndGet()
                }

                override fun endpointSummary(): String = "127.0.0.1:10809"

                override fun exposureInfo(): ProxyExposureInfo = ProxyExposureInfo.loopback(10809, 10808, false)
            }
        val startFailed = CountDownLatch(1)
        val t =
            Thread {
                try {
                    host.start(ProxyRuntimeConfig(httpEnabled = true, httpPort = 10809, socksEnabled = true, socksPort = 10808)) { _, _ -> runtime }
                } catch (_: IllegalStateException) {
                    startFailed.countDown()
                }
            }.apply { start() }
        assertTrue(started.await(2, TimeUnit.SECONDS))
        host.stop()
        allowFinish.countDown()
        t.join(2_000)
        assertTrue(startFailed.await(1, TimeUnit.SECONDS))
        assertEquals(1, runtimeStopped.get())
        assertNull(host.activeRuntime())
    }

    @Test
    fun canceledOpenCodeMapsToClientAborted() {
        val session =
            GvisorProxyTransport(
                tunneledResolver = { "93.184.216.34" },
                backend = FakeGvisorTcpBackend(openResult = -7L),
            ).openTcpSession(ProxyConnectRequest("example.com", 443, "http-connect"))

        val thrown =
            runCatching { session.awaitConnected(1_000) }
                .exceptionOrNull() as ProxyTransportException

        assertEquals(ProxyTransportFailureReason.clientAborted, thrown.failureReason)
    }

    @Test
    fun gvisorReadErrorCategoriesAreExplicit() {
        assertEquals(
            GvisorTcpFailureCategory.sessionClosedLocally,
            gvisorTcpFailureCategory(IOException("gVisor TCP read failed: session closed locally.")),
        )
        assertEquals(
            GvisorTcpFailureCategory.connectionReset,
            gvisorTcpFailureCategory(IOException("gVisor TCP read failed: connection reset.")),
        )
        assertEquals(
            GvisorTcpFailureCategory.readTimeout,
            gvisorTcpFailureCategory(IOException("gVisor TCP read timed out.")),
        )
        assertEquals(
            GvisorTcpFailureCategory.internalGvisorError,
            gvisorTcpFailureCategory(IOException("gVisor TCP read failed: internal gVisor error.")),
        )
    }

    @Test
    fun gvisorWriteTimeoutCategoryIsDistinct() {
        assertEquals(
            GvisorTcpFailureCategory.writeTimeout,
            gvisorTcpFailureCategory(IOException("gVisor TCP write failed: write timeout."), writePath = true),
        )
    }

    @Test
    fun hostnamesUseTunneledResolverBeforeOpen() {
        val backend = FakeGvisorTcpBackend(openResult = 9L)
        val session =
            GvisorProxyTransport(
                resolver = { error("Android resolver must not be used") },
                tunneledResolver = { host ->
                    assertEquals("blocked.example", host)
                    "203.0.113.10"
                },
                backend = backend,
            ).openTcpSession(ProxyConnectRequest("blocked.example", 443, "http-connect"))

        session.awaitConnected(1_000)

        assertArrayEquals(intArrayOf(203, 0, 113, 10), backend.lastOpenIpv4)
    }

    @Test
    fun tunneledResolverFailureMapsToDnsFailed() {
        val session =
            GvisorProxyTransport(
                tunneledResolver = { throw IOException("filtered DNS") },
                requireTunneledDns = true,
                backend = FakeGvisorTcpBackend(openResult = 9L),
            ).openTcpSession(ProxyConnectRequest("blocked.example", 443, "http-connect"))

        val thrown =
            runCatching { session.awaitConnected(1_000) }
                .exceptionOrNull() as ProxyTransportException

        assertEquals(ProxyTransportFailureReason.dnsFailed, thrown.failureReason)
    }

    @Test
    fun missingRequiredTunneledResolverFailsBeforeAndroidResolver() {
        val backend = FakeGvisorTcpBackend(openResult = 9L)
        val session =
            GvisorProxyTransport(
                resolver = { error("Android resolver must not be used") },
                requireTunneledDns = true,
                backend = backend,
            ).openTcpSession(ProxyConnectRequest("blocked.example", 443, "http-connect"))

        val thrown =
            runCatching { session.awaitConnected(1_000) }
                .exceptionOrNull() as ProxyTransportException

        assertEquals(ProxyTransportFailureReason.dnsFailed, thrown.failureReason)
        assertArrayEquals(intArrayOf(), backend.lastOpenIpv4)
    }

    @Test
    fun requiredTunneledDnsStillAllowsIpv4Literals() {
        val backend = FakeGvisorTcpBackend(openResult = 9L)
        val session =
            GvisorProxyTransport(
                resolver = { error("Android resolver must not be used") },
                requireTunneledDns = true,
                backend = backend,
            ).openTcpSession(ProxyConnectRequest("203.0.113.77", 443, "http-connect"))

        session.awaitConnected(1_000)

        assertArrayEquals(intArrayOf(203, 0, 113, 77), backend.lastOpenIpv4)
    }

    @Test
    fun dialsIpv4FirstThenFallsBackToIpv6AndRespectsFamilyHint() {
        val attempts = mutableListOf<Pair<Int, String>>()
        val backend =
            object : FakeGvisorTcpBackend(openResult = 11L) {
                override fun open(
                    expectedGen: Long,
                    openId: Long,
                    af: Int,
                    remoteIp: ByteArray,
                    port: Int,
                    timeoutMs: Int,
                ): Long {
                    val ip = InetAddress.getByAddress(remoteIp).hostAddress.orEmpty()
                    attempts.add(af to (ip.toIpv6LiteralOrNull() ?: ip))
                    return if (af == 4) -6L else 11L
                }
            }
        val transport =
            GvisorProxyTransport(
                tunneledCandidatesResolver = { _, family ->
                    when (family) {
                        ProxyIpFamily.IPV4 -> listOf(InetAddress.getByName("203.0.113.10"))
                        ProxyIpFamily.IPV6 -> listOf(InetAddress.getByName("2001:db8::10"))
                        ProxyIpFamily.AUTO ->
                            listOf(
                                InetAddress.getByName("203.0.113.10"),
                                InetAddress.getByName("2001:db8::10"),
                            )
                    }
                },
                backend = backend,
            )
        val autoSession =
            transport.openTcpSession(ProxyConnectRequest("dual.example", 443, "http-connect", ProxyIpFamily.AUTO))
        autoSession.awaitConnected(1_000)
        assertEquals(listOf(4 to "203.0.113.10", 6 to "2001:db8::10"), attempts)

        attempts.clear()
        val v6Session =
            transport.openTcpSession(ProxyConnectRequest("dual.example", 443, "http-connect", ProxyIpFamily.IPV6))
        v6Session.awaitConnected(1_000)
        assertEquals(listOf(6 to "2001:db8::10"), attempts)
    }

    @Test
    fun clientEofCallsCloseWriteAndPreservesRemoteResponse() {
        val backend =
            object : FakeGvisorTcpBackend(openResult = 55L) {
                private var readDone = false

                override fun read(sessionId: Long, maxLen: Int, timeoutMs: Int): ByteArray? {
                    if (readDone) return ByteArray(0)
                    // Wait until client half-close runs before replying.
                    val deadline = System.currentTimeMillis() + 2_000L
                    while (closeWriteCount.get() == 0 && System.currentTimeMillis() < deadline) {
                        Thread.sleep(5)
                    }
                    readDone = true
                    return "response-after-fin".toByteArray()
                }
            }
        val session =
            GvisorProxyTransport(
                tunneledResolver = { "93.184.216.34" },
                backend = backend,
            ).openTcpSession(ProxyConnectRequest("example.com", 443, "http-connect"))
        session.awaitConnected(1_000)

        val outBytes = java.io.ByteArrayOutputStream()
        val fakeSocket =
            object : java.net.Socket() {
                override fun shutdownOutput() {}
            }
        session.pumpBidirectional(
            ProxyClientConnection(
                socket = fakeSocket,
                input = java.io.ByteArrayInputStream(ByteArray(0)),
                output = outBytes,
                clientEofAlreadySeen = true,
            ),
        )
        assertEquals(1, backend.closeWriteCount.get())
        assertEquals("response-after-fin", outBytes.toString("UTF-8"))
    }

    @Test
    fun closeBeforeOpenPreventsCallingNativeOpen() {
        val openCalled = AtomicInteger(0)
        val backend =
            object : FakeGvisorTcpBackend(openResult = 12L) {
                override fun open(
                    expectedGen: Long,
                    openId: Long,
                    af: Int,
                    remoteIp: ByteArray,
                    port: Int,
                    timeoutMs: Int,
                ): Long {
                    openCalled.incrementAndGet()
                    return 12L
                }
            }
        val session =
            GvisorProxyTransport(
                tunneledResolver = { "93.184.216.34" },
                backend = backend,
            ).openTcpSession(ProxyConnectRequest("example.com", 443, "http-connect"))
        session.close()
        val err = runCatching { session.awaitConnected(1_000) }.exceptionOrNull()
        assertTrue(err is IOException)
        assertEquals(0, openCalled.get())
        assertEquals(0, backend.cancelCount.get())
    }

    @Test
    fun staleGenerationRejectsTcpAndUdpOpens() {
        val tcpBackend = FakeGvisorTcpBackend(openResult = -2L)
        val udpBackend =
            object : GvisorUdpBackend {
                override fun open(expectedGen: Long, ipFamily: Int): Long = -2L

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
        val transport =
            GvisorProxyTransport(
                tunneledResolver = { "93.184.216.34" },
                backend = tcpBackend,
                udpBackend = udpBackend,
                stackGeneration = 99L,
            )
        val tcpErr =
            runCatching {
                transport.openTcpSession(ProxyConnectRequest("example.com", 443, "http-connect")).awaitConnected(1_000)
            }.exceptionOrNull() as ProxyTransportException
        assertEquals(ProxyTransportFailureReason.localServiceUnavailable, tcpErr.failureReason)

        val udpErr =
            runCatching {
                transport.openUdpAssociation(ProxyConnectRequest("0.0.0.0", 0, "socks5-udp")).use { assoc ->
                    assoc.send(ProxyUdpDatagram("93.184.216.34", 53, byteArrayOf(1, 2, 3)))
                }
            }.exceptionOrNull() as ProxyTransportException
        assertEquals(ProxyTransportFailureReason.localServiceUnavailable, udpErr.failureReason)
    }

    @Test
    fun gvisorUdpAssociationHandlesIpv4Ipv6SourceFilteringAndClose() {
        val replies = java.util.concurrent.ConcurrentHashMap<Long, java.util.concurrent.ConcurrentLinkedQueue<GvisorUdpRecvResult>>()
        val closed = java.util.concurrent.CopyOnWriteArrayList<Long>()
        val opened = java.util.concurrent.CopyOnWriteArrayList<Pair<Long, Int>>()
        val nextHandle = java.util.concurrent.atomic.AtomicLong(10L)
        val udpBackend =
            object : GvisorUdpBackend {
                override fun open(expectedGen: Long, ipFamily: Int): Long {
                    val h = nextHandle.getAndIncrement()
                    opened.add(expectedGen to ipFamily)
                    replies[h] = java.util.concurrent.ConcurrentLinkedQueue()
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
                    // Inject spoofed reply first, then valid reply.
                    replies[handle]?.add(GvisorUdpRecvResult(3, "198.51.100.99", 9999))
                    replies[handle]?.add(GvisorUdpRecvResult(length, dstIp, dstPort))
                    return length
                }

                override fun recvFrom(handle: Long, outBuf: ByteArray, timeoutMs: Int): GvisorUdpRecvResult? {
                    val next = replies[handle]?.poll() ?: return null
                    "ok".toByteArray().copyInto(outBuf, endIndex = minOf(2, outBuf.size))
                    return next
                }

                override fun close(handle: Long): Int {
                    closed.add(handle)
                    return 0
                }
            }
        val transport =
            GvisorProxyTransport(
                backend = FakeGvisorTcpBackend(openResult = 1L),
                udpBackend = udpBackend,
                stackGeneration = 7L,
                allowIpv4 = true,
                allowIpv6 = true,
            )
        transport.openUdpAssociation(ProxyConnectRequest("0.0.0.0", 0, "socks5-udp")).use { assoc ->
            assoc.send(ProxyUdpDatagram("93.184.216.34", 5353, byteArrayOf(1, 2)))
            assoc.send(ProxyUdpDatagram("2001:db8::1", 5354, byteArrayOf(3, 4)))
            val got = mutableSetOf<String>()
            repeat(2) {
                val r = assoc.receive(1_000)!!
                got.add("${r.host}:${r.port}")
            }
            assertEquals(setOf("93.184.216.34:5353", "2001:db8::1:5354"), got)
        }
        assertEquals(listOf(7L to 4, 7L to 6), opened)
        assertEquals(2, closed.size)
    }

    @Test
    fun remoteErrorUnblocksBlockedClientReadAndClosesClientSocket() {
        val readEntered = CountDownLatch(1)
        val closedLatch = CountDownLatch(1)
        val closeCount = AtomicInteger(0)
        val backend =
            object : FakeGvisorTcpBackend(openResult = 77L) {
                override fun read(sessionId: Long, maxLen: Int, timeoutMs: Int): ByteArray? {
                    assertTrue(readEntered.await(2, TimeUnit.SECONDS))
                    throw IOException("gVisor TCP read failed: connection reset.")
                }
            }
        val session =
            GvisorProxyTransport(
                tunneledResolver = { "93.184.216.34" },
                backend = backend,
            ).openTcpSession(ProxyConnectRequest("example.com", 443, "http-connect"))
        session.awaitConnected(1_000)

        val blockingInput =
            object : java.io.InputStream() {
                override fun read(): Int {
                    val b = ByteArray(1)
                    return if (read(b, 0, 1) < 0) -1 else (b[0].toInt() and 0xff)
                }

                override fun read(b: ByteArray, off: Int, len: Int): Int {
                    readEntered.countDown()
                    closedLatch.await(2, TimeUnit.SECONDS)
                    throw java.net.SocketException("Socket closed")
                }
            }
        val fakeSocket =
            object : java.net.Socket() {
                override fun isClosed(): Boolean = closedLatch.count == 0L

                override fun shutdownOutput() {}

                override fun close() {
                    closeCount.incrementAndGet()
                    closedLatch.countDown()
                }
            }

        val done = CountDownLatch(1)
        val pumpThread =
            Thread {
                runCatching {
                    session.pumpBidirectional(
                        ProxyClientConnection(
                            socket = fakeSocket,
                            input = blockingInput,
                            output = java.io.ByteArrayOutputStream(),
                        ),
                    )
                }
                done.countDown()
            }.apply { start() }

        assertTrue("pumpBidirectional did not unblock after remote reset", done.await(2, TimeUnit.SECONDS))
        pumpThread.join(1_000)
        assertTrue(fakeSocket.isClosed)
        assertEquals(1, closeCount.get())
    }

    @Test
    fun multiCandidateFallbackAllocatesDistinctOpenIdsAndCancelsActiveCandidate() {
        val seenOpenIds = java.util.concurrent.CopyOnWriteArrayList<Long>()
        val canceledOpenId = java.util.concurrent.atomic.AtomicLong(-1L)
        val secondOpenEntered = CountDownLatch(1)
        val cancelCalled = CountDownLatch(1)
        val backend =
            object : FakeGvisorTcpBackend(openResult = -7L) {
                override fun open(
                    expectedGen: Long,
                    openId: Long,
                    af: Int,
                    remoteIp: ByteArray,
                    port: Int,
                    timeoutMs: Int,
                ): Long {
                    seenOpenIds.add(openId)
                    if (seenOpenIds.size == 1) {
                        return -6L
                    }
                    secondOpenEntered.countDown()
                    assertTrue(cancelCalled.await(2, TimeUnit.SECONDS))
                    return -7L
                }

                override fun cancelOpen(expectedGen: Long, openId: Long): Int {
                    canceledOpenId.set(openId)
                    cancelCalled.countDown()
                    return 0
                }
            }
        val session =
            GvisorProxyTransport(
                tunneledCandidatesResolver = { _, _ ->
                    listOf(
                        InetAddress.getByName("203.0.113.10"),
                        InetAddress.getByName("203.0.113.11"),
                    )
                },
                backend = backend,
                stackGeneration = 12L,
            ).openTcpSession(ProxyConnectRequest("dual.example", 443, "http-connect"))

        val t = Thread { runCatching { session.awaitConnected(5_000) } }.apply { start() }
        assertTrue(secondOpenEntered.await(2, TimeUnit.SECONDS))
        session.close()
        t.join(2_000)

        assertEquals(2, seenOpenIds.size)
        assertTrue("Expected distinct openIds per candidate, got $seenOpenIds", seenOpenIds[0] != seenOpenIds[1])
        assertEquals(seenOpenIds[1], canceledOpenId.get())
    }

    internal open class FakeGvisorTcpBackend(
        private val openResult: Long,
        private val readResult: ByteArray? = null,
        private val openDiagnostics: String = "",
    ) : GvisorTcpBackend {
        val closeCount = AtomicInteger(0)
        val closeWriteCount = AtomicInteger(0)
        val cancelCount = AtomicInteger(0)
        var lastOpenIpv4: IntArray = intArrayOf()

        override fun open(
            expectedGen: Long,
            openId: Long,
            af: Int,
            remoteIp: ByteArray,
            port: Int,
            timeoutMs: Int,
        ): Long {
            lastOpenIpv4 =
                if (af == 4 && remoteIp.size == 4) {
                    IntArray(4) { i -> remoteIp[i].toInt() and 0xff }
                } else {
                    intArrayOf()
                }
            return openResult
        }

        override fun cancelOpen(expectedGen: Long, openId: Long): Int {
            cancelCount.incrementAndGet()
            return 0
        }

        override fun read(sessionId: Long, maxLen: Int, timeoutMs: Int): ByteArray? = readResult

        override fun write(sessionId: Long, bytes: ByteArray, offset: Int, length: Int, timeoutMs: Int): Int = length

        override fun closeWrite(sessionId: Long): Int {
            closeWriteCount.incrementAndGet()
            return 0
        }

        override fun close(sessionId: Long) {
            closeCount.incrementAndGet()
        }

        override fun openDiagnostics(openId: Long): String = openDiagnostics
    }
}
