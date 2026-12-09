package io.github.evokelektrique.tunnelforge

import java.io.IOException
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
                openResult = 7,
                readResult = null,
            )
        val session =
            GvisorProxyTransport(
                tunneledResolver = { "93.184.216.34" },
                backend = backend,
            ).openTcpSession(ProxyConnectRequest("example.com", 443, "http-connect"))

        session.awaitConnected(1_000)

        assertNull(session.readRemoteBytes(1024, 50))
        assertEquals(0, backend.closeCount.get())
    }

    @Test
    fun remoteEofReturnsEmptyBytesAndMarksTearingDown() {
        val backend =
            FakeGvisorTcpBackend(
                openResult = 7,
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
                backend = FakeGvisorTcpBackend(openResult = -4),
            ).openTcpSession(ProxyConnectRequest("example.com", 443, "http-connect"))

        val thrown =
            runCatching { session.awaitConnected(1_000) }
                .exceptionOrNull() as ProxyTransportException

        assertEquals(ProxyTransportFailureReason.upstreamTimeout, thrown.failureReason)
    }

    @Test
    fun formatGvisorStatsIncludesOpenDiagnosticsCounters() {
        assertEquals(
            "gvisorStats running=1 activeTcp=2 outboundQueued=3 openAttempts=4 openOk=5 openFailed=6 " +
                "outboundPackets=7 inboundPackets=8 pendingOpens=9 openTimeouts=10 openImmediate=11 " +
                "openResets=12 openInternal=13 openCanceled=14 openSynOut=15 openSynAckIn=16 openRstIn=17",
            formatGvisorStats((1..17).toList().toIntArray()),
        )
    }

    @Test
    fun openFailureLogMessageCarriesNativeDiagnostics() {
        val session =
            GvisorProxyTransport(
                tunneledResolver = { "93.184.216.34" },
                backend =
                    FakeGvisorTcpBackend(
                        openResult = -4,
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
    fun closeWhileOpenPendingCancelsNativeOpen() {
        val openEntered = CountDownLatch(1)
        val cancelCalled = CountDownLatch(1)
        val backend =
            object : FakeGvisorTcpBackend(openResult = -7) {
                override fun open(openId: Int, af: Int, remoteIp: ByteArray, port: Int, timeoutMs: Int): Int {
                    openEntered.countDown()
                    assertTrue(cancelCalled.await(2, TimeUnit.SECONDS))
                    return -7
                }

                override fun cancelOpen(openId: Int): Int {
                    super.cancelOpen(openId)
                    cancelCalled.countDown()
                    return 0
                }
            }
        val session =
            GvisorProxyTransport(
                tunneledResolver = { "93.184.216.34" },
                backend = backend,
            ).openTcpSession(ProxyConnectRequest("example.com", 443, "http-connect"))
        val thread = Thread {
            runCatching { session.awaitConnected(5_000) }
        }
        thread.start()
        assertTrue(openEntered.await(2, TimeUnit.SECONDS))

        session.close()
        thread.join(2_000)

        assertEquals(1, backend.cancelCount.get())
    }

    @Test
    fun closeRacingWithOpenSuccessClosesReturnedNativeSessionId() {
        val openReturnedGate = CountDownLatch(1)
        val closedDuringRace = CountDownLatch(1)
        lateinit var session: ProxyTransportSession
        val backend =
            object : FakeGvisorTcpBackend(openResult = 99) {
                override fun open(openId: Int, af: Int, remoteIp: ByteArray, port: Int, timeoutMs: Int): Int {
                    openReturnedGate.countDown()
                    assertTrue(closedDuringRace.await(2, TimeUnit.SECONDS))
                    return 99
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
                portAllocator = { h, s, _ -> ProxyPortSelection(h, s, sequentialFallbackUsed = false, randomFallbackUsed = false) },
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
                backend = FakeGvisorTcpBackend(openResult = -7),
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
        val backend = FakeGvisorTcpBackend(openResult = 9)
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
                backend = FakeGvisorTcpBackend(openResult = 9),
            ).openTcpSession(ProxyConnectRequest("blocked.example", 443, "http-connect"))

        val thrown =
            runCatching { session.awaitConnected(1_000) }
                .exceptionOrNull() as ProxyTransportException

        assertEquals(ProxyTransportFailureReason.dnsFailed, thrown.failureReason)
    }

    @Test
    fun missingRequiredTunneledResolverFailsBeforeAndroidResolver() {
        val backend = FakeGvisorTcpBackend(openResult = 9)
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
        val backend = FakeGvisorTcpBackend(openResult = 9)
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
            object : FakeGvisorTcpBackend(openResult = 11) {
                override fun open(openId: Int, af: Int, remoteIp: ByteArray, port: Int, timeoutMs: Int): Int {
                    val ip = java.net.InetAddress.getByAddress(remoteIp).hostAddress.orEmpty()
                    attempts.add(af to (ip.toIpv6LiteralOrNull() ?: ip))
                    return if (af == 4) -6 else 11
                }
            }
        val transport =
            GvisorProxyTransport(
                tunneledCandidatesResolver = { _, family ->
                    when (family) {
                        ProxyIpFamily.IPV4 -> listOf(java.net.InetAddress.getByName("203.0.113.10"))
                        ProxyIpFamily.IPV6 -> listOf(java.net.InetAddress.getByName("2001:db8::10"))
                        ProxyIpFamily.AUTO ->
                            listOf(
                                java.net.InetAddress.getByName("203.0.113.10"),
                                java.net.InetAddress.getByName("2001:db8::10"),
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

    private open class FakeGvisorTcpBackend(
        private val openResult: Int,
        private val readResult: ByteArray? = null,
        private val openDiagnostics: String = "",
    ) : GvisorTcpBackend {
        val closeCount = AtomicInteger(0)
        val cancelCount = AtomicInteger(0)
        var lastOpenIpv4: IntArray = intArrayOf()

        override fun open(openId: Int, af: Int, remoteIp: ByteArray, port: Int, timeoutMs: Int): Int {
            lastOpenIpv4 =
                if (af == 4 && remoteIp.size == 4) {
                    IntArray(4) { i -> remoteIp[i].toInt() and 0xff }
                } else {
                    intArrayOf()
                }
            return openResult
        }

        override fun cancelOpen(openId: Int): Int {
            cancelCount.incrementAndGet()
            return 0
        }

        override fun read(sessionId: Int, maxLen: Int, timeoutMs: Int): ByteArray? = readResult

        override fun write(sessionId: Int, bytes: ByteArray, timeoutMs: Int): Int = bytes.size

        override fun close(sessionId: Int) {
            closeCount.incrementAndGet()
        }

        override fun openDiagnostics(openId: Int): String = openDiagnostics
    }
}
