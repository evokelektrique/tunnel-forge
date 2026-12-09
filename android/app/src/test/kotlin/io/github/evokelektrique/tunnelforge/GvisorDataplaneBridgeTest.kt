package io.github.evokelektrique.tunnelforge

import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class GvisorDataplaneBridgeTest {
    @Test
    fun `waitUntilBridgeActive polls until native bridge becomes active and stops on cancel`() {
        val checks = AtomicInteger(0)
        val backend = FakeGvisorBackend(activeAfterChecks = 2)
        val bridge = GvisorDataplaneBridge(backend = backend)

        assertTrue(bridge.waitUntilBridgeActive(timeoutMs = 500, pollIntervalMs = 5))

        val canceled = GvisorDataplaneBridge(backend = FakeGvisorBackend(activeAfterChecks = 999))
        assertFalse(
            canceled.waitUntilBridgeActive(
                timeoutMs = 500,
                pollIntervalMs = 5,
                isCanceled = { checks.incrementAndGet() >= 2 },
            ),
        )
    }

    @Test
    fun `pumps forward outbound gVisor packets to PPP and demux inbound DNS vs gVisor TCP`() {
        val backend = FakeGvisorBackend(activeAfterChecks = 1)
        val bridge = GvisorDataplaneBridge(backend = backend)
        assertEquals(0, bridge.startStack(intArrayOf(10, 0, 0, 2), true, null, 0, false, 1400))

        val dnsPacket = byteArrayOf(0x45, 0x00, 0x00, 0x1c, 0, 0, 0, 0, 64, 17, 0, 0, 1, 1, 1, 1, 10, 0, 0, 2, 0, 53, 1, 1, 0, 8, 0, 0)
        val tcpPacket = byteArrayOf(0x45, 0x00, 0x00, 0x28, 0, 0, 0, 0, 64, 6, 0, 0, 93, 184.toByte(), 216.toByte(), 34, 10, 0, 0, 2)
        val gvisorOut = byteArrayOf(0x45, 0x00, 0x00, 0x20)

        val dnsConsumed = CountDownLatch(1)
        val gvisorInjected = CountDownLatch(1)
        val pppQueued = CountDownLatch(1)
        backend.onInjectInbound = { gvisorInjected.countDown() }
        backend.onQueueOutbound = { pppQueued.countDown() }

        backend.gvisorOutboundQueue.add(gvisorOut)
        backend.proxyInboundQueue.add(dnsPacket)
        backend.proxyInboundQueue.add(tcpPacket)

        bridge.startPumps(
            isLoopAlive = { true },
            isStopRequested = { false },
            onInboundDnsPacket = { pkt ->
                if (pkt.contentEquals(dnsPacket)) {
                    dnsConsumed.countDown()
                    true
                } else {
                    false
                }
            },
        )

        assertTrue(pppQueued.await(2, TimeUnit.SECONDS))
        assertTrue(dnsConsumed.await(2, TimeUnit.SECONDS))
        assertTrue(gvisorInjected.await(2, TimeUnit.SECONDS))
        assertArrayEquals(gvisorOut, backend.queuedOutbound.first())
        assertEquals(1, backend.injectedInbound.size)
        assertArrayEquals(tcpPacket, backend.injectedInbound.first())

        bridge.stop()
        assertTrue(backend.stopped.get())
        assertFalse(bridge.queueOutboundPacket(gvisorOut))
    }

    @Test
    fun `dispatchDnsInbound routes IPv4 and IPv6 UDP DNS replies and ignores TCP`() {
        val bridge = GvisorDataplaneBridge(backend = FakeGvisorBackend(activeAfterChecks = 1))
        val query = byteArrayOf(0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 1, 'a'.code.toByte(), 0, 0, 1, 0, 1)
        val resolver =
            TunneledDnsResolver(
                bridge = bridge,
                clientIpv4 = "10.0.0.2",
                clientIpv6 = "2001:db8::1",
                dnsServers = listOf(ResolvedDnsServerConfig("1.1.1.1", DnsProtocol.dnsOverUdp, resolvedIpv4 = "1.1.1.1")),
                openTunneledSocket = { java.net.Socket() },
                logger = { _, _ -> },
            )
        val v4Udp = UdpPacketBuilder.buildIpv4UdpPacket("1.1.1.1", "10.0.0.2", 53, 32001, query)
        val v6Udp = UdpPacketBuilder.buildIpv6UdpPacket("2606:4700:4700::1111", "2001:db8::1", 53, 32002, query)
        val v4Tcp = byteArrayOf(0x45, 0x00, 0x00, 0x28, 0, 0, 0, 0, 64, 6, 0, 0, 1, 1, 1, 1, 10, 0, 0, 2)
        // False because no pending query matches txId/port, yet parser accepts UDP and rejects TCP without throwing.
        assertFalse(bridge.dispatchDnsInbound(resolver, v4Udp))
        assertFalse(bridge.dispatchDnsInbound(resolver, v6Udp))
        assertFalse(bridge.dispatchDnsInbound(resolver, v4Tcp))
    }

    private class FakeGvisorBackend(
        private val activeAfterChecks: Int,
    ) : GvisorDataplaneBackend {
        private val activeChecks = AtomicInteger(0)
        val gvisorOutboundQueue = LinkedBlockingQueue<ByteArray>()
        val proxyInboundQueue = LinkedBlockingQueue<ByteArray>()
        val queuedOutbound = mutableListOf<ByteArray>()
        val injectedInbound = mutableListOf<ByteArray>()
        val stopped = AtomicBoolean(false)
        var onQueueOutbound: (() -> Unit)? = null
        var onInjectInbound: (() -> Unit)? = null

        override fun isProxyBridgeActive(): Boolean = activeChecks.incrementAndGet() >= activeAfterChecks

        override fun queueProxyOutboundPacket(packet: ByteArray): Int {
            queuedOutbound.add(packet.copyOf())
            onQueueOutbound?.invoke()
            return 0
        }

        override fun readProxyInboundPacket(maxLen: Int): ByteArray? =
            proxyInboundQueue.poll(20, TimeUnit.MILLISECONDS)

        override fun startGvisor(
            clientIpv4: IntArray?,
            hasIpv4: Boolean,
            clientIpv6: ByteArray?,
            prefixLen: Int,
            hasIpv6: Boolean,
            mtu: Int,
        ): Int = 0

        override fun stopGvisor() {
            stopped.set(true)
        }

        override fun readGvisorOutbound(maxBytes: Int, timeoutMs: Int): ByteArray? =
            gvisorOutboundQueue.poll(timeoutMs.toLong().coerceAtMost(20L), TimeUnit.MILLISECONDS)

        override fun injectGvisorInbound(packet: ByteArray): Int {
            injectedInbound.add(packet.copyOf())
            onInjectInbound?.invoke()
            return 0
        }
    }
}
