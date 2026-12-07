package io.github.evokelektrique.tunnelforge

import android.util.Log

/** Outbound packet sink used by [TunneledDnsResolver] to inject UDP DNS queries toward PPP. */
internal interface TunneledOutboundPacketSink {
    fun queueOutboundPacket(packet: ByteArray): Boolean
}

internal interface GvisorDataplaneBackend {
    fun isProxyBridgeActive(): Boolean
    fun queueProxyOutboundPacket(packet: ByteArray): Int
    fun readProxyInboundPacket(maxLen: Int): ByteArray?
    fun startGvisor(
        clientIpv4: IntArray?,
        hasIpv4: Boolean,
        clientIpv6: ByteArray?,
        prefixLen: Int,
        hasIpv6: Boolean,
        mtu: Int,
    ): Int
    fun stopGvisor()
    fun readGvisorOutbound(maxBytes: Int, timeoutMs: Int): ByteArray?
    fun injectGvisorInbound(packet: ByteArray): Int
}

internal object VpnBridgeGvisorDataplaneBackend : GvisorDataplaneBackend {
    override fun isProxyBridgeActive(): Boolean = VpnBridge.nativeIsProxyPacketBridgeActive()

    override fun queueProxyOutboundPacket(packet: ByteArray): Int = VpnBridge.nativeQueueProxyOutboundPacket(packet)

    override fun readProxyInboundPacket(maxLen: Int): ByteArray? = VpnBridge.nativeReadProxyInboundPacket(maxLen)

    override fun startGvisor(
        clientIpv4: IntArray?,
        hasIpv4: Boolean,
        clientIpv6: ByteArray?,
        prefixLen: Int,
        hasIpv6: Boolean,
        mtu: Int,
    ): Int = VpnBridge.nativeGvisorStart(clientIpv4, hasIpv4, clientIpv6, prefixLen, hasIpv6, mtu)

    override fun stopGvisor() {
        VpnBridge.nativeGvisorStop()
    }

    override fun readGvisorOutbound(maxBytes: Int, timeoutMs: Int): ByteArray? =
        VpnBridge.nativeGvisorReadOutbound(maxBytes, timeoutMs)

    override fun injectGvisorInbound(packet: ByteArray): Int = VpnBridge.nativeGvisorInjectInbound(packet)
}

/**
 * Deep gVisor dataplane bridge for Local Proxy Only mode.
 *
 * Owns native proxy-bridge readiness polling, gVisor stack start/stop, outbound (gVisor -> PPP)
 * and inbound (PPP -> DNS demux / gVisor) packet pumps, and malformed packet diagnostics.
 */
internal class GvisorDataplaneBridge(
    private val backend: GvisorDataplaneBackend = VpnBridgeGvisorDataplaneBackend,
    private val logger: (Int, String) -> Unit = { _, _ -> },
    private val maxPacketBytes: Int = MAX_PACKET_BYTES,
) : TunneledOutboundPacketSink {
    @Volatile
    private var running = false

    @Volatile
    private var gvisorStarted = false

    private var outboundThread: Thread? = null
    private var inboundThread: Thread? = null

    fun waitUntilBridgeActive(
        timeoutMs: Long = DEFAULT_READY_TIMEOUT_MS,
        pollIntervalMs: Long = DEFAULT_POLL_INTERVAL_MS,
        isCanceled: () -> Boolean = { false },
    ): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline && !isCanceled()) {
            if (backend.isProxyBridgeActive()) {
                return true
            }
            try {
                Thread.sleep(pollIntervalMs)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return false
            }
        }
        return !isCanceled() && backend.isProxyBridgeActive()
    }

    fun startStack(
        clientIpv4: IntArray?,
        hasIpv4: Boolean,
        clientIpv6: ByteArray?,
        prefixLen: Int,
        hasIpv6: Boolean,
        mtu: Int,
    ): Int {
        val rc = backend.startGvisor(clientIpv4, hasIpv4, clientIpv6, prefixLen, hasIpv6, mtu)
        if (rc == 0) {
            gvisorStarted = true
            running = true
        }
        return rc
    }

    override fun queueOutboundPacket(packet: ByteArray): Boolean {
        if (!running || packet.isEmpty()) return false
        return backend.queueProxyOutboundPacket(packet) == 0
    }

    fun startPumps(
        isLoopAlive: () -> Boolean,
        isStopRequested: () -> Boolean,
        onInboundDnsPacket: (ByteArray) -> Boolean,
    ) {
        running = true
        outboundThread =
            Thread(
                {
                    while (running && !isStopRequested() && isLoopAlive() && !Thread.currentThread().isInterrupted) {
                        try {
                            val packet = backend.readGvisorOutbound(maxPacketBytes, READ_TIMEOUT_MS)
                            if (packet == null || packet.isEmpty()) continue
                            logPacketDiagnostics("out", packet)
                            if (!queueOutboundPacket(packet)) {
                                logger(Log.WARN, "gVisor outbound packet enqueue failed len=${packet.size}")
                            }
                        } catch (t: Throwable) {
                            if (!running || isStopRequested() || Thread.currentThread().isInterrupted) break
                            logger(Log.WARN, "gVisor outbound pump error: ${t.message ?: t.javaClass.simpleName}")
                        }
                    }
                },
                "gvisor-outbound-pump",
            ).also {
                it.isDaemon = true
                it.start()
            }

        inboundThread =
            Thread(
                {
                    while (running && !isStopRequested() && isLoopAlive() && !Thread.currentThread().isInterrupted) {
                        try {
                            val packet = backend.readProxyInboundPacket(maxPacketBytes)
                            if (packet == null || packet.isEmpty()) continue
                            if (onInboundDnsPacket(packet)) {
                                continue
                            }
                            logPacketDiagnostics("in", packet)
                            val rc = backend.injectGvisorInbound(packet)
                            if (rc != 0) {
                                logger(Log.WARN, "gVisor inbound packet inject failed rc=$rc len=${packet.size}")
                            }
                        } catch (t: Throwable) {
                            if (!running || isStopRequested() || Thread.currentThread().isInterrupted) break
                            logger(Log.WARN, "gVisor inbound pump error: ${t.message ?: t.javaClass.simpleName}")
                        }
                    }
                },
                "gvisor-inbound-pump",
            ).also {
                it.isDaemon = true
                it.start()
            }
    }

    fun stop(joinTimeoutMs: Long = DEFAULT_JOIN_TIMEOUT_MS) {
        running = false
        val out = outboundThread
        val inb = inboundThread
        outboundThread = null
        inboundThread = null
        out?.interrupt()
        inb?.interrupt()
        if (gvisorStarted) {
            gvisorStarted = false
            runCatching { backend.stopGvisor() }
        }
        joinQuietly(out, joinTimeoutMs)
        joinQuietly(inb, joinTimeoutMs)
    }

    internal fun dispatchDnsInbound(dnsResolver: TunneledDnsResolver, packet: ByteArray): Boolean {
        if (packet.isEmpty()) return false
        return when ((packet[0].toInt() ushr 4) and 0x0f) {
            4 -> {
                val ipv4 = IpPacketParser.parseIpv4(packet) ?: return false
                if (ipv4.protocol != IpPacketParser.IP_PROTOCOL_UDP) return false
                val udp = IpPacketParser.parseUdp(packet, ipv4) ?: return false
                dnsResolver.handleInboundPacket(ipv4, udp, packet)
            }
            6 -> {
                val ipv6 = IpPacketParser.parseIpv6(packet) ?: return false
                if (ipv6.protocol != IpPacketParser.IP_PROTOCOL_UDP) return false
                val udp = IpPacketParser.parseUdp(packet, ipv6) ?: return false
                dnsResolver.handleInboundPacket(ipv6, udp, packet)
            }
            else -> false
        }
    }

    private fun logPacketDiagnostics(direction: String, packet: ByteArray) {
        if (packet.isEmpty()) return
        val version = (packet[0].toInt() ushr 4) and 0x0f
        if (version == 6) {
            val ipv6 = IpPacketParser.parseIpv6(packet)
            if (ipv6 == null) {
                logger(Log.WARN, "gVisor packet $direction malformed-ipv6 len=${packet.size}")
                return
            }
            if (ipv6.protocol == IpPacketParser.IP_PROTOCOL_TCP && IpPacketParser.parseTcp(packet, ipv6) == null) {
                logger(Log.WARN, "gVisor packet $direction malformed-tcp6 ipTotal=${ipv6.totalLength} packetLen=${packet.size}")
            }
            return
        }
        val ipv4 = IpPacketParser.parseIpv4(packet)
        if (ipv4 == null) {
            if (version == 4) {
                logger(Log.WARN, "gVisor packet $direction malformed-ipv4 len=${packet.size} first=${packet.first().toInt() and 0xff}")
            }
            return
        }
        if (ipv4.protocol != IpPacketParser.IP_PROTOCOL_TCP) return
        if (IpPacketParser.parseTcp(packet, ipv4) == null) {
            logger(Log.WARN, "gVisor packet $direction malformed-tcp ipTotal=${ipv4.totalLength} packetLen=${packet.size}")
        }
    }

    private fun joinQuietly(thread: Thread?, timeoutMs: Long) {
        if (thread == null || thread === Thread.currentThread() || !thread.isAlive) return
        try {
            thread.join(timeoutMs)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }

    companion object {
        const val MAX_PACKET_BYTES = 65535
        private const val READ_TIMEOUT_MS = 50
        private const val DEFAULT_POLL_INTERVAL_MS = 50L
        private const val DEFAULT_READY_TIMEOUT_MS = 4000L
        private const val DEFAULT_JOIN_TIMEOUT_MS = 1000L
    }
}
