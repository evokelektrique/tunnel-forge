package io.github.evokelektrique.tunnelforge

import android.util.Log
import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketAddress
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

enum class ProxyTransportFailureReason {
    localServiceUnavailable,
    upstreamConnectFailed,
    upstreamTimeout,
    dnsFailed,
    networkUnreachable,
    protocolError,
    clientAborted,
}

enum class GvisorTcpFailureCategory {
    cleanEof,
    connectionReset,
    readTimeout,
    writeTimeout,
    sessionClosedLocally,
    internalGvisorError,
}

internal fun gvisorTcpFailureCategory(error: IOException, writePath: Boolean = false): GvisorTcpFailureCategory {
    val message = error.message.orEmpty().lowercase()
    return when {
        "connection reset" in message || "reset by peer" in message -> GvisorTcpFailureCategory.connectionReset
        "session closed locally" in message || "already closed" in message -> GvisorTcpFailureCategory.sessionClosedLocally
        "timeout" in message || "timed out" in message ->
            if (writePath) GvisorTcpFailureCategory.writeTimeout else GvisorTcpFailureCategory.readTimeout
        else -> GvisorTcpFailureCategory.internalGvisorError
    }
}

class ProxyTransportException(
    val failureReason: ProxyTransportFailureReason,
    message: String,
    cause: Throwable? = null,
) : IOException(message, cause)

enum class ProxyIpFamily {
    AUTO,
    IPV4,
    IPV6,
}

data class ProxyConnectRequest(
    val host: String,
    val port: Int,
    val protocol: String,
    val familyHint: ProxyIpFamily = ProxyIpFamily.AUTO,
)

data class ProxySessionDescriptor(
    val sessionId: Int,
    val request: ProxyConnectRequest,
    val openedAtMs: Long,
)

data class ProxyClientConnection(
    val socket: Socket,
    val input: InputStream,
    val output: OutputStream,
)

data class ProxyUdpDatagram(
    val host: String,
    val port: Int,
    val payload: ByteArray,
)

interface ProxyTransportSession : Closeable {
    val descriptor: ProxySessionDescriptor

    @Throws(IOException::class)
    fun awaitConnected(timeoutMs: Long)

    @Throws(IOException::class)
    fun readRemoteBytes(maxLen: Int, timeoutMs: Int): ByteArray?

    @Throws(IOException::class)
    fun writeClientBytes(bytes: ByteArray, timeoutMs: Int): Int

    @Throws(IOException::class)
    fun pumpBidirectional(client: ProxyClientConnection)
}

interface ProxyUdpAssociation : Closeable {
    val descriptor: ProxySessionDescriptor

    @Throws(IOException::class)
    fun send(datagram: ProxyUdpDatagram)

    @Throws(IOException::class)
    fun receive(timeoutMs: Long): ProxyUdpDatagram?
}

interface ProxyTransport {
    @Throws(IOException::class)
    fun openTcpSession(request: ProxyConnectRequest): ProxyTransportSession

    @Throws(IOException::class)
    fun openUdpAssociation(request: ProxyConnectRequest): ProxyUdpAssociation {
        throw ProxyTransportException(ProxyTransportFailureReason.localServiceUnavailable, "UDP forwarding is not attached yet.")
    }
}

class StubProxyTransport(
    private val reason: String = "Tunnel forwarding is not attached yet.",
) : ProxyTransport {
    override fun openTcpSession(request: ProxyConnectRequest): ProxyTransportSession {
        throw ProxyTransportException(ProxyTransportFailureReason.localServiceUnavailable, reason)
    }
}

class DirectSocketProxyTransport(
    private val resolver: (String) -> List<InetAddress> = { host -> InetAddress.getAllByName(host).toList() },
    private val socketFactory: () -> Socket = { Socket() },
    private val threadFactory: (String, Runnable) -> Thread = { name, task -> Thread(task, name) },
    private val logger: (Int, String) -> Unit = { _, _ -> },
    internal val allowLoopbackTargets: Boolean = false,
    private val allowIpv4: Boolean = true,
    private val allowIpv6: Boolean = true,
) : ProxyTransport {
    private val nextSessionId = AtomicInteger(1)

    override fun openTcpSession(request: ProxyConnectRequest): ProxyTransportSession =
        DirectSocketProxyTransportSession(
            descriptor = ProxySessionDescriptor(nextSessionId.getAndIncrement(), request, System.currentTimeMillis()),
            resolver = resolver,
            socketFactory = socketFactory,
            threadFactory = threadFactory,
            logger = logger,
            allowLoopbackTargets = allowLoopbackTargets,
            allowIpv4 = allowIpv4,
            allowIpv6 = allowIpv6,
        )

    override fun openUdpAssociation(request: ProxyConnectRequest): ProxyUdpAssociation =
        DirectSocketProxyUdpAssociation(
            descriptor = ProxySessionDescriptor(nextSessionId.getAndIncrement(), request, System.currentTimeMillis()),
            resolver = resolver,
            socket = DatagramSocket(),
            logger = logger,
            allowLoopbackTargets = allowLoopbackTargets,
        )
}

interface GvisorTcpBackend {
    /**
     * Opens a native gVisor TCP session.
     *
     * [openId] is the Android-side descriptor ID. The native bridge uses it for cancellation and
     * diagnostics until it returns a positive native session ID.
     */
    fun open(openId: Int, af: Int, remoteIp: ByteArray, port: Int, timeoutMs: Int): Int

    fun cancelOpen(openId: Int): Int = -2

    fun read(sessionId: Int, maxLen: Int, timeoutMs: Int): ByteArray?

    fun write(sessionId: Int, bytes: ByteArray, timeoutMs: Int): Int

    fun close(sessionId: Int)

    fun stats(): IntArray = IntArray(GVISOR_STATS_COUNT)

    fun openDiagnostics(openId: Int): String = ""
}

private const val GVISOR_STATS_COUNT = 17

/** Formats the positional native stats array; keep this order aligned with gvisor_bridge_stats. */
fun formatGvisorStats(stats: IntArray): String {
    fun at(index: Int): Int = stats.getOrElse(index) { -1 }
    return "gvisorStats running=${at(0)} activeTcp=${at(1)} outboundQueued=${at(2)} openAttempts=${at(3)} " +
        "openOk=${at(4)} openFailed=${at(5)} outboundPackets=${at(6)} inboundPackets=${at(7)} " +
        "pendingOpens=${at(8)} openTimeouts=${at(9)} openImmediate=${at(10)} openResets=${at(11)} " +
        "openInternal=${at(12)} openCanceled=${at(13)} openSynOut=${at(14)} openSynAckIn=${at(15)} openRstIn=${at(16)}"
}

object VpnBridgeGvisorTcpBackend : GvisorTcpBackend {
    override fun open(openId: Int, af: Int, remoteIp: ByteArray, port: Int, timeoutMs: Int): Int =
        VpnBridge.nativeGvisorTcpOpenCancelable(openId, af, remoteIp, port, timeoutMs)

    override fun cancelOpen(openId: Int): Int =
        VpnBridge.nativeGvisorTcpCancelOpen(openId)

    override fun read(sessionId: Int, maxLen: Int, timeoutMs: Int): ByteArray? =
        VpnBridge.nativeGvisorTcpRead(sessionId, maxLen, timeoutMs)

    override fun write(sessionId: Int, bytes: ByteArray, timeoutMs: Int): Int =
        VpnBridge.nativeGvisorTcpWrite(sessionId, bytes, timeoutMs)

    override fun close(sessionId: Int) {
        VpnBridge.nativeGvisorTcpClose(sessionId)
    }

    override fun stats(): IntArray = VpnBridge.nativeGvisorStats()

    override fun openDiagnostics(openId: Int): String = VpnBridge.nativeGvisorOpenDiagnostics(openId)
}

/**
 * Proxy transport backed by the native gVisor TCP bridge.
 *
 * Hostname resolution may be provided by [tunneledResolver] so proxy-only mode does not leak DNS
 * to Android. The resulting IPv4 endpoint is opened through native gVisor; this class only adapts
 * listener sessions to the bridge API and owns Android-side cancellation.
 */
class GvisorProxyTransport(
    private val resolver: (String) -> List<InetAddress> = { host -> InetAddress.getAllByName(host).toList() },
    private val tunneledResolver: ((String) -> String)? = null,
    private val tunneledCandidatesResolver: ((String, ProxyIpFamily) -> List<InetAddress>)? = null,
    private val requireTunneledDns: Boolean = false,
    private val backend: GvisorTcpBackend = VpnBridgeGvisorTcpBackend,
    private val threadFactory: (String, Runnable) -> Thread = { name, task -> Thread(task, name) },
    private val logger: (Int, String) -> Unit = { _, _ -> },
    private val allowIpv4: Boolean = true,
    private val allowIpv6: Boolean = true,
    private val nextSessionId: AtomicInteger = AtomicInteger(1),
) : ProxyTransport {

    override fun openTcpSession(request: ProxyConnectRequest): ProxyTransportSession =
        GvisorProxyTransportSession(
            descriptor = ProxySessionDescriptor(nextSessionId.getAndIncrement(), request, System.currentTimeMillis()),
            resolver = resolver,
            tunneledResolver = tunneledResolver,
            tunneledCandidatesResolver = tunneledCandidatesResolver,
            requireTunneledDns = requireTunneledDns,
            backend = backend,
            threadFactory = threadFactory,
            logger = logger,
            allowIpv4 = allowIpv4,
            allowIpv6 = allowIpv6,
        )
}

private class GvisorProxyTransportSession(
    override val descriptor: ProxySessionDescriptor,
    private val resolver: (String) -> List<InetAddress>,
    private val tunneledResolver: ((String) -> String)?,
    private val tunneledCandidatesResolver: ((String, ProxyIpFamily) -> List<InetAddress>)?,
    private val requireTunneledDns: Boolean,
    private val backend: GvisorTcpBackend,
    private val threadFactory: (String, Runnable) -> Thread,
    private val logger: (Int, String) -> Unit,
    private val allowIpv4: Boolean,
    private val allowIpv6: Boolean,
) : ProxyTransportSession {
    private val connected = AtomicBoolean(false)
    private val closed = AtomicBoolean(false)
    private val tearingDown = AtomicBoolean(false)
    private val nativeSessionId = AtomicInteger(0)
    private val openStarted = AtomicBoolean(false)

    /**
     * Resolves candidate targets (IPv4-first with IPv6 fallback) and opens the native gVisor session.
     *
     * Native returns <= 0 for classified open failures and > 0 for a live session. If the client
     * closes while native open is pending, [close] cancels by descriptor ID and this method reports
     * the result as [ProxyTransportFailureReason.clientAborted].
     */
    override fun awaitConnected(timeoutMs: Long) {
        if (closed.get()) throw IOException("Proxy transport session is already closed.")
        if (connected.get()) return
        val resolveStartMs = System.currentTimeMillis()
        val candidates = resolveTargets()
        val resolveElapsedMs = System.currentTimeMillis() - resolveStartMs
        val totalTimeoutMs = timeoutMs.coerceIn(1L, Int.MAX_VALUE.toLong())
        val deadlineMs = System.currentTimeMillis() + totalTimeoutMs
        var lastFailure: ProxyTransportException? = null

        for ((index, remoteAddress) in candidates.withIndex()) {
            if (closed.get()) {
                throw ProxyTransportException(
                    ProxyTransportFailureReason.clientAborted,
                    "gVisor TCP connect canceled because the client closed before establishment.",
                )
            }
            val remainingMs = (deadlineMs - System.currentTimeMillis()).coerceAtLeast(1L)
            val remainingCount = candidates.size - index
            val attemptTimeout =
                if (remainingCount > 1) {
                    (remainingMs / remainingCount).coerceAtLeast(1L).toInt()
                } else {
                    remainingMs.coerceIn(1L, Int.MAX_VALUE.toLong()).toInt()
                }
            val af = if (remoteAddress is Inet6Address) 6 else 4
            val ipBytes = remoteAddress.address
            logger(
                Log.DEBUG,
                "proxy gvisor connect sid=${descriptor.sessionId} cand=${index + 1}/${candidates.size} target=${descriptor.request.host}:${descriptor.request.port} " +
                    "ip=${remoteAddress.hostAddress} timeoutMs=$attemptTimeout resolveMs=$resolveElapsedMs thread=${Thread.currentThread().name} " +
                    formatGvisorStats(backend.stats()),
            )
            val openStartMs = System.currentTimeMillis()
            openStarted.set(true)
            val id = backend.open(descriptor.sessionId, af, ipBytes, descriptor.request.port, attemptTimeout)
            val openElapsedMs = System.currentTimeMillis() - openStartMs
            if (id > 0) {
                nativeSessionId.set(id)
                if (closed.get()) {
                    val toClose = nativeSessionId.getAndSet(0)
                    if (toClose > 0) {
                        backend.close(toClose)
                    }
                    throw ProxyTransportException(
                        ProxyTransportFailureReason.clientAborted,
                        "gVisor TCP connect canceled because the client closed before establishment.",
                    )
                }
                connected.set(true)
                val diagnostics = backend.openDiagnostics(descriptor.sessionId).takeIf { it.isNotBlank() }?.let { " $it" }.orEmpty()
                logger(
                    Log.DEBUG,
                    "proxy gvisor connect ok sid=${descriptor.sessionId} native=$id target=${descriptor.request.host}:${descriptor.request.port} " +
                        "ip=${remoteAddress.hostAddress} openMs=$openElapsedMs$diagnostics " + formatGvisorStats(backend.stats()),
                )
                return
            }
            val reason = failureReasonForOpenCode(id)
            val diagnostics = backend.openDiagnostics(descriptor.sessionId).takeIf { it.isNotBlank() }?.let { " $it" }.orEmpty()
            if (reason != ProxyTransportFailureReason.clientAborted) {
                logger(
                    Log.WARN,
                    "proxy gvisor connect failed sid=${descriptor.sessionId} cand=${index + 1}/${candidates.size} target=${descriptor.request.host}:${descriptor.request.port} " +
                        "ip=${remoteAddress.hostAddress} openMs=$openElapsedMs code=$id reason=$reason$diagnostics " + formatGvisorStats(backend.stats()),
                )
            }
            val failure =
                ProxyTransportException(
                    reason,
                    "gVisor TCP connect failed code=$id.${diagnostics.ifBlank { "" }}",
                )
            if (reason == ProxyTransportFailureReason.clientAborted ||
                reason == ProxyTransportFailureReason.localServiceUnavailable ||
                reason == ProxyTransportFailureReason.protocolError
            ) {
                throw failure
            }
            lastFailure = failure
            if (System.currentTimeMillis() >= deadlineMs) break
        }
        throw lastFailure ?: ProxyTransportException(
            ProxyTransportFailureReason.networkUnreachable,
            "No compatible IP address available for ${descriptor.request.host}.",
        )
    }

    override fun pumpBidirectional(client: ProxyClientConnection) {
        if (!connected.get()) throw IOException("TCP session is not connected.")
        val failure = AtomicReference<IOException?>(null)
        /*
         * The native bridge exposes blocking read/write operations, so each direction owns a
         * daemon thread. Timeouts are polling points for shutdown, not user-visible failures.
         */
        val remoteToClient =
            threadFactory(
                "proxy-gvisor-remote-${descriptor.sessionId}",
                Runnable {
                    try {
                        while (!tearingDown.get()) {
                            val chunk = backend.read(nativeSessionId.get(), RELAY_BUFFER_BYTES, READ_TIMEOUT_MS)
                            if (chunk == null) continue
                            if (chunk.isEmpty()) {
                                logGvisorClose(GvisorTcpFailureCategory.cleanEof, "remote->client")
                                break
                            }
                            client.output.write(chunk)
                            client.output.flush()
                        }
                    } catch (e: IOException) {
                        if (!tearingDown.get()) {
                            val category = gvisorTcpFailureCategory(e)
                            logGvisorFailure(category, "remote->client", e)
                            if (category != GvisorTcpFailureCategory.connectionReset &&
                                category != GvisorTcpFailureCategory.sessionClosedLocally
                            ) {
                                failure.compareAndSet(null, e)
                            }
                        }
                    } finally {
                        shutdownSocketOutput(client.socket)
                    }
                },
            )
        remoteToClient.start()
        val buffer = ByteArray(RELAY_BUFFER_BYTES)
        try {
            while (!tearingDown.get()) {
                val read = client.input.read(buffer)
                if (read < 0) break
                if (read == 0) continue
                var offset = 0
                while (offset < read) {
                    val chunk = buffer.copyOfRange(offset, read)
                    val written = backend.write(nativeSessionId.get(), chunk, WRITE_TIMEOUT_MS)
                    if (written <= 0) throw gvisorWriteFailure(written)
                    offset += written
                }
            }
        } catch (e: IOException) {
            if (!tearingDown.get()) {
                val category = gvisorTcpFailureCategory(e, writePath = true)
                logGvisorFailure(category, "client->remote", e)
                if (category != GvisorTcpFailureCategory.connectionReset &&
                    category != GvisorTcpFailureCategory.sessionClosedLocally
                ) {
                    failure.compareAndSet(null, e)
                }
            }
        } finally {
            tearingDown.set(true)
            shutdownSocketOutput(client.socket)
        }
        try {
            remoteToClient.join()
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            throw IOException("Interrupted while relaying proxy traffic.")
        } finally {
            close()
        }
        failure.get()?.let { throw it }
    }

    override fun readRemoteBytes(maxLen: Int, timeoutMs: Int): ByteArray? {
        if (!connected.get()) throw IOException("TCP session is not connected.")
        if (tearingDown.get()) return ByteArray(0)
        val chunk = backend.read(nativeSessionId.get(), maxLen, timeoutMs)
        if (chunk == null) return null
        if (chunk.isEmpty()) {
            tearingDown.set(true)
        }
        return chunk
    }

    override fun writeClientBytes(bytes: ByteArray, timeoutMs: Int): Int {
        if (!connected.get()) throw IOException("TCP session is not connected.")
        if (bytes.isEmpty()) return 0
        var offset = 0
        while (offset < bytes.size) {
            val chunk = bytes.copyOfRange(offset, bytes.size)
            val written = backend.write(nativeSessionId.get(), chunk, timeoutMs)
            if (written <= 0) throw gvisorWriteFailure(written)
            offset += written
        }
        return offset
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        tearingDown.set(true)
        val id = nativeSessionId.getAndSet(0)
        if (id > 0) {
            backend.close(id)
        } else if (openStarted.get() && !connected.get()) {
            backend.cancelOpen(descriptor.sessionId)
        }
    }

    private fun resolveTargets(): List<InetAddress> {
        val hint = descriptor.request.familyHint
        val effectiveV4 = allowIpv4 && hint != ProxyIpFamily.IPV6
        val effectiveV6 = allowIpv6 && hint != ProxyIpFamily.IPV4
        descriptor.request.host.toIpAddressOrNull()?.let { literal ->
            if ((literal is Inet4Address && !effectiveV4) || (literal is Inet6Address && !effectiveV6)) {
                throw ProxyTransportException(
                    ProxyTransportFailureReason.networkUnreachable,
                    "Address family for ${descriptor.request.host} is unavailable in active tunnel.",
                )
            }
            return listOf(validateProxyTargetAddress(literal, allowLoopbackTargets = false))
        }
        val tunneledListResolve = tunneledCandidatesResolver
        if (tunneledListResolve != null) {
            try {
                val raw = tunneledListResolve(descriptor.request.host, hint)
                return filterAndOrderProxyTargets(
                    candidates = raw,
                    host = descriptor.request.host,
                    allowIpv4 = effectiveV4,
                    allowIpv6 = effectiveV6,
                    allowLoopbackTargets = false,
                )
            } catch (e: ProxyTransportException) {
                throw e
            } catch (e: IOException) {
                throw ProxyTransportException(
                    ProxyTransportFailureReason.dnsFailed,
                    e.message ?: "Tunneled DNS lookup failed.",
                    e,
                )
            } catch (e: RuntimeException) {
                throw ProxyTransportException(
                    ProxyTransportFailureReason.dnsFailed,
                    e.message ?: "Tunneled DNS lookup failed.",
                    e,
                )
            }
        }
        val tunneledResolve = tunneledResolver
        if (tunneledResolve != null) {
            try {
                val resolvedIp = tunneledResolve(descriptor.request.host)
                val addr = resolvedIp.toIpAddressOrNull() ?: InetAddress.getByName(resolvedIp)
                if ((addr is Inet4Address && !effectiveV4) || (addr is Inet6Address && !effectiveV6)) {
                    throw ProxyTransportException(
                        ProxyTransportFailureReason.networkUnreachable,
                        "Address family for ${descriptor.request.host} is unavailable in active tunnel.",
                    )
                }
                logger(
                    Log.DEBUG,
                    "proxy gvisor resolve sid=${descriptor.sessionId} host=${descriptor.request.host} mode=tunneled ip=$resolvedIp",
                )
                return listOf(validateProxyTargetAddress(addr, allowLoopbackTargets = false))
            } catch (e: ProxyTransportException) {
                throw e
            } catch (e: IOException) {
                throw ProxyTransportException(
                    ProxyTransportFailureReason.dnsFailed,
                    e.message ?: "Tunneled DNS lookup failed.",
                    e,
                )
            } catch (e: RuntimeException) {
                throw ProxyTransportException(
                    ProxyTransportFailureReason.dnsFailed,
                    e.message ?: "Tunneled DNS lookup failed.",
                    e,
                )
            }
        }
        if (requireTunneledDns) {
            throw ProxyTransportException(
                ProxyTransportFailureReason.dnsFailed,
                "Proxy-only mode requires tunneled DNS for hostname targets.",
            )
        }
        val candidates = resolver(descriptor.request.host)
        val ordered =
            filterAndOrderProxyTargets(
                candidates = candidates,
                host = descriptor.request.host,
                allowIpv4 = effectiveV4,
                allowIpv6 = effectiveV6,
                allowLoopbackTargets = false,
            )
        logger(
            Log.DEBUG,
            "proxy gvisor resolve sid=${descriptor.sessionId} host=${descriptor.request.host} count=${ordered.size} first=${ordered.first().hostAddress}",
        )
        return ordered
    }

    private fun shutdownSocketOutput(socket: Socket) {
        try {
            socket.shutdownOutput()
        } catch (_: IOException) {
        }
    }

    private fun failureReasonForOpenCode(code: Int): ProxyTransportFailureReason =
        when (code) {
            -4 -> ProxyTransportFailureReason.upstreamTimeout
            -7 -> ProxyTransportFailureReason.clientAborted
            -6 -> ProxyTransportFailureReason.networkUnreachable
            -2 -> ProxyTransportFailureReason.localServiceUnavailable
            -1 -> ProxyTransportFailureReason.protocolError
            else -> ProxyTransportFailureReason.upstreamConnectFailed
        }

    private fun gvisorWriteFailure(code: Int): IOException =
        when (code) {
            -4 -> IOException("gVisor TCP write failed: write timeout.")
            -5 -> IOException("gVisor TCP write failed: connection reset.")
            -2 -> IOException("gVisor TCP write failed: session closed locally.")
            else -> IOException("gVisor TCP write failed: internal gVisor error code=$code.")
        }

    private fun logGvisorClose(category: GvisorTcpFailureCategory, direction: String) {
        logger(
            Log.DEBUG,
            "proxy gvisor tcp close sid=${descriptor.sessionId} native=${nativeSessionId.get()} category=$category " +
                "direction=$direction target=${descriptor.request.host}:${descriptor.request.port} ageMs=${System.currentTimeMillis() - descriptor.openedAtMs}",
        )
    }

    private fun logGvisorFailure(category: GvisorTcpFailureCategory, direction: String, error: IOException) {
        val level =
            when (category) {
                GvisorTcpFailureCategory.connectionReset,
                GvisorTcpFailureCategory.sessionClosedLocally,
                -> Log.DEBUG
                else -> Log.WARN
            }
        logger(
            level,
            "proxy gvisor tcp close sid=${descriptor.sessionId} native=${nativeSessionId.get()} category=$category " +
                "direction=$direction target=${descriptor.request.host}:${descriptor.request.port} " +
                "ageMs=${System.currentTimeMillis() - descriptor.openedAtMs} error=${error.message ?: error.javaClass.simpleName}",
        )
    }

    private companion object {
        private const val RELAY_BUFFER_BYTES = 8192
        private const val READ_TIMEOUT_MS = 1000
        private const val WRITE_TIMEOUT_MS = 30000
    }
}

private class DirectSocketProxyUdpAssociation(
    override val descriptor: ProxySessionDescriptor,
    private val resolver: (String) -> List<InetAddress>,
    private val socket: DatagramSocket,
    private val logger: (Int, String) -> Unit,
    private val allowLoopbackTargets: Boolean = false,
) : ProxyUdpAssociation {
    private val closed = AtomicBoolean(false)
    private val remotes = ConcurrentHashMap.newKeySet<InetSocketAddress>()

    override fun send(datagram: ProxyUdpDatagram) {
        if (closed.get()) throw IOException("UDP association is already closed.")
        val remoteAddress = resolveTarget(datagram.host)
        val remote = InetSocketAddress(remoteAddress, datagram.port)
        val addedRemote = remotes.add(remote)
        val packet = DatagramPacket(datagram.payload, datagram.payload.size, remoteAddress, datagram.port)
        logger(
            Log.DEBUG,
            "proxy direct udp out sid=${descriptor.sessionId} target=${datagram.host}:${datagram.port} ip=${remoteAddress.hostAddress} bytes=${datagram.payload.size}",
        )
        try {
            socket.send(packet)
        } catch (e: IOException) {
            if (addedRemote) remotes.remove(remote)
            throw e
        }
    }

    override fun receive(timeoutMs: Long): ProxyUdpDatagram? {
        if (closed.get()) return null
        val deadlineNs = System.nanoTime() + timeoutMs.coerceAtLeast(1L) * NANOS_PER_MILLI
        val buffer = ByteArray(MAX_UDP_PACKET_BYTES)
        while (!closed.get()) {
            val remainingMs = ((deadlineNs - System.nanoTime()) / NANOS_PER_MILLI).coerceAtLeast(1L)
            socket.soTimeout = remainingMs.coerceIn(1L, Int.MAX_VALUE.toLong()).toInt()
            val packet = DatagramPacket(buffer, buffer.size)
            try {
                socket.receive(packet)
                val remote = InetSocketAddress(packet.address, packet.port)
                if (!remotes.contains(remote)) {
                    logger(
                        Log.DEBUG,
                        "proxy direct udp drop sid=${descriptor.sessionId} reason=source-mismatch source=${packet.address.hostAddress}:${packet.port}",
                    )
                    if (System.nanoTime() >= deadlineNs) return null
                    continue
                }
                return ProxyUdpDatagram(
                    host = packet.address.hostAddress ?: packet.address.hostName,
                    port = packet.port,
                    payload = packet.data.copyOfRange(packet.offset, packet.offset + packet.length),
                )
            } catch (_: java.net.SocketTimeoutException) {
                return null
            }
        }
        return null
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        socket.close()
    }

    private fun resolveTarget(host: String): InetAddress {
        host.toIpAddressOrNull()?.let { literal ->
            return validateProxyTargetAddress(literal, allowLoopbackTargets = allowLoopbackTargets)
        }
        val candidates = resolver(host)
        val resolved =
            candidates.firstOrNull { it is Inet4Address }
                ?: candidates.firstOrNull { it is Inet6Address }
                ?: throw ProxyTransportException(
                    ProxyTransportFailureReason.networkUnreachable,
                    "No IP address resolved for $host.",
                )
        logger(
            Log.DEBUG,
            "proxy direct udp resolve sid=${descriptor.sessionId} host=$host ip=${resolved.hostAddress}",
        )
        return validateProxyTargetAddress(resolved, allowLoopbackTargets = allowLoopbackTargets)
    }

    private companion object {
        private const val MAX_UDP_PACKET_BYTES = 65535
        private const val NANOS_PER_MILLI = 1_000_000L
    }
}

private class DirectSocketProxyTransportSession(
    override val descriptor: ProxySessionDescriptor,
    private val resolver: (String) -> List<InetAddress>,
    private val socketFactory: () -> Socket,
    private val threadFactory: (String, Runnable) -> Thread,
    private val logger: (Int, String) -> Unit,
    private val allowLoopbackTargets: Boolean = false,
    private val allowIpv4: Boolean = true,
    private val allowIpv6: Boolean = true,
) : ProxyTransportSession {
    private val connected = AtomicBoolean(false)
    private val closed = AtomicBoolean(false)
    private val tearingDown = AtomicBoolean(false)
    private val activeSocket = AtomicReference<Socket?>(null)

    override fun awaitConnected(timeoutMs: Long) {
        if (closed.get()) {
            throw IOException("Proxy transport session is already closed.")
        }
        if (connected.get()) return
        val candidates = resolveTargets()
        val totalTimeoutMs = timeoutMs.coerceIn(1L, Int.MAX_VALUE.toLong())
        val deadlineMs = System.currentTimeMillis() + totalTimeoutMs
        var lastFailure: ProxyTransportException? = null

        for ((index, remoteAddress) in candidates.withIndex()) {
            if (closed.get()) {
                throw ProxyTransportException(
                    ProxyTransportFailureReason.clientAborted,
                    "TCP connect canceled because the client closed before establishment.",
                )
            }
            val remainingMs = (deadlineMs - System.currentTimeMillis()).coerceAtLeast(1L)
            val remainingCount = candidates.size - index
            val attemptTimeout =
                if (remainingCount > 1) {
                    (remainingMs / remainingCount).coerceAtLeast(1L).toInt()
                } else {
                    remainingMs.coerceIn(1L, Int.MAX_VALUE.toLong()).toInt()
                }
            val socket = socketFactory()
            activeSocket.set(socket)
            if (closed.get()) {
                closeQuietly(socket)
                throw ProxyTransportException(
                    ProxyTransportFailureReason.clientAborted,
                    "TCP connect canceled because the client closed before establishment.",
                )
            }
            logger(
                Log.DEBUG,
                "proxy direct connect sid=${descriptor.sessionId} cand=${index + 1}/${candidates.size} target=${descriptor.request.host}:${descriptor.request.port} ip=${remoteAddress.hostAddress} timeoutMs=$attemptTimeout",
            )
            try {
                socket.connect(InetSocketAddress(remoteAddress, descriptor.request.port), attemptTimeout)
                socket.tcpNoDelay = true
                if (closed.get()) {
                    closeQuietly(socket)
                    throw ProxyTransportException(
                        ProxyTransportFailureReason.clientAborted,
                        "TCP connect canceled because the client closed before establishment.",
                    )
                }
                connected.set(true)
                return
            } catch (e: SocketTimeoutException) {
                closeQuietly(socket)
                activeSocket.compareAndSet(socket, null)
                lastFailure =
                    ProxyTransportException(
                        ProxyTransportFailureReason.upstreamTimeout,
                        e.message ?: "TCP connect timed out.",
                        e,
                    )
            } catch (e: IOException) {
                closeQuietly(socket)
                activeSocket.compareAndSet(socket, null)
                lastFailure =
                    ProxyTransportException(
                        ProxyTransportFailureReason.upstreamConnectFailed,
                        e.message ?: "TCP connect failed.",
                        e,
                    )
            }
            if (System.currentTimeMillis() >= deadlineMs) break
        }
        throw lastFailure ?: ProxyTransportException(
            ProxyTransportFailureReason.networkUnreachable,
            "No compatible IP address available for ${descriptor.request.host}.",
        )
    }

    override fun readRemoteBytes(maxLen: Int, timeoutMs: Int): ByteArray? {
        val socket = activeSocket.get()
        if (!connected.get() || socket == null) {
            throw IOException("TCP session is not connected.")
        }
        if (tearingDown.get()) return ByteArray(0)
        val previousTimeout = socket.soTimeout
        try {
            socket.soTimeout = timeoutMs.coerceAtLeast(1)
            val buffer = ByteArray(maxLen.coerceAtLeast(1))
            val read = socket.getInputStream().read(buffer)
            if (read < 0) {
                tearingDown.set(true)
                return ByteArray(0)
            }
            return if (read == buffer.size) buffer else buffer.copyOf(read)
        } catch (_: SocketTimeoutException) {
            return null
        } finally {
            runCatching { socket.soTimeout = previousTimeout }
        }
    }

    override fun writeClientBytes(bytes: ByteArray, timeoutMs: Int): Int {
        val socket = activeSocket.get()
        if (!connected.get() || socket == null) {
            throw IOException("TCP session is not connected.")
        }
        if (bytes.isEmpty()) return 0
        val out = socket.getOutputStream()
        out.write(bytes)
        out.flush()
        return bytes.size
    }

    override fun pumpBidirectional(client: ProxyClientConnection) {
        val socket = activeSocket.get()
        if (!connected.get() || socket == null) {
            throw IOException("TCP session is not connected.")
        }
        val failure = AtomicReference<IOException?>(null)
        val clientInputEnded = AtomicBoolean(false)
        val remoteInputEnded = AtomicBoolean(false)
        val remoteToClient =
            threadFactory(
                "proxy-direct-remote-${descriptor.sessionId}",
                Runnable {
                    relay(
                        input = socket.getInputStream(),
                        output = client.output,
                        failure = failure,
                        inputEnded = remoteInputEnded,
                        onInputClosed = { shutdownSocketOutput(client.socket) },
                        clientSocket = client.socket,
                    )
                },
            )
        remoteToClient.start()
        relay(
            input = client.input,
            output = socket.getOutputStream(),
            failure = failure,
            inputEnded = clientInputEnded,
            onInputClosed = { shutdownSocketOutput(socket) },
            clientSocket = client.socket,
        )
        try {
            remoteToClient.join()
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            throw IOException("Interrupted while relaying proxy traffic.")
        }
        failure.get()?.let { throw it }
        if (clientInputEnded.get() && remoteInputEnded.get()) {
            tearDown(client.socket)
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        tearingDown.set(true)
        activeSocket.getAndSet(null)?.let(::closeQuietly)
    }

    private fun resolveTargets(): List<InetAddress> {
        val hint = descriptor.request.familyHint
        val effectiveV4 = allowIpv4 && hint != ProxyIpFamily.IPV6
        val effectiveV6 = allowIpv6 && hint != ProxyIpFamily.IPV4
        descriptor.request.host.toIpAddressOrNull()?.let { literal ->
            if ((literal is Inet4Address && !effectiveV4) || (literal is Inet6Address && !effectiveV6)) {
                throw ProxyTransportException(
                    ProxyTransportFailureReason.networkUnreachable,
                    "Address family for ${descriptor.request.host} is unavailable in active tunnel.",
                )
            }
            return listOf(validateProxyTargetAddress(literal, allowLoopbackTargets = allowLoopbackTargets))
        }
        val candidates = resolver(descriptor.request.host)
        val ordered =
            filterAndOrderProxyTargets(
                candidates = candidates,
                host = descriptor.request.host,
                allowIpv4 = effectiveV4,
                allowIpv6 = effectiveV6,
                allowLoopbackTargets = allowLoopbackTargets,
            )
        logger(
            Log.DEBUG,
            "proxy direct resolve sid=${descriptor.sessionId} host=${descriptor.request.host} count=${ordered.size} first=${ordered.first().hostAddress}",
        )
        return ordered
    }

    private fun relay(
        input: InputStream,
        output: OutputStream,
        failure: AtomicReference<IOException?>,
        inputEnded: AtomicBoolean,
        onInputClosed: () -> Unit,
        clientSocket: Socket,
    ) {
        val buffer = ByteArray(RELAY_BUFFER_BYTES)
        try {
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                if (read == 0) continue
                output.write(buffer, 0, read)
                output.flush()
            }
            inputEnded.set(true)
            onInputClosed()
        } catch (e: IOException) {
            if (!tearingDown.get()) {
                failure.compareAndSet(null, e)
            }
        } finally {
            if (failure.get() != null) {
                tearDown(clientSocket)
            }
        }
    }

    private fun shutdownSocketOutput(socket: Socket) {
        try {
            socket.shutdownOutput()
        } catch (_: IOException) {
        }
    }

    private fun tearDown(clientSocket: Socket) {
        if (!tearingDown.compareAndSet(false, true)) return
        closeQuietly(clientSocket)
        activeSocket.getAndSet(null)?.let(::closeQuietly)
    }

    private companion object {
        private const val RELAY_BUFFER_BYTES = 8192

        private fun closeQuietly(socket: Socket) {
            try {
                socket.close()
            } catch (_: IOException) {
            }
        }
    }
}

private fun filterAndOrderProxyTargets(
    candidates: List<InetAddress>,
    host: String,
    allowIpv4: Boolean,
    allowIpv6: Boolean,
    allowLoopbackTargets: Boolean,
): List<InetAddress> {
    val v4 = if (allowIpv4) candidates.filterIsInstance<Inet4Address>() else emptyList()
    val v6 = if (allowIpv6) candidates.filterIsInstance<Inet6Address>() else emptyList()
    val ordered = (v4 + v6).distinctBy { it.address.contentHashCode() to it.address.size }
    if (ordered.isEmpty()) {
        throw ProxyTransportException(
            ProxyTransportFailureReason.networkUnreachable,
            "No compatible IP address available for $host.",
        )
    }
    return ordered.map { validateProxyTargetAddress(it, allowLoopbackTargets = allowLoopbackTargets) }
}

private fun validateProxyTargetAddress(
    address: InetAddress,
    allowLoopbackTargets: Boolean,
): InetAddress {
    if ((!allowLoopbackTargets && address.isLoopbackAddress) ||
        address.isAnyLocalAddress ||
        address.isLinkLocalAddress ||
        address.isMulticastAddress
    ) {
        throw ProxyTransportException(
            ProxyTransportFailureReason.networkUnreachable,
            "Connections to local or unspecified addresses are not allowed.",
        )
    }
    if (address is Inet6Address) {
        val bytes = address.address
        // Check IPv4-mapped IPv6 (::ffff:0:0/96) embedded IPv4 target.
        val isIpv4Mapped =
            bytes.size == 16 &&
                (0..9).all { bytes[it] == 0.toByte() } &&
                bytes[10] == 0xff.toByte() &&
                bytes[11] == 0xff.toByte()
        if (isIpv4Mapped) {
            val embedded = InetAddress.getByAddress(bytes.copyOfRange(12, 16))
            validateProxyTargetAddress(embedded, allowLoopbackTargets = allowLoopbackTargets)
        }
    }
    return address
}

/** Opens a [Socket] backed by [GvisorTcpBackend] for tunneled TCP/DoT/DoH DNS queries in Proxy-Only mode. */
internal fun openGvisorTunneledSocket(
    server: ResolvedDnsServerConfig,
    backend: GvisorTcpBackend,
    openIdCounter: AtomicInteger,
    allowIpv4: Boolean,
    allowIpv6: Boolean,
    connectTimeoutMs: Int = 5_000,
    readTimeoutMs: Int = 5_000,
): Socket {
    val candidates =
        server.ipCandidates.mapNotNull { raw ->
            val addr = raw.toIpAddressOrNull() ?: return@mapNotNull null
            val isV6 = addr is Inet6Address
            if ((isV6 && !allowIpv6) || (!isV6 && !allowIpv4)) return@mapNotNull null
            addr
        }
    if (candidates.isEmpty()) {
        throw IOException("No compatible DNS server IP available for ${server.host}.")
    }
    val deadlineMs = System.currentTimeMillis() + connectTimeoutMs.toLong().coerceAtLeast(1L)
    var lastError: IOException? = null
    for ((index, addr) in candidates.withIndex()) {
        val remainingMs = (deadlineMs - System.currentTimeMillis()).coerceAtLeast(1L)
        val remainingCount = candidates.size - index
        val attemptTimeout =
            if (remainingCount > 1) {
                (remainingMs / remainingCount).coerceAtLeast(1L).toInt()
            } else {
                remainingMs.coerceIn(1L, Int.MAX_VALUE.toLong()).toInt()
            }
        val openId = openIdCounter.getAndIncrement()
        val af = if (addr is Inet6Address) 6 else 4
        val sessionId = backend.open(openId, af, addr.address, server.port, attemptTimeout)
        if (sessionId > 0) {
            return GvisorTcpSocket(
                backend = backend,
                initialSessionId = sessionId,
                remoteAddress = addr,
                remotePort = server.port,
                initialSoTimeoutMs = readTimeoutMs,
            )
        }
        lastError = IOException("gVisor DNS TCP connect failed code=$sessionId for ${server.host}:${server.port}")
        if (System.currentTimeMillis() >= deadlineMs) break
    }
    throw lastError ?: IOException("gVisor DNS TCP connect failed for ${server.host}:${server.port}")
}

internal class GvisorTcpSocket(
    private val backend: GvisorTcpBackend,
    initialSessionId: Int,
    private val remoteAddress: InetAddress,
    private val remotePort: Int,
    initialSoTimeoutMs: Int = 5_000,
) : Socket() {
    private val sessionId = AtomicInteger(initialSessionId)
    private val closed = AtomicBoolean(false)
    @Volatile
    private var soTimeoutMs: Int = initialSoTimeoutMs.coerceAtLeast(0)
    private val inputStreamImpl = GvisorInputStream()
    private val outputStreamImpl = GvisorOutputStream()

    override fun getInetAddress(): InetAddress = remoteAddress

    override fun getPort(): Int = remotePort

    override fun getRemoteSocketAddress(): SocketAddress = InetSocketAddress(remoteAddress, remotePort)

    override fun getLocalAddress(): InetAddress = InetAddress.getLoopbackAddress()

    override fun getLocalPort(): Int = 0

    override fun isConnected(): Boolean = !closed.get()

    override fun isBound(): Boolean = true

    override fun isClosed(): Boolean = closed.get()

    override fun isInputShutdown(): Boolean = closed.get()

    override fun isOutputShutdown(): Boolean = closed.get()

    override fun setSoTimeout(timeout: Int) {
        soTimeoutMs = timeout.coerceAtLeast(0)
    }

    override fun getSoTimeout(): Int = soTimeoutMs

    override fun setTcpNoDelay(on: Boolean) {}

    override fun getTcpNoDelay(): Boolean = true

    override fun setKeepAlive(on: Boolean) {}

    override fun shutdownInput() {}

    override fun shutdownOutput() {}

    override fun getInputStream(): InputStream {
        if (closed.get()) throw IOException("Socket is closed")
        return inputStreamImpl
    }

    override fun getOutputStream(): OutputStream {
        if (closed.get()) throw IOException("Socket is closed")
        return outputStreamImpl
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        val id = sessionId.getAndSet(0)
        if (id > 0) {
            backend.close(id)
        }
    }

    private inner class GvisorInputStream : InputStream() {
        private var pending: ByteArray = ByteArray(0)
        private var pendingOffset: Int = 0

        @Synchronized
        override fun read(): Int {
            val single = ByteArray(1)
            val n = read(single, 0, 1)
            return if (n < 0) -1 else (single[0].toInt() and 0xff)
        }

        @Synchronized
        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (off < 0 || len < 0 || off + len > b.size) throw IndexOutOfBoundsException()
            if (len == 0) return 0
            if (closed.get()) throw IOException("Socket is closed")
            if (pendingOffset < pending.size) {
                val copyLen = minOf(len, pending.size - pendingOffset)
                pending.copyInto(b, destinationOffset = off, startIndex = pendingOffset, endIndex = pendingOffset + copyLen)
                pendingOffset += copyLen
                return copyLen
            }
            val startMs = System.currentTimeMillis()
            while (!closed.get()) {
                val id = sessionId.get()
                if (id <= 0) throw IOException("Socket is closed")
                val timeout = soTimeoutMs
                val sliceMs =
                    if (timeout > 0) {
                        val elapsed = System.currentTimeMillis() - startMs
                        val remaining = timeout - elapsed
                        if (remaining <= 0L) {
                            throw SocketTimeoutException("gVisor DNS socket read timed out after ${timeout}ms")
                        }
                        remaining.coerceAtMost(READ_SLICE_MS).toInt()
                    } else {
                        READ_SLICE_MS.toInt()
                    }
                val chunk = backend.read(id, maxOf(len, DEFAULT_READ_BYTES), sliceMs)
                if (chunk == null) {
                    if (timeout > 0 && System.currentTimeMillis() - startMs >= timeout) {
                        throw SocketTimeoutException("gVisor DNS socket read timed out after ${timeout}ms")
                    }
                    continue
                }
                if (chunk.isEmpty()) return -1
                val copyLen = minOf(len, chunk.size)
                chunk.copyInto(b, destinationOffset = off, startIndex = 0, endIndex = copyLen)
                pending = chunk
                pendingOffset = copyLen
                return copyLen
            }
            throw IOException("Socket is closed")
        }
    }

    private inner class GvisorOutputStream : OutputStream() {
        @Synchronized
        override fun write(b: Int) {
            write(byteArrayOf(b.toByte()), 0, 1)
        }

        @Synchronized
        override fun write(b: ByteArray, off: Int, len: Int) {
            if (off < 0 || len < 0 || off + len > b.size) throw IndexOutOfBoundsException()
            if (len == 0) return
            if (closed.get()) throw IOException("Socket is closed")
            var pos = off
            val end = off + len
            while (pos < end) {
                val id = sessionId.get()
                if (id <= 0 || closed.get()) throw IOException("Socket is closed")
                val slice = b.copyOfRange(pos, end)
                val written = backend.write(id, slice, WRITE_TIMEOUT_MS)
                if (written <= 0) {
                    throw IOException("gVisor DNS socket write failed code=$written")
                }
                pos += written
            }
        }
    }

    private companion object {
        private const val READ_SLICE_MS = 250L
        private const val DEFAULT_READ_BYTES = 8_192
        private const val WRITE_TIMEOUT_MS = 5_000
    }
}
