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
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

enum class ProxyTransportFailureReason {
    localServiceUnavailable,
    upstreamConnectFailed,
    upstreamTimeout,
    dnsFailed,
    networkUnreachable,
    targetBlocked,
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

enum class ProxyTargetPolicy {
    DEFAULT,
    NO_RESTRICTED,
    PUBLIC_ONLY,
}

data class ProxyConnectRequest(
    val host: String,
    val port: Int,
    val protocol: String,
    val familyHint: ProxyIpFamily = ProxyIpFamily.AUTO,
    val targetPolicy: ProxyTargetPolicy = ProxyTargetPolicy.DEFAULT,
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
    val clientEofAlreadySeen: Boolean = false,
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
     * Opens a native gVisor TCP session scoped to [expectedGen].
     *
     * [openId] is the Android-side descriptor ID used for cancellation and diagnostics until
     * gVisor returns a positive generation-tagged 64-bit session handle.
     */
    fun open(expectedGen: Long, openId: Long, af: Int, remoteIp: ByteArray, port: Int, timeoutMs: Int): Long

    fun cancelOpen(expectedGen: Long, openId: Long): Int = -2

    fun read(sessionId: Long, maxLen: Int, timeoutMs: Int): ByteArray?

    fun write(sessionId: Long, bytes: ByteArray, offset: Int, length: Int, timeoutMs: Int): Int

    fun closeWrite(sessionId: Long): Int = 0

    fun close(sessionId: Long)

    fun stats(): LongArray = LongArray(GVISOR_STATS_COUNT)

    fun openDiagnostics(openId: Long): String = ""
}

data class GvisorUdpRecvResult(
    val length: Int,
    val sourceIp: String,
    val sourcePort: Int,
)

interface GvisorUdpBackend {
    fun open(expectedGen: Long, ipFamily: Int): Long

    fun sendTo(
        handle: Long,
        dstIp: String,
        dstPort: Int,
        data: ByteArray,
        offset: Int,
        length: Int,
        timeoutMs: Int,
    ): Int

    fun recvFrom(handle: Long, outBuf: ByteArray, timeoutMs: Int): GvisorUdpRecvResult?

    fun close(handle: Long): Int
}

private const val GVISOR_STATS_COUNT = 20

/** Formats the positional native stats array; keep this order aligned with tf_gvisor_stats. */
fun formatGvisorStats(stats: LongArray): String {
    fun at(index: Int): Long = stats.getOrElse(index) { -1L }
    return "gvisorStats running=${at(0)} activeTcp=${at(1)} outboundQueued=${at(2)} openAttempts=${at(3)} " +
        "openOk=${at(4)} openFailed=${at(5)} outboundPackets=${at(6)} inboundPackets=${at(7)} " +
        "pendingOpens=${at(8)} openTimeouts=${at(9)} openImmediate=${at(10)} openResets=${at(11)} " +
        "openInternal=${at(12)} openCanceled=${at(13)} openSynOut=${at(14)} openSynAckIn=${at(15)} " +
        "openRstIn=${at(16)} outboundDrops=${at(17)} inboundDrops=${at(18)} activeUdp=${at(19)}"
}

object VpnBridgeGvisorTcpBackend : GvisorTcpBackend {
    override fun open(
        expectedGen: Long,
        openId: Long,
        af: Int,
        remoteIp: ByteArray,
        port: Int,
        timeoutMs: Int,
    ): Long = VpnBridge.nativeGvisorTcpOpenCancelable(expectedGen, openId, af, remoteIp, port, timeoutMs)

    override fun cancelOpen(expectedGen: Long, openId: Long): Int =
        VpnBridge.nativeGvisorTcpCancelOpen(expectedGen, openId)

    override fun read(sessionId: Long, maxLen: Int, timeoutMs: Int): ByteArray? =
        VpnBridge.nativeGvisorTcpRead(sessionId, maxLen, timeoutMs)

    override fun write(sessionId: Long, bytes: ByteArray, offset: Int, length: Int, timeoutMs: Int): Int =
        VpnBridge.nativeGvisorTcpWrite(sessionId, bytes, offset, length, timeoutMs)

    override fun closeWrite(sessionId: Long): Int =
        VpnBridge.nativeGvisorTcpCloseWrite(sessionId)

    override fun close(sessionId: Long) {
        VpnBridge.nativeGvisorTcpClose(sessionId)
    }

    override fun stats(): LongArray = VpnBridge.nativeGvisorStats()

    override fun openDiagnostics(openId: Long): String = VpnBridge.nativeGvisorOpenDiagnostics(openId)
}

object VpnBridgeGvisorUdpBackend : GvisorUdpBackend {
    override fun open(expectedGen: Long, ipFamily: Int): Long =
        VpnBridge.nativeGvisorUdpOpen(expectedGen, ipFamily)

    override fun sendTo(
        handle: Long,
        dstIp: String,
        dstPort: Int,
        data: ByteArray,
        offset: Int,
        length: Int,
        timeoutMs: Int,
    ): Int = VpnBridge.nativeGvisorUdpSendTo(handle, dstIp, dstPort, data, offset, length, timeoutMs)

    override fun recvFrom(handle: Long, outBuf: ByteArray, timeoutMs: Int): GvisorUdpRecvResult? {
        val srcIp = arrayOfNulls<String>(1)
        val srcPort = IntArray(1)
        val rc = VpnBridge.nativeGvisorUdpRecvFrom(handle, outBuf, srcIp, srcPort, timeoutMs)
        if (rc == -4) return null
        if (rc == -2) throw IOException("gVisor UDP recv failed: session closed locally.")
        if (rc < 0) throw IOException("gVisor UDP recv failed code=$rc.")
        return GvisorUdpRecvResult(length = rc, sourceIp = srcIp[0].orEmpty(), sourcePort = srcPort[0])
    }

    override fun close(handle: Long): Int = VpnBridge.nativeGvisorUdpClose(handle)
}

/**
 * Proxy transport backed by the native gVisor TCP/UDP bridge.
 *
 * Hostname resolution uses [tunneledCandidatesResolver] / [tunneledResolver] so proxy-only mode
 * does not leak DNS to Android.
 */
class GvisorProxyTransport(
    private val resolver: (String) -> List<InetAddress> = { host -> InetAddress.getAllByName(host).toList() },
    private val tunneledResolver: ((String) -> String)? = null,
    private val tunneledCandidatesResolver: ((String, ProxyIpFamily) -> List<InetAddress>)? = null,
    private val requireTunneledDns: Boolean = false,
    private val backend: GvisorTcpBackend = VpnBridgeGvisorTcpBackend,
    private val udpBackend: GvisorUdpBackend = VpnBridgeGvisorUdpBackend,
    private val stackGeneration: Long = 1L,
    private val threadFactory: (String, Runnable) -> Thread = { name, task -> Thread(task, name) },
    private val logger: (Int, String) -> Unit = { _, _ -> },
    private val allowIpv4: Boolean = true,
    private val allowIpv6: Boolean = true,
    private val nextSessionId: AtomicInteger = AtomicInteger(1),
    private val onActivity: () -> Unit = {},
) : ProxyTransport {

    override fun openTcpSession(request: ProxyConnectRequest): ProxyTransportSession =
        GvisorProxyTransportSession(
            descriptor = ProxySessionDescriptor(nextSessionId.getAndIncrement(), request, System.currentTimeMillis()),
            stackGeneration = stackGeneration,
            resolver = resolver,
            tunneledResolver = tunneledResolver,
            tunneledCandidatesResolver = tunneledCandidatesResolver,
            requireTunneledDns = requireTunneledDns,
            backend = backend,
            threadFactory = threadFactory,
            logger = logger,
            allowIpv4 = allowIpv4,
            allowIpv6 = allowIpv6,
            nextSessionId = nextSessionId,
            onActivity = onActivity,
        )

    override fun openUdpAssociation(request: ProxyConnectRequest): ProxyUdpAssociation =
        GvisorProxyUdpAssociation(
            descriptor = ProxySessionDescriptor(nextSessionId.getAndIncrement(), request, System.currentTimeMillis()),
            stackGeneration = stackGeneration,
            resolver = resolver,
            tunneledResolver = tunneledResolver,
            tunneledCandidatesResolver = tunneledCandidatesResolver,
            requireTunneledDns = requireTunneledDns,
            udpBackend = udpBackend,
            logger = logger,
            allowIpv4 = allowIpv4,
            allowIpv6 = allowIpv6,
            onActivity = onActivity,
        )
}

private class GvisorProxyTransportSession(
    override val descriptor: ProxySessionDescriptor,
    private val stackGeneration: Long,
    private val resolver: (String) -> List<InetAddress>,
    private val tunneledResolver: ((String) -> String)?,
    private val tunneledCandidatesResolver: ((String, ProxyIpFamily) -> List<InetAddress>)?,
    private val requireTunneledDns: Boolean,
    private val backend: GvisorTcpBackend,
    private val threadFactory: (String, Runnable) -> Thread,
    private val logger: (Int, String) -> Unit,
    private val allowIpv4: Boolean,
    private val allowIpv6: Boolean,
    private val nextSessionId: AtomicInteger,
    private val onActivity: () -> Unit,
) : ProxyTransportSession {
    private val connected = AtomicBoolean(false)
    private val tearingDown = AtomicBoolean(false)
    private val openStateLock = Any()
    private var closedFlag = false
    private var openInFlight = false
    private var activeOpenId: Long = descriptor.sessionId.toLong()
    private val nativeSessionId = AtomicLong(0L)

    override fun awaitConnected(timeoutMs: Long) {
        synchronized(openStateLock) {
            if (closedFlag) throw IOException("Proxy transport session is already closed.")
        }
        if (connected.get()) return
        val resolveStartMs = System.currentTimeMillis()
        val candidates = resolveTargets()
        val resolveElapsedMs = System.currentTimeMillis() - resolveStartMs
        val totalTimeoutMs = timeoutMs.coerceIn(1L, Int.MAX_VALUE.toLong())
        val deadlineMs = System.currentTimeMillis() + totalTimeoutMs
        var lastFailure: ProxyTransportException? = null

        for ((index, remoteAddress) in candidates.withIndex()) {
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
            val attemptOpenId =
                synchronized(openStateLock) {
                    if (closedFlag) {
                        throw ProxyTransportException(
                            ProxyTransportFailureReason.clientAborted,
                            "gVisor TCP connect canceled because the client closed before establishment.",
                        )
                    }
                    val allocated = if (index == 0) descriptor.sessionId.toLong() else nextSessionId.getAndIncrement().toLong()
                    activeOpenId = allocated
                    openInFlight = true
                    allocated
                }
            logger(
                Log.DEBUG,
                "proxy gvisor connect sid=${descriptor.sessionId} gen=$stackGeneration openId=$attemptOpenId cand=${index + 1}/${candidates.size} target=${descriptor.request.host}:${descriptor.request.port} " +
                    "ip=${remoteAddress.hostAddress} timeoutMs=$attemptTimeout resolveMs=$resolveElapsedMs thread=${Thread.currentThread().name} " +
                    formatGvisorStats(backend.stats()),
            )
            val openStartMs = System.currentTimeMillis()
            val id = backend.open(stackGeneration, attemptOpenId, af, ipBytes, descriptor.request.port, attemptTimeout)
            val openElapsedMs = System.currentTimeMillis() - openStartMs
            val mustCloseReturned =
                synchronized(openStateLock) {
                    openInFlight = false
                    if (id > 0L) {
                        if (closedFlag) {
                            true
                        } else {
                            nativeSessionId.set(id)
                            connected.set(true)
                            false
                        }
                    } else {
                        false
                    }
                }
            if (id > 0L) {
                if (mustCloseReturned) {
                    backend.close(id)
                    throw ProxyTransportException(
                        ProxyTransportFailureReason.clientAborted,
                        "gVisor TCP connect canceled because the client closed before establishment.",
                    )
                }
                onActivity()
                val diagnostics = backend.openDiagnostics(attemptOpenId).takeIf { it.isNotBlank() }?.let { " $it" }.orEmpty()
                logger(
                    Log.DEBUG,
                    "proxy gvisor connect ok sid=${descriptor.sessionId} native=$id target=${descriptor.request.host}:${descriptor.request.port} " +
                        "ip=${remoteAddress.hostAddress} openMs=$openElapsedMs$diagnostics " + formatGvisorStats(backend.stats()),
                )
                return
            }
            val reason = failureReasonForOpenCode(id)
            val diagnostics = backend.openDiagnostics(attemptOpenId).takeIf { it.isNotBlank() }?.let { " $it" }.orEmpty()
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
        val remoteToClient =
            threadFactory(
                "proxy-gvisor-remote-${descriptor.sessionId}",
                Runnable {
                    try {
                        while (!tearingDown.get()) {
                            val id = nativeSessionId.get()
                            if (id <= 0L) break
                            val chunk = backend.read(id, RELAY_BUFFER_BYTES, READ_TIMEOUT_MS)
                            if (chunk == null) continue
                            if (chunk.isEmpty()) {
                                logGvisorClose(GvisorTcpFailureCategory.cleanEof, "remote->client")
                                shutdownSocketOutput(client.socket)
                                break
                            }
                            onActivity()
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
                            tearingDown.set(true)
                            close()
                        }
                    } finally {
                        if (tearingDown.get()) {
                            closeQuietly(client.socket)
                        }
                    }
                },
            )
        remoteToClient.start()
        val buffer = ByteArray(RELAY_BUFFER_BYTES)
        try {
            if (client.clientEofAlreadySeen) {
                val id = nativeSessionId.get()
                if (id > 0L) {
                    backend.closeWrite(id)
                }
            } else {
                while (!tearingDown.get()) {
                    val read = client.input.read(buffer)
                    if (read < 0) {
                        val id = nativeSessionId.get()
                        if (id > 0L) {
                            backend.closeWrite(id)
                        }
                        break
                    }
                    if (read == 0) continue
                    onActivity()
                    var offset = 0
                    while (offset < read) {
                        val id = nativeSessionId.get()
                        if (id <= 0L) throw IOException("gVisor TCP write failed: session closed locally.")
                        val written = backend.write(id, buffer, offset, read - offset, WRITE_TIMEOUT_MS)
                        if (written <= 0) throw gvisorWriteFailure(written)
                        offset += written
                    }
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
                tearingDown.set(true)
                close()
            }
        }
        try {
            remoteToClient.join()
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            throw IOException("Interrupted while relaying proxy traffic.")
        } finally {
            tearingDown.set(true)
            close()
        }
        failure.get()?.let { throw it }
    }

    override fun readRemoteBytes(maxLen: Int, timeoutMs: Int): ByteArray? {
        if (!connected.get()) throw IOException("TCP session is not connected.")
        if (tearingDown.get()) return ByteArray(0)
        val id = nativeSessionId.get()
        if (id <= 0L) return ByteArray(0)
        val chunk = backend.read(id, maxLen, timeoutMs)
        if (chunk == null) return null
        if (chunk.isEmpty()) {
            tearingDown.set(true)
        } else {
            onActivity()
        }
        return chunk
    }

    override fun writeClientBytes(bytes: ByteArray, timeoutMs: Int): Int {
        if (!connected.get()) throw IOException("TCP session is not connected.")
        if (bytes.isEmpty()) return 0
        var offset = 0
        while (offset < bytes.size) {
            val id = nativeSessionId.get()
            if (id <= 0L) throw IOException("gVisor TCP write failed: session closed locally.")
            val written = backend.write(id, bytes, offset, bytes.size - offset, timeoutMs)
            if (written <= 0) throw gvisorWriteFailure(written)
            offset += written
        }
        onActivity()
        return offset
    }

    override fun close() {
        val handleToClose: Long
        val shouldCancelOpen: Boolean
        val cancelOpenId: Long
        synchronized(openStateLock) {
            if (closedFlag) return
            closedFlag = true
            handleToClose = nativeSessionId.getAndSet(0L)
            shouldCancelOpen = handleToClose <= 0L && openInFlight
            cancelOpenId = activeOpenId
        }
        tearingDown.set(true)
        if (handleToClose > 0L) {
            backend.close(handleToClose)
        } else if (shouldCancelOpen) {
            backend.cancelOpen(stackGeneration, cancelOpenId)
        }
    }

    private fun resolveTargets(): List<InetAddress> =
        resolveProxyTargets(
            host = descriptor.request.host,
            familyHint = descriptor.request.familyHint,
            allowIpv4 = allowIpv4,
            allowIpv6 = allowIpv6,
            targetPolicy = descriptor.request.targetPolicy,
            resolver = resolver,
            tunneledResolver = tunneledResolver,
            tunneledCandidatesResolver = tunneledCandidatesResolver,
            requireTunneledDns = requireTunneledDns,
            logger = logger,
            sessionId = descriptor.sessionId,
        )

    private fun shutdownSocketOutput(socket: Socket) {
        try {
            socket.shutdownOutput()
        } catch (_: IOException) {
        }
    }

    private fun closeQuietly(socket: Socket) {
        try {
            socket.close()
        } catch (_: IOException) {
        }
    }

    private fun failureReasonForOpenCode(code: Long): ProxyTransportFailureReason =
        when (code) {
            -4L -> ProxyTransportFailureReason.upstreamTimeout
            -7L -> ProxyTransportFailureReason.clientAborted
            -6L -> ProxyTransportFailureReason.networkUnreachable
            -2L -> ProxyTransportFailureReason.localServiceUnavailable
            -1L -> ProxyTransportFailureReason.protocolError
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
        private const val RELAY_BUFFER_BYTES = 16_384
        private const val READ_TIMEOUT_MS = 1000
        private const val WRITE_TIMEOUT_MS = 30000
    }
}

private class GvisorProxyUdpAssociation(
    override val descriptor: ProxySessionDescriptor,
    private val stackGeneration: Long,
    private val resolver: (String) -> List<InetAddress>,
    private val tunneledResolver: ((String) -> String)?,
    private val tunneledCandidatesResolver: ((String, ProxyIpFamily) -> List<InetAddress>)?,
    private val requireTunneledDns: Boolean,
    private val udpBackend: GvisorUdpBackend,
    private val logger: (Int, String) -> Unit,
    private val allowIpv4: Boolean,
    private val allowIpv6: Boolean,
    private val onActivity: () -> Unit,
) : ProxyUdpAssociation {
    private val closed = AtomicBoolean(false)
    private val handleLock = Any()
    private var v4Handle: Long = 0L
    private var v6Handle: Long = 0L
    private val remotes = ConcurrentHashMap.newKeySet<InetSocketAddress>()
    private val recvOrder = AtomicInteger(0)

    override fun send(datagram: ProxyUdpDatagram) {
        if (closed.get()) throw IOException("UDP association is already closed.")
        val remoteAddress =
            resolveProxyTargets(
                host = datagram.host,
                familyHint = ProxyIpFamily.AUTO,
                allowIpv4 = allowIpv4,
                allowIpv6 = allowIpv6,
                targetPolicy = descriptor.request.targetPolicy,
                resolver = resolver,
                tunneledResolver = tunneledResolver,
                tunneledCandidatesResolver = tunneledCandidatesResolver,
                requireTunneledDns = requireTunneledDns,
                logger = logger,
                sessionId = descriptor.sessionId,
            ).first()
        val af = if (remoteAddress is Inet6Address) 6 else 4
        val handle = ensureHandle(af)
        val canonicalIp =
            (remoteAddress as? Inet6Address)?.address?.toRfc5952Ipv6Literal()
                ?: remoteAddress.hostAddress
                ?: throw IOException("UDP target IP missing.")
        val remote = InetSocketAddress(remoteAddress, datagram.port)
        val addedRemote = remotes.add(remote)
        val rc =
            udpBackend.sendTo(
                handle = handle,
                dstIp = canonicalIp,
                dstPort = datagram.port,
                data = datagram.payload,
                offset = 0,
                length = datagram.payload.size,
                timeoutMs = WRITE_TIMEOUT_MS,
            )
        if (rc < 0) {
            if (addedRemote) remotes.remove(remote)
            throw IOException("gVisor UDP send failed code=$rc.")
        }
        onActivity()
    }

    override fun receive(timeoutMs: Long): ProxyUdpDatagram? {
        if (closed.get()) return null
        val deadlineNs = System.nanoTime() + timeoutMs.coerceAtLeast(1L) * NANOS_PER_MILLI
        val buffer = ByteArray(MAX_UDP_PACKET_BYTES)
        while (!closed.get()) {
            val h4: Long
            val h6: Long
            synchronized(handleLock) {
                h4 = v4Handle
                h6 = v6Handle
            }
            val remainingMs = ((deadlineNs - System.nanoTime()) / NANOS_PER_MILLI).coerceAtLeast(1L)
            if (h4 <= 0L && h6 <= 0L) {
                try {
                    Thread.sleep(minOf(remainingMs, IDLE_WAIT_MS))
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return null
                }
                if (System.nanoTime() >= deadlineNs) return null
                continue
            }
            val handles =
                if (h4 > 0L && h6 > 0L) {
                    if ((recvOrder.getAndIncrement() and 1) == 0) longArrayOf(h4, h6) else longArrayOf(h6, h4)
                } else if (h4 > 0L) {
                    longArrayOf(h4)
                } else {
                    longArrayOf(h6)
                }
            val sliceMs =
                if (handles.size > 1) {
                    minOf(remainingMs, DUAL_FAMILY_POLL_MS).coerceIn(1L, Int.MAX_VALUE.toLong()).toInt()
                } else {
                    remainingMs.coerceIn(1L, Int.MAX_VALUE.toLong()).toInt()
                }
            for (handle in handles) {
                if (closed.get()) return null
                val recv = udpBackend.recvFrom(handle, buffer, sliceMs) ?: continue
                val srcAddr = recv.sourceIp.toIpAddressOrNull()
                if (srcAddr == null || !remotes.contains(InetSocketAddress(srcAddr, recv.sourcePort))) {
                    logger(
                        Log.DEBUG,
                        "proxy gvisor udp drop sid=${descriptor.sessionId} reason=source-mismatch source=${recv.sourceIp}:${recv.sourcePort}",
                    )
                    continue
                }
                onActivity()
                val canonicalHost =
                    (srcAddr as? Inet6Address)?.address?.toRfc5952Ipv6Literal()
                        ?: srcAddr.hostAddress
                        ?: recv.sourceIp
                return ProxyUdpDatagram(
                    host = canonicalHost,
                    port = recv.sourcePort,
                    payload = buffer.copyOf(recv.length),
                )
            }
            if (System.nanoTime() >= deadlineNs) return null
        }
        return null
    }

    private fun ensureHandle(af: Int): Long {
        synchronized(handleLock) {
            if (closed.get()) throw IOException("UDP association is already closed.")
            val existing = if (af == 6) v6Handle else v4Handle
            if (existing > 0L) return existing
            val opened = udpBackend.open(stackGeneration, af)
            if (opened <= 0L) {
                throw ProxyTransportException(
                    if (opened == -6L) ProxyTransportFailureReason.networkUnreachable else ProxyTransportFailureReason.localServiceUnavailable,
                    "gVisor UDP open failed code=$opened for af=$af.",
                )
            }
            if (af == 6) v6Handle = opened else v4Handle = opened
            return opened
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        val h4: Long
        val h6: Long
        synchronized(handleLock) {
            h4 = v4Handle
            h6 = v6Handle
            v4Handle = 0L
            v6Handle = 0L
        }
        if (h4 > 0L) runCatching { udpBackend.close(h4) }
        if (h6 > 0L) runCatching { udpBackend.close(h6) }
    }

    private companion object {
        private const val MAX_UDP_PACKET_BYTES = 4096
        private const val WRITE_TIMEOUT_MS = 5_000
        private const val IDLE_WAIT_MS = 50L
        private const val DUAL_FAMILY_POLL_MS = 50L
        private const val NANOS_PER_MILLI = 1_000_000L
    }
}

private fun resolveProxyTargets(
    host: String,
    familyHint: ProxyIpFamily,
    allowIpv4: Boolean,
    allowIpv6: Boolean,
    targetPolicy: ProxyTargetPolicy = ProxyTargetPolicy.DEFAULT,
    resolver: (String) -> List<InetAddress>,
    tunneledResolver: ((String) -> String)?,
    tunneledCandidatesResolver: ((String, ProxyIpFamily) -> List<InetAddress>)?,
    requireTunneledDns: Boolean,
    logger: (Int, String) -> Unit,
    sessionId: Int,
): List<InetAddress> {
    val effectiveV4 = allowIpv4 && familyHint != ProxyIpFamily.IPV6
    val effectiveV6 = allowIpv6 && familyHint != ProxyIpFamily.IPV4
    host.toIpAddressOrNull()?.let { literal ->
        if (targetPolicy != ProxyTargetPolicy.DEFAULT) {
            validateProxyTargetAddress(literal, allowLoopbackTargets = false, targetPolicy = targetPolicy)
        }
        if ((literal is Inet4Address && !effectiveV4) || (literal is Inet6Address && !effectiveV6)) {
            throw ProxyTransportException(
                ProxyTransportFailureReason.networkUnreachable,
                "Address family for $host is unavailable in active tunnel.",
            )
        }
        return listOf(validateProxyTargetAddress(literal, allowLoopbackTargets = false, targetPolicy = targetPolicy))
    }
    if (tunneledCandidatesResolver != null) {
        try {
            val raw = tunneledCandidatesResolver(host, familyHint)
            return filterAndOrderProxyTargets(
                candidates = raw,
                host = host,
                allowIpv4 = effectiveV4,
                allowIpv6 = effectiveV6,
                allowLoopbackTargets = false,
                targetPolicy = targetPolicy,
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
    if (tunneledResolver != null) {
        try {
            val resolvedIp = tunneledResolver(host)
            val addr = resolvedIp.toIpAddressOrNull() ?: InetAddress.getByName(resolvedIp)
            if (targetPolicy != ProxyTargetPolicy.DEFAULT) {
                validateProxyTargetAddress(addr, allowLoopbackTargets = false, targetPolicy = targetPolicy)
            }
            if ((addr is Inet4Address && !effectiveV4) || (addr is Inet6Address && !effectiveV6)) {
                throw ProxyTransportException(
                    ProxyTransportFailureReason.networkUnreachable,
                    "Address family for $host is unavailable in active tunnel.",
                )
            }
            logger(Log.DEBUG, "proxy gvisor resolve sid=$sessionId host=$host mode=tunneled ip=$resolvedIp")
            return listOf(validateProxyTargetAddress(addr, allowLoopbackTargets = false, targetPolicy = targetPolicy))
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
    val ordered =
        filterAndOrderProxyTargets(
            candidates = resolver(host),
            host = host,
            allowIpv4 = effectiveV4,
            allowIpv6 = effectiveV6,
            allowLoopbackTargets = false,
            targetPolicy = targetPolicy,
        )
    logger(Log.DEBUG, "proxy gvisor resolve sid=$sessionId host=$host count=${ordered.size} first=${ordered.first().hostAddress}")
    return ordered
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
        val targetPolicy = descriptor.request.targetPolicy
        host.toIpAddressOrNull()?.let { literal ->
            return validateProxyTargetAddress(
                literal,
                allowLoopbackTargets = allowLoopbackTargets,
                targetPolicy = targetPolicy,
            )
        }
        val candidates = resolver(host)
        if (targetPolicy != ProxyTargetPolicy.DEFAULT) {
            for (candidate in candidates) {
                validateProxyTargetAddress(
                    candidate,
                    allowLoopbackTargets = allowLoopbackTargets,
                    targetPolicy = targetPolicy,
                )
            }
        }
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
        return validateProxyTargetAddress(
            resolved,
            allowLoopbackTargets = allowLoopbackTargets,
            targetPolicy = targetPolicy,
        )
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
        if (client.clientEofAlreadySeen) {
            clientInputEnded.set(true)
            shutdownSocketOutput(socket)
        } else {
            relay(
                input = client.input,
                output = socket.getOutputStream(),
                failure = failure,
                inputEnded = clientInputEnded,
                onInputClosed = { shutdownSocketOutput(socket) },
                clientSocket = client.socket,
            )
        }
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
        val targetPolicy = descriptor.request.targetPolicy
        val effectiveV4 = allowIpv4 && hint != ProxyIpFamily.IPV6
        val effectiveV6 = allowIpv6 && hint != ProxyIpFamily.IPV4
        descriptor.request.host.toIpAddressOrNull()?.let { literal ->
            if (targetPolicy != ProxyTargetPolicy.DEFAULT) {
                validateProxyTargetAddress(
                    literal,
                    allowLoopbackTargets = allowLoopbackTargets,
                    targetPolicy = targetPolicy,
                )
            }
            if ((literal is Inet4Address && !effectiveV4) || (literal is Inet6Address && !effectiveV6)) {
                throw ProxyTransportException(
                    ProxyTransportFailureReason.networkUnreachable,
                    "Address family for ${descriptor.request.host} is unavailable in active tunnel.",
                )
            }
            return listOf(
                validateProxyTargetAddress(
                    literal,
                    allowLoopbackTargets = allowLoopbackTargets,
                    targetPolicy = targetPolicy,
                ),
            )
        }
        val candidates = resolver(descriptor.request.host)
        val ordered =
            filterAndOrderProxyTargets(
                candidates = candidates,
                host = descriptor.request.host,
                allowIpv4 = effectiveV4,
                allowIpv6 = effectiveV6,
                allowLoopbackTargets = allowLoopbackTargets,
                targetPolicy = targetPolicy,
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

private enum class ProxySsrfAddressClass {
    PUBLIC_UNICAST,
    LOOPBACK,
    PRIVATE_NETWORK,
    ALWAYS_BLOCKED,
}

private fun classifyProxySsrfIpv4Bytes(bytes: ByteArray, offset: Int): ProxySsrfAddressClass {
    if (offset < 0 || offset + 4 > bytes.size) return ProxySsrfAddressClass.ALWAYS_BLOCKED
    val a = bytes[offset].toInt() and 0xff
    val b = bytes[offset + 1].toInt() and 0xff
    val c = bytes[offset + 2].toInt() and 0xff
    if (a == 127) return ProxySsrfAddressClass.LOOPBACK
    if (a == 0 ||
        (a == 169 && b == 254) ||
        (a == 192 && b == 0 && c == 0) ||
        (a == 192 && b == 0 && c == 2) ||
        (a == 198 && b == 51 && c == 100) ||
        (a == 203 && b == 0 && c == 113) ||
        a >= 224
    ) {
        return ProxySsrfAddressClass.ALWAYS_BLOCKED
    }
    if (a == 10 ||
        (a == 100 && b in 64..127) ||
        (a == 172 && b in 16..31) ||
        (a == 192 && b == 168) ||
        (a == 198 && (b == 18 || b == 19))
    ) {
        return ProxySsrfAddressClass.PRIVATE_NETWORK
    }
    return ProxySsrfAddressClass.PUBLIC_UNICAST
}

private fun classifyProxySsrfAddress(address: InetAddress): ProxySsrfAddressClass {
    val bytes = address.address
    if (address is Inet4Address) {
        return classifyProxySsrfIpv4Bytes(bytes, 0)
    }
    if (address is Inet6Address) {
        if (bytes.size != 16) return ProxySsrfAddressClass.ALWAYS_BLOCKED
        val b0 = bytes[0].toInt() and 0xff
        val b1 = bytes[1].toInt() and 0xff
        val b2 = bytes[2].toInt() and 0xff
        val b3 = bytes[3].toInt() and 0xff
        val b4 = bytes[4].toInt() and 0xff
        val b5 = bytes[5].toInt() and 0xff
        val b8 = bytes[8].toInt() and 0xff
        val b9 = bytes[9].toInt() and 0xff
        val b10 = bytes[10].toInt() and 0xff
        val b11 = bytes[11].toInt() and 0xff
        val b15 = bytes[15].toInt() and 0xff

        // Unspecified :: and loopback ::1
        var top120Zero = true
        for (i in 0 until 15) {
            if (bytes[i] != 0.toByte()) {
                top120Zero = false
                break
            }
        }
        if (top120Zero) {
            if (b15 == 0) return ProxySsrfAddressClass.ALWAYS_BLOCKED
            if (b15 == 1) return ProxySsrfAddressClass.LOOPBACK
        }

        // Link-local fe80::/10 and deprecated site-local fec0::/10
        if (b0 == 0xfe && (b1 and 0x80) == 0x80) {
            return ProxySsrfAddressClass.ALWAYS_BLOCKED
        }
        // Multicast ff00::/8
        if (b0 == 0xff) return ProxySsrfAddressClass.ALWAYS_BLOCKED
        // Unique local fc00::/7
        if ((b0 and 0xfe) == 0xfc) return ProxySsrfAddressClass.PRIVATE_NETWORK

        // 1) IPv4-mapped ::ffff:0:0/96 and IPv4-compatible ::0.0.0.0/96
        var top80Zero = true
        for (i in 0 until 10) {
            if (bytes[i] != 0.toByte()) {
                top80Zero = false
                break
            }
        }
        if (top80Zero && ((b10 == 0xff && b11 == 0xff) || (b10 == 0 && b11 == 0))) {
            return classifyProxySsrfIpv4Bytes(bytes, 12)
        }

        // 2) IPv4-translated ::ffff:0:0:0/96 (RFC 2765)
        var top64Zero = true
        for (i in 0 until 8) {
            if (bytes[i] != 0.toByte()) {
                top64Zero = false
                break
            }
        }
        if (top64Zero && b8 == 0xff && b9 == 0xff && b10 == 0 && b11 == 0) {
            return classifyProxySsrfIpv4Bytes(bytes, 12)
        }

        // 3) Well-known NAT64 prefix 64:ff9b::/96 (RFC 6052) and local-use 64:ff9b:1::/48
        if (b0 == 0x00 && b1 == 0x64 && b2 == 0xff && b3 == 0x9b) {
            val wellKnownZero = (4 until 12).all { bytes[it] == 0.toByte() }
            if (wellKnownZero) {
                return classifyProxySsrfIpv4Bytes(bytes, 12)
            }
            if (b4 == 0x00 && b5 == 0x01) {
                return ProxySsrfAddressClass.PRIVATE_NETWORK
            }
        }

        // 4) 6to4 2002::/16 (RFC 3056) embeds IPv4 in bytes[2..5]
        if (b0 == 0x20 && b1 == 0x02) {
            return classifyProxySsrfIpv4Bytes(bytes, 2)
        }

        // 5) Documentation 2001:db8::/32
        if (b0 == 0x20 && b1 == 0x01 && b2 == 0x0d && b3 == 0xb8) {
            return ProxySsrfAddressClass.ALWAYS_BLOCKED
        }

        return ProxySsrfAddressClass.PUBLIC_UNICAST
    }
    return ProxySsrfAddressClass.ALWAYS_BLOCKED
}

private fun filterAndOrderProxyTargets(
    candidates: List<InetAddress>,
    host: String,
    allowIpv4: Boolean,
    allowIpv6: Boolean,
    allowLoopbackTargets: Boolean,
    targetPolicy: ProxyTargetPolicy = ProxyTargetPolicy.DEFAULT,
): List<InetAddress> {
    if (targetPolicy != ProxyTargetPolicy.DEFAULT) {
        for (candidate in candidates) {
            validateProxyTargetAddress(
                candidate,
                allowLoopbackTargets = allowLoopbackTargets,
                targetPolicy = targetPolicy,
            )
        }
    }
    val v4 = if (allowIpv4) candidates.filterIsInstance<Inet4Address>() else emptyList()
    val v6 = if (allowIpv6) candidates.filterIsInstance<Inet6Address>() else emptyList()
    val ordered = (v4 + v6).distinctBy { it.address.contentHashCode() to it.address.size }
    if (ordered.isEmpty()) {
        throw ProxyTransportException(
            ProxyTransportFailureReason.networkUnreachable,
            "No compatible IP address available for $host.",
        )
    }
    return ordered.map {
        validateProxyTargetAddress(
            it,
            allowLoopbackTargets = allowLoopbackTargets,
            targetPolicy = targetPolicy,
        )
    }
}

private fun validateProxyTargetAddress(
    address: InetAddress,
    allowLoopbackTargets: Boolean,
    targetPolicy: ProxyTargetPolicy = ProxyTargetPolicy.DEFAULT,
): InetAddress {
    when (targetPolicy) {
        ProxyTargetPolicy.DEFAULT -> {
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
                    validateProxyTargetAddress(
                        embedded,
                        allowLoopbackTargets = allowLoopbackTargets,
                        targetPolicy = ProxyTargetPolicy.DEFAULT,
                    )
                }
            }
            return address
        }
        ProxyTargetPolicy.NO_RESTRICTED -> {
            val classification = classifyProxySsrfAddress(address)
            if (classification == ProxySsrfAddressClass.LOOPBACK ||
                classification == ProxySsrfAddressClass.ALWAYS_BLOCKED
            ) {
                throw ProxyTransportException(
                    ProxyTransportFailureReason.targetBlocked,
                    "Target address blocked by proxy policy.",
                )
            }
            return address
        }
        ProxyTargetPolicy.PUBLIC_ONLY -> {
            val classification = classifyProxySsrfAddress(address)
            if (classification != ProxySsrfAddressClass.PUBLIC_UNICAST) {
                throw ProxyTransportException(
                    ProxyTransportFailureReason.targetBlocked,
                    "Target address blocked by proxy policy.",
                )
            }
            return address
        }
    }
}

/** Opens a [Socket] backed by [GvisorTcpBackend] for tunneled TCP/DoT/DoH DNS queries in Proxy-Only mode. */
internal fun openGvisorTunneledSocket(
    server: ResolvedDnsServerConfig,
    backend: GvisorTcpBackend,
    stackGeneration: Long,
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
        val openId = openIdCounter.getAndIncrement().toLong()
        val af = if (addr is Inet6Address) 6 else 4
        val sessionId = backend.open(stackGeneration, openId, af, addr.address, server.port, attemptTimeout)
        if (sessionId > 0L) {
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
    initialSessionId: Long,
    private val remoteAddress: InetAddress,
    private val remotePort: Int,
    initialSoTimeoutMs: Int = 5_000,
) : Socket() {
    private val sessionId = AtomicLong(initialSessionId)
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

    override fun shutdownOutput() {
        val id = sessionId.get()
        if (id > 0L && !closed.get()) {
            runCatching { backend.closeWrite(id) }
        }
    }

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
        val id = sessionId.getAndSet(0L)
        if (id > 0L) {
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
                if (id <= 0L) throw IOException("Socket is closed")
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
                if (id <= 0L || closed.get()) throw IOException("Socket is closed")
                val written = backend.write(id, b, pos, end - pos, WRITE_TIMEOUT_MS)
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
