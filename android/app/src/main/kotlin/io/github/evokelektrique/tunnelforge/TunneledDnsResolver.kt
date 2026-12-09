package io.github.evokelektrique.tunnelforge

import android.util.Log
import java.io.IOException
import java.net.IDN
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLSocket

internal class TunneledDnsResolver(
    private val bridge: TunneledOutboundPacketSink,
    private val clientIpv4: String? = null,
    private val dnsServers: List<ResolvedDnsServerConfig>,
    private val openTunneledSocket: (ResolvedDnsServerConfig) -> Socket,
    private val logger: (Int, String) -> Unit,
    private val clientIpv6: String? = null,
    private val hasIpv4: Boolean = !clientIpv4.isNullOrBlank(),
    private val hasIpv6: Boolean = !clientIpv6.isNullOrBlank(),
) {
    private val secureRandom = SecureRandom()
    private val pendingQueries = ConcurrentHashMap<Int, PendingDnsQuery>()

    @Throws(IOException::class)
    fun resolve(host: String, family: ProxyIpFamily = ProxyIpFamily.AUTO): String =
        resolveAddress(host, family).let { addr ->
            (addr as? Inet6Address)?.address?.toRfc5952Ipv6Literal()
                ?: addr.hostAddress
                ?: throw IOException("DNS returned no usable address for $host")
        }

    @Throws(IOException::class)
    fun resolveAddress(host: String, family: ProxyIpFamily = ProxyIpFamily.AUTO): InetAddress =
        resolveCandidates(host, family).first()

    @Throws(IOException::class)
    fun resolveCandidates(host: String, family: ProxyIpFamily = ProxyIpFamily.AUTO): List<InetAddress> {
        val trimmed = host.trim()
        val allowV4 = hasIpv4 && family != ProxyIpFamily.IPV6
        val allowV6 = hasIpv6 && family != ProxyIpFamily.IPV4
        trimmed.toIpAddressOrNull()?.let { literal ->
            if ((literal is Inet4Address && !allowV4) || (literal is Inet6Address && !allowV6)) {
                throw IOException("Address family for $trimmed is unavailable in active tunnel.")
            }
            return listOf(literal)
        }
        val queryHost = canonicalizeHostname(trimmed)
        if (dnsServers.isEmpty()) {
            throw IOException("Proxy hostname resolution needs at least one DNS server.")
        }
        val queryOrder =
            buildList {
                if (allowV4) add(TYPE_A)
                if (allowV6) add(TYPE_AAAA)
            }
        if (queryOrder.isEmpty()) {
            throw IOException("No active tunnel address family available for DNS resolution.")
        }
        val results =
            if (queryOrder.size == 1) {
                listOf(resolveFamily(queryHost, queryOrder.first()))
            } else {
                resolveFamiliesConcurrently(queryHost, queryOrder)
            }
        val resolvedAll = mutableListOf<InetAddress>()
        val seenIps = linkedSetOf<String>()
        var lastError: IOException? = null
        for (result in results) {
            if (result.addresses.isNotEmpty()) {
                for (addr in result.addresses) {
                    val key = (addr as? Inet6Address)?.address?.toRfc5952Ipv6Literal() ?: addr.hostAddress ?: continue
                    if (seenIps.add(key)) {
                        resolvedAll.add(addr)
                    }
                }
            } else if (result.error != null) {
                lastError = result.error
            }
        }
        if (resolvedAll.isNotEmpty()) {
            return resolvedAll
        }
        throw lastError ?: IOException("Tunneled DNS lookup timed out for $queryHost.")
    }

    private data class FamilyQueryResult(
        val addresses: List<InetAddress> = emptyList(),
        val error: IOException? = null,
    )

    private fun resolveFamiliesConcurrently(
        queryHost: String,
        queryOrder: List<Int>,
    ): List<FamilyQueryResult> {
        val slots = Array(queryOrder.size) { AtomicReference<FamilyQueryResult?>(null) }
        val allDone = CountDownLatch(queryOrder.size)
        val firstSuccess = CountDownLatch(1)
        val threads =
            queryOrder.mapIndexed { index, qType ->
                Thread(
                    {
                        val result = resolveFamily(queryHost, qType)
                        slots[index].set(result)
                        if (result.addresses.isNotEmpty()) {
                            firstSuccess.countDown()
                        }
                        allDone.countDown()
                    },
                    "proxy-dns-q$qType",
                ).apply {
                    isDaemon = true
                    start()
                }
            }
        while (true) {
            if (allDone.await(50, TimeUnit.MILLISECONDS)) break
            if (firstSuccess.count == 0L) {
                allDone.await(SECONDARY_FAMILY_GRACE_MS, TimeUnit.MILLISECONDS)
                break
            }
            if (threads.none { it.isAlive }) break
        }
        return slots.map { it.get() ?: FamilyQueryResult() }
    }

    private fun resolveFamily(queryHost: String, qType: Int): FamilyQueryResult {
        val addresses = mutableListOf<InetAddress>()
        var lastError: IOException? = null
        var lastRetryableMessage: String? = null
        for ((index, dnsServer) in dnsServers.withIndex()) {
            when (val outcome = queryServer(queryHost, dnsServer, qType)) {
                is QueryOutcome.Success -> {
                    addresses.addAll(outcome.resolvedAddresses)
                    logger(
                        Log.DEBUG,
                        "proxy dns resolved host=$queryHost qtype=$qType count=${outcome.resolvedAddresses.size} first=${outcome.resolvedAddresses.first().hostAddress} server=${dnsServer.host}[${dnsServer.protocol.shortLabel}]=>${dnsServer.resolvedIp.ifEmpty { dnsServer.resolvedIpv4 }}",
                    )
                    break
                }
                is QueryOutcome.TerminalFailure -> {
                    lastError = IOException(outcome.message)
                    logger(
                        Log.WARN,
                        "proxy dns negative host=$queryHost qtype=$qType server=${dnsServer.host}[${dnsServer.protocol.shortLabel}] reason=${outcome.message}",
                    )
                    break
                }
                is QueryOutcome.RetryableFailure -> {
                    lastRetryableMessage = outcome.message
                    val hasNext = index < dnsServers.lastIndex
                    logger(
                        Log.WARN,
                        "proxy dns failover host=$queryHost qtype=$qType server=${dnsServer.host}[${dnsServer.protocol.shortLabel}] reason=${outcome.message}${if (hasNext) " next=${dnsServers[index + 1].host}[${dnsServers[index + 1].protocol.shortLabel}]" else ""}",
                    )
                }
            }
        }
        if (lastRetryableMessage != null && addresses.isEmpty()) {
            lastError = IOException(lastRetryableMessage)
        }
        return FamilyQueryResult(addresses = addresses, error = lastError)
    }

    fun handleInboundPacket(ipv4: ParsedIpv4Packet, udp: ParsedUdpDatagram, packet: ByteArray): Boolean =
        handleInboundSource(ipv4.sourceIp, udp, packet)

    fun handleInboundPacket(ipv6: ParsedIpv6Packet, udp: ParsedUdpDatagram, packet: ByteArray): Boolean =
        handleInboundSource(ipv6.sourceIp, udp, packet)

    private fun handleInboundSource(sourceIp: String, udp: ParsedUdpDatagram, packet: ByteArray): Boolean {
        val query = pendingQueries[udp.destinationPort] ?: return false
        val canonicalSource = sourceIp.toIpLiteralOrNull() ?: sourceIp
        if (canonicalSource != query.serverIp || udp.sourcePort != query.expectedPort) {
            logger(
                Log.DEBUG,
                "proxy dns ignore source=$canonicalSource:${udp.sourcePort} expected=${query.serverIp}:${query.expectedPort} sport=${query.sourcePort}",
            )
            return false
        }
        if (udp.payloadLength < DNS_HEADER_LEN) {
            return false
        }
        val responseTxId = readUint16(packet, udp.payloadOffset)
        if (responseTxId != query.txId) {
            logger(
                Log.DEBUG,
                "proxy dns ignore txid mismatch got=$responseTxId expected=${query.txId} sport=${query.sourcePort}",
            )
            return false
        }
        val payload = packet.copyOfRange(udp.payloadOffset, udp.payloadOffset + udp.payloadLength)
        query.completePayload(payload)
        return true
    }

    private fun queryServer(host: String, dnsServer: ResolvedDnsServerConfig, qType: Int): QueryOutcome {
        return try {
            val txId = secureRandom.nextInt(0x10000)
            val payload = buildQueryPayload(txId, host, qType)
            val responsePayload =
                when (dnsServer.protocol) {
                    DnsProtocol.dnsOverUdp -> exchangeUdp(payload, host, dnsServer)
                    DnsProtocol.dnsOverTcp -> exchangeTcp(payload, dnsServer)
                    DnsProtocol.dnsOverTls -> exchangeTls(payload, dnsServer)
                    DnsProtocol.dnsOverHttps -> exchangeHttps(payload, dnsServer)
                }
            val response = parseResponse(responsePayload, txId, qType)
            when {
                response == null ->
                    QueryOutcome.RetryableFailure("Unexpected DNS response for $host from ${dnsServer.host}.")
                response.answerAddresses.isNotEmpty() -> QueryOutcome.Success(response.answerAddresses)
                response.terminalFailure ->
                    QueryOutcome.TerminalFailure(
                        response.failureMessage ?: "DNS lookup failed for $host.",
                    )
                else ->
                    QueryOutcome.RetryableFailure(
                        response.failureMessage ?: "DNS lookup failed for $host.",
                    )
            }
        } catch (e: IOException) {
            QueryOutcome.RetryableFailure(e.message ?: "DNS lookup failed for $host.")
        }
    }

    @Throws(IOException::class)
    private fun exchangeUdp(
        payload: ByteArray,
        host: String,
        dnsServer: ResolvedDnsServerConfig,
    ): ByteArray {
        val candidates = dnsServer.ipCandidates
        var lastError: IOException? = null
        for (rawTargetIp in candidates) {
            val targetIp = rawTargetIp.toIpLiteralOrNull() ?: rawTargetIp
            val isV6 = targetIp.toIpv6LiteralOrNull() != null
            if ((isV6 && !hasIpv6) || (!isV6 && !hasIpv4)) continue
            val txId = readUint16(payload, 0)
            val query =
                PendingDnsQuery(
                    txId = txId,
                    host = host,
                    serverIp = targetIp,
                    expectedPort = dnsServer.port,
                )
            val sourcePort = allocateAndRegisterQuery(query)
            query.sourcePort = sourcePort
            logger(
                Log.DEBUG,
                "proxy dns start host=$host server=${dnsServer.host}[UDP] ip=$targetIp txid=$txId sport=$sourcePort dport=${dnsServer.port}",
            )
            val packet =
                if (isV6) {
                    val src6 = clientIpv6 ?: run {
                        pendingQueries.remove(sourcePort, query)
                        throw IOException("Tunnel IPv6 address missing for IPv6 UDP DNS.")
                    }
                    UdpPacketBuilder.buildIpv6UdpPacket(
                        sourceIp = src6,
                        destinationIp = targetIp,
                        sourcePort = sourcePort,
                        destinationPort = dnsServer.port,
                        payload = payload,
                    )
                } else {
                    val src4 = clientIpv4 ?: run {
                        pendingQueries.remove(sourcePort, query)
                        throw IOException("Tunnel IPv4 address missing for IPv4 UDP DNS.")
                    }
                    UdpPacketBuilder.buildIpv4UdpPacket(
                        sourceIp = src4,
                        destinationIp = targetIp,
                        sourcePort = sourcePort,
                        destinationPort = dnsServer.port,
                        payload = payload,
                    )
                }
            try {
                for (attempt in 0 until MAX_QUERY_ATTEMPTS) {
                    if (!bridge.queueOutboundPacket(packet)) {
                        throw IOException("Failed to queue tunneled DNS query for $host.")
                    }
                    logger(
                        Log.DEBUG,
                        "proxy dns query host=$host server=${dnsServer.host}[UDP] sport=$sourcePort attempt=${attempt + 1}",
                    )
                    if (query.await(RESPONSE_WAIT_MS)) break
                }
                query.responsePayload?.let { return it }
                lastError = IOException("Tunneled DNS lookup timed out for $host.")
            } finally {
                pendingQueries.remove(sourcePort, query)
            }
        }
        throw lastError ?: IOException("No compatible DNS server IP available for ${dnsServer.host}.")
    }

    @Throws(IOException::class)
    private fun exchangeTcp(payload: ByteArray, dnsServer: ResolvedDnsServerConfig): ByteArray =
        openTunneledSocket(dnsServer).use { socket ->
            exchangeDnsOverStream(socket.getInputStream(), socket.getOutputStream(), payload)
        }

    @Throws(IOException::class)
    private fun exchangeTls(payload: ByteArray, dnsServer: ResolvedDnsServerConfig): ByteArray =
        openTunneledSocket(dnsServer).use { plainSocket ->
            openTlsSocket(plainSocket, dnsServer).use { sslSocket ->
                exchangeDnsOverStream(sslSocket.getInputStream(), sslSocket.getOutputStream(), payload)
            }
        }

    @Throws(IOException::class)
    private fun exchangeHttps(payload: ByteArray, dnsServer: ResolvedDnsServerConfig): ByteArray =
        openTunneledSocket(dnsServer).use { plainSocket ->
            openTlsSocket(plainSocket, dnsServer).use { sslSocket ->
                exchangeDnsOverHttps(sslSocket.getInputStream(), sslSocket.getOutputStream(), payload, dnsServer)
            }
        }

    private fun allocateAndRegisterQuery(query: PendingDnsQuery): Int {
        val span = MAX_SOURCE_PORT - INITIAL_SOURCE_PORT + 1
        val maxAttempts = minOf(span, MAX_PORT_ALLOC_ATTEMPTS)
        repeat(maxAttempts) {
            val candidate = INITIAL_SOURCE_PORT + secureRandom.nextInt(span)
            if (pendingQueries.putIfAbsent(candidate, query) == null) {
                return candidate
            }
        }
        throw IOException("Exhausted ephemeral UDP source ports for tunneled DNS.")
    }

    @Throws(IOException::class)
    private fun canonicalizeHostname(host: String): String {
        val trimmed = host.trim().trimEnd('.')
        if (trimmed.isEmpty()) {
            throw IOException("Hostname is empty.")
        }
        return try {
            IDN.toASCII(trimmed).lowercase()
        } catch (e: IllegalArgumentException) {
            throw IOException("Invalid hostname: $host")
        }
    }

    @Throws(IOException::class)
    private fun buildQueryPayload(txId: Int, host: String, qType: Int = TYPE_A): ByteArray {
        val labels = host.split('.')
        for (label in labels) {
            val ascii = label.toByteArray(StandardCharsets.US_ASCII)
            if (ascii.isEmpty() || ascii.size > MAX_DNS_LABEL_LEN) {
                throw IOException("Invalid DNS hostname label.")
            }
        }
        val nameLength = labels.sumOf { it.length + 1 } + 1
        val payload = ByteArray(DNS_HEADER_LEN + nameLength + DNS_QUESTION_SUFFIX_LEN)
        writeUint16(payload, 0, txId)
        writeUint16(payload, 2, 0x0100)
        writeUint16(payload, 4, 1)
        var offset = DNS_HEADER_LEN
        for (label in labels) {
            val ascii = label.toByteArray(StandardCharsets.US_ASCII)
            payload[offset] = ascii.size.toByte()
            offset += 1
            ascii.copyInto(payload, destinationOffset = offset)
            offset += ascii.size
        }
        payload[offset] = 0
        offset += 1
        writeUint16(payload, offset, qType)
        writeUint16(payload, offset + 2, CLASS_IN)
        return payload
    }

    private fun parseResponse(payload: ByteArray, expectedTxId: Int, expectedType: Int): ParsedDnsResponse? {
        if (payload.size < DNS_HEADER_LEN) return ParsedDnsResponse(failureMessage = "Malformed tunneled DNS response.")
        val txId = readUint16(payload, 0)
        if (txId != expectedTxId) return null
        val flags = readUint16(payload, 2)
        val isResponse = (flags and 0x8000) != 0
        if (!isResponse) return ParsedDnsResponse(failureMessage = "Malformed tunneled DNS response.")
        val isTruncated = (flags and 0x0200) != 0
        val rcode = flags and 0x000f
        if (rcode != 0) {
            return ParsedDnsResponse(
                failureMessage = "DNS response code $rcode.",
                terminalFailure = isAuthoritativeNegativeRcode(rcode),
            )
        }
        val questionCount = readUint16(payload, 4)
        val answerCount = readUint16(payload, 6)
        var offset = DNS_HEADER_LEN
        repeat(questionCount) {
            offset = skipName(payload, offset) ?: return ParsedDnsResponse(failureMessage = "Malformed tunneled DNS response.")
            if (offset + 4 > payload.size) {
                return ParsedDnsResponse(failureMessage = "Malformed tunneled DNS response.")
            }
            offset += 4
        }
        val answers = mutableListOf<InetAddress>()
        repeat(answerCount) {
            offset = skipName(payload, offset) ?: return ParsedDnsResponse(failureMessage = "Malformed tunneled DNS response.")
            if (offset + 10 > payload.size) {
                return ParsedDnsResponse(failureMessage = "Malformed tunneled DNS response.")
            }
            val type = readUint16(payload, offset)
            val recordClass = readUint16(payload, offset + 2)
            val rdLength = readUint16(payload, offset + 8)
            offset += 10
            if (offset + rdLength > payload.size) {
                return ParsedDnsResponse(failureMessage = "Malformed tunneled DNS response.")
            }
            if (recordClass == CLASS_IN && type == TYPE_A && expectedType == TYPE_A && rdLength == 4) {
                answers.add(InetAddress.getByAddress(payload.copyOfRange(offset, offset + 4)))
            }
            if (recordClass == CLASS_IN && type == TYPE_AAAA && expectedType == TYPE_AAAA && rdLength == 16) {
                answers.add(InetAddress.getByAddress(payload.copyOfRange(offset, offset + 16)))
            }
            offset += rdLength
        }
        if (answers.isNotEmpty()) {
            return ParsedDnsResponse(answerAddresses = answers)
        }
        return ParsedDnsResponse(
            failureMessage =
                if (isTruncated) {
                    "DNS response was truncated (TC=1)."
                } else {
                    "No ${if (expectedType == TYPE_AAAA) "IPv6" else "IPv4"} DNS answer returned."
                },
            terminalFailure = !isTruncated,
        )
    }

    private fun skipName(payload: ByteArray, start: Int): Int? {
        var offset = start
        var jumps = 0
        while (offset < payload.size) {
            val len = payload[offset].toInt() and 0xff
            if (len == 0) return offset + 1
            if ((len and 0xc0) == 0xc0) {
                if (offset + 1 >= payload.size) return null
                return offset + 2
            }
            if ((len and 0xc0) != 0 || len > 63) return null
            offset += 1 + len
            jumps += 1
            if (offset > payload.size || jumps > MAX_NAME_LABELS) return null
        }
        return null
    }

    private fun readUint16(buf: ByteArray, offset: Int): Int =
        ((buf[offset].toInt() and 0xff) shl 8) or (buf[offset + 1].toInt() and 0xff)

    private fun writeUint16(buf: ByteArray, offset: Int, value: Int) {
        buf[offset] = ((value ushr 8) and 0xff).toByte()
        buf[offset + 1] = (value and 0xff).toByte()
    }

    private fun isAuthoritativeNegativeRcode(rcode: Int): Boolean =
        rcode == DNS_RCODE_NXDOMAIN

    private data class PendingDnsQuery(
        val txId: Int,
        val host: String,
        val serverIp: String,
        val expectedPort: Int = DNS_PORT,
        @Volatile var sourcePort: Int = 0,
    ) {
        private val responseLatch = CountDownLatch(1)

        @Volatile
        var responsePayload: ByteArray? = null
            private set

        fun await(timeoutMs: Long): Boolean =
            try {
                responseLatch.await(timeoutMs, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                false
            }

        fun completePayload(payload: ByteArray) {
            responsePayload = payload
            responseLatch.countDown()
        }
    }

    private data class ParsedDnsResponse(
        val answerAddresses: List<InetAddress> = emptyList(),
        val failureMessage: String? = null,
        val terminalFailure: Boolean = false,
    )

    private sealed interface QueryOutcome {
        data class Success(val resolvedAddresses: List<InetAddress>) : QueryOutcome

        data class RetryableFailure(val message: String) : QueryOutcome

        data class TerminalFailure(val message: String) : QueryOutcome
    }

    companion object {
        private const val DNS_PORT = 53
        private const val INITIAL_SOURCE_PORT = 32000
        private const val MAX_SOURCE_PORT = 65000
        private const val MAX_PORT_ALLOC_ATTEMPTS = 512
        private const val SECONDARY_FAMILY_GRACE_MS = 150L
        private const val RESPONSE_WAIT_MS = 2_000L
        private const val MAX_QUERY_ATTEMPTS = 2
        private const val DNS_HEADER_LEN = 12
        private const val DNS_QUESTION_SUFFIX_LEN = 4
        private const val TYPE_A = 1
        private const val TYPE_AAAA = 28
        private const val CLASS_IN = 1
        private const val DNS_RCODE_NXDOMAIN = 3
        private const val MAX_NAME_LABELS = 64
        private const val MAX_DNS_LABEL_LEN = 63
    }
}
