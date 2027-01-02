package io.github.evokelektrique.tunnelforge

import android.util.Log
import java.io.Closeable
import java.io.IOException
import java.net.IDN
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.LinkedHashMap
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

internal class TunneledDnsResolver(
    private val dnsServers: List<ResolvedDnsServerConfig>,
    private val openTunneledSocket: (ResolvedDnsServerConfig) -> Socket,
    private val logger: (Int, String) -> Unit,
    private val udpBackend: GvisorUdpBackend = VpnBridgeGvisorUdpBackend,
    private val stackGeneration: Long = 1L,
    private val hasIpv4: Boolean = true,
    private val hasIpv6: Boolean = false,
    private val clockMs: () -> Long = { System.nanoTime() / 1_000_000L },
) : Closeable {
    private val secureRandom = SecureRandom()
    private val closed = AtomicBoolean(false)
    private val cacheLock = Any()
    private val cache =
        object : LinkedHashMap<CacheKey, CacheEntry>(64, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<CacheKey, CacheEntry>): Boolean =
                size > MAX_CACHE_ENTRIES
        }
    private val inFlightQueries = ConcurrentHashMap<CacheKey, CompletableFuture<FamilyQueryResult>>()
    private val workerSeq = AtomicInteger(1)
    private val executor =
        ThreadPoolExecutor(
            DNS_WORKER_THREADS,
            DNS_WORKER_THREADS,
            30L,
            TimeUnit.SECONDS,
            LinkedBlockingQueue(DNS_QUEUE_CAPACITY),
            { runnable ->
                Thread(runnable, "proxy-dns-worker-${workerSeq.getAndIncrement()}").apply {
                    isDaemon = true
                }
            },
        ).apply {
            allowCoreThreadTimeOut(true)
        }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        synchronized(cacheLock) {
            cache.clear()
        }
        for ((key, future) in inFlightQueries) {
            future.complete(FamilyQueryResult(error = IOException("DNS resolver closed.")))
            inFlightQueries.remove(key, future)
        }
        executor.shutdownNow()
    }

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
        if (closed.get()) throw IOException("DNS resolver is closed.")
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
        val waitMs =
            maxOf(COALESCED_WAIT_MS, dnsServers.size * PER_SERVER_WAIT_MS)
                .coerceAtMost(MAX_SINGLE_FAMILY_WAIT_MS)
        val results =
            if (queryOrder.size == 1) {
                val future = startFamilyQuery(queryHost, queryOrder.first())
                val singleResult =
                    try {
                        future.get(waitMs, TimeUnit.MILLISECONDS)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        FamilyQueryResult(error = IOException("DNS lookup interrupted for $queryHost."))
                    } catch (_: Exception) {
                        FamilyQueryResult(error = IOException("Tunneled DNS lookup timed out for $queryHost."))
                    }
                listOf(singleResult)
            } else {
                resolveFamiliesConcurrently(queryHost, queryOrder, waitMs)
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

    internal data class FamilyQueryResult(
        val addresses: List<InetAddress> = emptyList(),
        val error: IOException? = null,
    )

    private data class CacheKey(val host: String, val qType: Int)

    private data class CacheEntry(val result: FamilyQueryResult, val expiresAtMs: Long)

    private fun lookupCache(key: CacheKey): FamilyQueryResult? {
        val now = clockMs()
        synchronized(cacheLock) {
            val entry = cache[key] ?: return null
            if (now >= entry.expiresAtMs) {
                cache.remove(key)
                return null
            }
            return entry.result
        }
    }

    private fun storeCache(key: CacheKey, result: FamilyQueryResult, ttlSeconds: Long) {
        if (ttlSeconds <= 0L || closed.get()) return
        val boundedTtl = ttlSeconds.coerceAtMost(MAX_CACHE_TTL_SECONDS)
        val expiresAt = clockMs() + boundedTtl * 1_000L
        synchronized(cacheLock) {
            if (!closed.get()) {
                cache[key] = CacheEntry(result = result, expiresAtMs = expiresAt)
            }
        }
    }

    private fun startFamilyQuery(queryHost: String, qType: Int): CompletableFuture<FamilyQueryResult> {
        val key = CacheKey(queryHost, qType)
        lookupCache(key)?.let { return CompletableFuture.completedFuture(it) }

        val created = CompletableFuture<FamilyQueryResult>()
        val existing = inFlightQueries.putIfAbsent(key, created)
        if (existing != null) {
            return existing
        }
        try {
            executor.execute {
                val result =
                    try {
                        resolveFamily(queryHost, qType, key)
                    } catch (t: Throwable) {
                        val wrapped = IOException(t.message ?: "DNS lookup failed for $queryHost.", t)
                        FamilyQueryResult(error = wrapped)
                    } finally {
                        // Remove before completing so callers immediately re-querying uncached results never hit this future.
                        inFlightQueries.remove(key, created)
                    }
                created.complete(result)
            }
        } catch (_: RejectedExecutionException) {
            inFlightQueries.remove(key, created)
            val msg = if (closed.get()) "DNS resolver closed." else "Tunneled DNS resolver overloaded."
            created.complete(FamilyQueryResult(error = IOException(msg)))
        }
        return created
    }

    private fun resolveFamiliesConcurrently(
        queryHost: String,
        queryOrder: List<Int>,
        waitMs: Long,
    ): List<FamilyQueryResult> {
        val allDone = CountDownLatch(queryOrder.size)
        val firstSuccess = CountDownLatch(1)
        val futures =
            queryOrder.map { qType ->
                startFamilyQuery(queryHost, qType).also { future ->
                    future.whenComplete { result, _ ->
                        if (result != null && result.addresses.isNotEmpty()) {
                            firstSuccess.countDown()
                        }
                        allDone.countDown()
                    }
                }
            }
        val deadlineMs = System.nanoTime() / 1_000_000L + waitMs
        while (!closed.get()) {
            val remainingMs = deadlineMs - System.nanoTime() / 1_000_000L
            if (remainingMs <= 0L) break
            try {
                if (allDone.await(minOf(50L, remainingMs), TimeUnit.MILLISECONDS)) break
                if (firstSuccess.count == 0L) {
                    val graceMs = minOf(SECONDARY_FAMILY_GRACE_MS, (deadlineMs - System.nanoTime() / 1_000_000L).coerceAtLeast(0L))
                    allDone.await(graceMs, TimeUnit.MILLISECONDS)
                    break
                }
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                break
            }
        }
        return futures.map { it.getNow(null) ?: FamilyQueryResult() }
    }

    private fun resolveFamily(queryHost: String, qType: Int, cacheKey: CacheKey): FamilyQueryResult {
        val addresses = mutableListOf<InetAddress>()
        var lastError: IOException? = null
        var lastRetryableMessage: String? = null
        for ((index, dnsServer) in dnsServers.withIndex()) {
            when (val outcome = queryServer(queryHost, dnsServer, qType)) {
                is QueryOutcome.Success -> {
                    addresses.addAll(outcome.resolvedAddresses)
                    val result = FamilyQueryResult(addresses = addresses.toList())
                    storeCache(cacheKey, result, outcome.cacheTtlSeconds)
                    logger(
                        Log.DEBUG,
                        "proxy dns resolved host=$queryHost qtype=$qType count=${outcome.resolvedAddresses.size} ttl=${outcome.cacheTtlSeconds}s first=${outcome.resolvedAddresses.first().hostAddress} server=${dnsServer.host}[${dnsServer.protocol.shortLabel}]=>${dnsServer.resolvedIp.ifEmpty { dnsServer.resolvedIpv4 }}",
                    )
                    return result
                }
                is QueryOutcome.TerminalFailure -> {
                    val result = FamilyQueryResult(error = IOException(outcome.message))
                    storeCache(cacheKey, result, outcome.cacheTtlSeconds)
                    lastError = result.error
                    logger(
                        Log.WARN,
                        "proxy dns negative host=$queryHost qtype=$qType ttl=${outcome.cacheTtlSeconds}s server=${dnsServer.host}[${dnsServer.protocol.shortLabel}] reason=${outcome.message}",
                    )
                    return result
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

    private fun queryServer(host: String, dnsServer: ResolvedDnsServerConfig, qType: Int): QueryOutcome {
        return try {
            val txId = secureRandom.nextInt(0x10000)
            val payload = buildQueryPayload(txId, host, qType)
            val responsePayload =
                when (dnsServer.protocol) {
                    DnsProtocol.dnsOverUdp -> exchangeUdp(payload, host, dnsServer, txId, qType)
                    DnsProtocol.dnsOverTcp -> exchangeTcp(payload, dnsServer)
                    DnsProtocol.dnsOverTls -> exchangeTls(payload, dnsServer)
                    DnsProtocol.dnsOverHttps -> exchangeHttps(payload, dnsServer)
                }
            val response = parseResponse(responsePayload, txId, host, qType)
            when {
                response == null ->
                    QueryOutcome.RetryableFailure("Unexpected DNS response for $host from ${dnsServer.host}.")
                response.answerAddresses.isNotEmpty() ->
                    QueryOutcome.Success(response.answerAddresses, response.cacheTtlSeconds)
                response.terminalFailure ->
                    QueryOutcome.TerminalFailure(
                        message = response.failureMessage ?: "DNS lookup failed for $host.",
                        cacheTtlSeconds = response.cacheTtlSeconds,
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
        txId: Int,
        qType: Int,
    ): ByteArray {
        val candidates = dnsServer.ipCandidates
        var lastError: IOException? = null
        for (rawTargetIp in candidates) {
            val targetIp = rawTargetIp.toIpLiteralOrNull() ?: rawTargetIp
            val isV6 = targetIp.toIpv6LiteralOrNull() != null
            if ((isV6 && !hasIpv6) || (!isV6 && !hasIpv4)) continue
            val af = if (isV6) 6 else 4
            val handle = udpBackend.open(stackGeneration, af)
            if (handle <= 0L) {
                lastError = IOException("gVisor DNS UDP open failed code=$handle for $targetIp.")
                continue
            }
            logger(
                Log.DEBUG,
                "proxy dns start host=$host server=${dnsServer.host}[UDP] ip=$targetIp txid=$txId dport=${dnsServer.port}",
            )
            val recvBuf = ByteArray(MAX_UDP_DNS_BYTES)
            try {
                for (attempt in 0 until MAX_QUERY_ATTEMPTS) {
                    if (closed.get()) throw IOException("DNS resolver closed.")
                    val sent =
                        udpBackend.sendTo(
                            handle = handle,
                            dstIp = targetIp,
                            dstPort = dnsServer.port,
                            data = payload,
                            offset = 0,
                            length = payload.size,
                            timeoutMs = SEND_TIMEOUT_MS,
                        )
                    if (sent < 0) {
                        throw IOException("Failed to send tunneled DNS query for $host code=$sent.")
                    }
                    val deadlineMs = clockMs() + RESPONSE_WAIT_MS
                    while (!closed.get()) {
                        val remainingMs = deadlineMs - clockMs()
                        if (remainingMs <= 0L) break
                        val recv = udpBackend.recvFrom(handle, recvBuf, remainingMs.toInt()) ?: break
                        val canonicalSource = recv.sourceIp.toIpLiteralOrNull() ?: recv.sourceIp
                        if (canonicalSource != targetIp || recv.sourcePort != dnsServer.port) {
                            logger(
                                Log.DEBUG,
                                "proxy dns ignore source=$canonicalSource:${recv.sourcePort} expected=$targetIp:${dnsServer.port}",
                            )
                            if (clockMs() >= deadlineMs) break
                            continue
                        }
                        if (recv.length < DNS_HEADER_LEN) {
                            if (clockMs() >= deadlineMs) break
                            continue
                        }
                        val respBytes = recvBuf.copyOf(recv.length)
                        if (readUint16(respBytes, 0) != txId) {
                            logger(
                                Log.DEBUG,
                                "proxy dns ignore txid mismatch got=${readUint16(respBytes, 0)} expected=$txId",
                            )
                            if (clockMs() >= deadlineMs) break
                            continue
                        }
                        if (!responseQuestionMatches(respBytes, host, qType)) {
                            logger(
                                Log.DEBUG,
                                "proxy dns ignore question mismatch host=$host qtype=$qType",
                            )
                            if (clockMs() >= deadlineMs) break
                            continue
                        }
                        return respBytes
                    }
                }
                lastError = IOException("Tunneled DNS lookup timed out for $host.")
            } finally {
                runCatching { udpBackend.close(handle) }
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
            withTlsStreams(plainSocket, dnsServer) { input, output ->
                exchangeDnsOverStream(input, output, payload)
            }
        }

    @Throws(IOException::class)
    private fun exchangeHttps(payload: ByteArray, dnsServer: ResolvedDnsServerConfig): ByteArray =
        openTunneledSocket(dnsServer).use { plainSocket ->
            withTlsStreams(plainSocket, dnsServer) { input, output ->
                exchangeDnsOverHttps(input, output, payload, dnsServer)
            }
        }

    @Throws(IOException::class)
    private fun canonicalizeHostname(host: String): String {
        val trimmed = host.trim().trimEnd('.')
        if (trimmed.isEmpty()) {
            throw IOException("Hostname is empty.")
        }
        return try {
            IDN.toASCII(trimmed).lowercase()
        } catch (_: IllegalArgumentException) {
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

    private fun responseQuestionMatches(payload: ByteArray, expectedHost: String, expectedType: Int): Boolean {
        if (payload.size < DNS_HEADER_LEN) return false
        val qdCount = readUint16(payload, 4)
        if (qdCount != 1) return false
        val nameResult = readName(payload, DNS_HEADER_LEN) ?: return false
        val afterName = nameResult.second
        if (afterName + 4 > payload.size) return false
        val qType = readUint16(payload, afterName)
        val qClass = readUint16(payload, afterName + 2)
        return qType == expectedType && qClass == CLASS_IN && nameResult.first.equals(expectedHost, ignoreCase = true)
    }

    private fun parseResponse(
        payload: ByteArray,
        expectedTxId: Int,
        expectedHost: String,
        expectedType: Int,
    ): ParsedDnsResponse? {
        if (payload.size < DNS_HEADER_LEN) return ParsedDnsResponse(failureMessage = "Malformed tunneled DNS response.")
        val txId = readUint16(payload, 0)
        if (txId != expectedTxId) return null
        val flags = readUint16(payload, 2)
        val isResponse = (flags and 0x8000) != 0
        if (!isResponse) return ParsedDnsResponse(failureMessage = "Malformed tunneled DNS response.")
        val isTruncated = (flags and 0x0200) != 0
        val rcode = flags and 0x000f
        val questionCount = readUint16(payload, 4)
        val answerCount = readUint16(payload, 6)
        val authorityCount = readUint16(payload, 8)
        var offset = DNS_HEADER_LEN
        for (qIdx in 0 until questionCount) {
            val nameResult = readName(payload, offset)
                ?: return ParsedDnsResponse(failureMessage = "Malformed tunneled DNS response.")
            offset = nameResult.second
            if (offset + 4 > payload.size) {
                return ParsedDnsResponse(failureMessage = "Malformed tunneled DNS response.")
            }
            if (qIdx == 0) {
                val qType = readUint16(payload, offset)
                val qClass = readUint16(payload, offset + 2)
                if (qType != expectedType || qClass != CLASS_IN || !nameResult.first.equals(expectedHost, ignoreCase = true)) {
                    return null
                }
            }
            offset += 4
        }
        if (rcode != 0) {
            if (rcode == DNS_RCODE_NXDOMAIN) {
                val negTtl =
                    if (isTruncated) {
                        0L
                    } else {
                        skipResourceRecords(payload, offset, answerCount)?.let { authOffset ->
                            extractSoaNegativeTtlSeconds(payload, authOffset, authorityCount)
                        } ?: 0L
                    }
                return ParsedDnsResponse(
                    failureMessage = "DNS response code $rcode.",
                    terminalFailure = true,
                    cacheTtlSeconds = negTtl,
                )
            }
            return ParsedDnsResponse(
                failureMessage = "DNS response code $rcode.",
                terminalFailure = false,
                cacheTtlSeconds = 0L,
            )
        }
        val answers = mutableListOf<InetAddress>()
        var minAnswerTtl: Long? = null
        repeat(answerCount) {
            offset = skipName(payload, offset) ?: return ParsedDnsResponse(failureMessage = "Malformed tunneled DNS response.")
            if (offset + 10 > payload.size) {
                return ParsedDnsResponse(failureMessage = "Malformed tunneled DNS response.")
            }
            val type = readUint16(payload, offset)
            val recordClass = readUint16(payload, offset + 2)
            val rrTtl = readUint32(payload, offset + 4)
            val rdLength = readUint16(payload, offset + 8)
            offset += 10
            if (offset + rdLength > payload.size) {
                return ParsedDnsResponse(failureMessage = "Malformed tunneled DNS response.")
            }
            if (recordClass == CLASS_IN &&
                ((type == TYPE_A && expectedType == TYPE_A && rdLength == 4) ||
                    (type == TYPE_AAAA && expectedType == TYPE_AAAA && rdLength == 16))
            ) {
                answers.add(InetAddress.getByAddress(payload.copyOfRange(offset, offset + rdLength)))
                minAnswerTtl = minAnswerTtl?.let { minOf(it, rrTtl) } ?: rrTtl
            } else if (recordClass == CLASS_IN && type == TYPE_CNAME) {
                minAnswerTtl = minAnswerTtl?.let { minOf(it, rrTtl) } ?: rrTtl
            }
            offset += rdLength
        }
        if (answers.isNotEmpty()) {
            val cacheTtl =
                if (isTruncated) {
                    0L
                } else {
                    (minAnswerTtl ?: 0L).coerceAtMost(MAX_CACHE_TTL_SECONDS)
                }
            return ParsedDnsResponse(answerAddresses = answers, cacheTtlSeconds = cacheTtl)
        }
        val negTtl =
            if (isTruncated) {
                0L
            } else {
                extractSoaNegativeTtlSeconds(payload, offset, authorityCount)
            }
        return ParsedDnsResponse(
            failureMessage =
                if (isTruncated) {
                    "DNS response was truncated (TC=1)."
                } else {
                    "No ${if (expectedType == TYPE_AAAA) "IPv6" else "IPv4"} DNS answer returned."
                },
            terminalFailure = !isTruncated,
            cacheTtlSeconds = negTtl,
        )
    }

    private fun skipResourceRecords(payload: ByteArray, startOffset: Int, count: Int): Int? {
        var offset = startOffset
        repeat(count) {
            offset = skipName(payload, offset) ?: return null
            if (offset + 10 > payload.size) return null
            val rdLength = readUint16(payload, offset + 8)
            offset += 10
            if (offset + rdLength > payload.size) return null
            offset += rdLength
        }
        return offset
    }

    // RFC 2308 §5: negative caching requires an Authority SOA record and uses min(SOA RR TTL, SOA MINIMUM).
    private fun extractSoaNegativeTtlSeconds(payload: ByteArray, startOffset: Int, authorityCount: Int): Long {
        var offset = startOffset
        repeat(authorityCount) {
            offset = skipName(payload, offset) ?: return 0L
            if (offset + 10 > payload.size) return 0L
            val type = readUint16(payload, offset)
            val recordClass = readUint16(payload, offset + 2)
            val rrTtl = readUint32(payload, offset + 4)
            val rdLength = readUint16(payload, offset + 8)
            val rdataStart = offset + 10
            val rdataEnd = rdataStart + rdLength
            if (rdataEnd > payload.size) return 0L
            if (recordClass == CLASS_IN && type == TYPE_SOA) {
                var rdataPos = skipNameBounded(payload, rdataStart, rdataEnd) ?: return 0L
                rdataPos = skipNameBounded(payload, rdataPos, rdataEnd) ?: return 0L
                if (rdataPos + 20 > rdataEnd) return 0L
                val soaMinimum = readUint32(payload, rdataPos + 16)
                val negTtl = minOf(rrTtl, soaMinimum, MAX_CACHE_TTL_SECONDS)
                return if (negTtl > 0L) negTtl else 0L
            }
            offset = rdataEnd
        }
        return 0L
    }

    private fun readName(payload: ByteArray, start: Int): Pair<String, Int>? {
        val labels = mutableListOf<String>()
        var offset = start
        var endOffset = -1
        var jumps = 0
        while (offset < payload.size) {
            val len = payload[offset].toInt() and 0xff
            if (len == 0) {
                if (endOffset < 0) endOffset = offset + 1
                return labels.joinToString(".") to endOffset
            }
            if ((len and 0xc0) == 0xc0) {
                if (offset + 1 >= payload.size) return null
                val ptr = ((len and 0x3f) shl 8) or (payload[offset + 1].toInt() and 0xff)
                if (endOffset < 0) endOffset = offset + 2
                if (ptr >= payload.size || ++jumps > MAX_NAME_JUMPS) return null
                offset = ptr
                continue
            }
            if ((len and 0xc0) != 0 || len > MAX_DNS_LABEL_LEN) return null
            if (offset + 1 + len > payload.size) return null
            labels.add(String(payload, offset + 1, len, StandardCharsets.US_ASCII))
            offset += 1 + len
            if (labels.size > MAX_NAME_LABELS) return null
        }
        return null
    }

    private fun skipName(payload: ByteArray, start: Int): Int? = skipNameBounded(payload, start, payload.size)

    private fun skipNameBounded(payload: ByteArray, start: Int, limit: Int): Int? {
        var offset = start
        var labels = 0
        while (offset < limit) {
            val len = payload[offset].toInt() and 0xff
            if (len == 0) return offset + 1
            if ((len and 0xc0) == 0xc0) {
                if (offset + 1 >= limit) return null
                return offset + 2
            }
            if ((len and 0xc0) != 0 || len > MAX_DNS_LABEL_LEN) return null
            offset += 1 + len
            labels += 1
            if (offset > limit || labels > MAX_NAME_LABELS) return null
        }
        return null
    }

    private fun readUint16(buf: ByteArray, offset: Int): Int =
        ((buf[offset].toInt() and 0xff) shl 8) or (buf[offset + 1].toInt() and 0xff)

    private fun readUint32(buf: ByteArray, offset: Int): Long =
        ((buf[offset].toLong() and 0xffL) shl 24) or
            ((buf[offset + 1].toLong() and 0xffL) shl 16) or
            ((buf[offset + 2].toLong() and 0xffL) shl 8) or
            (buf[offset + 3].toLong() and 0xffL)

    private fun writeUint16(buf: ByteArray, offset: Int, value: Int) {
        buf[offset] = ((value ushr 8) and 0xff).toByte()
        buf[offset + 1] = (value and 0xff).toByte()
    }

    private data class ParsedDnsResponse(
        val answerAddresses: List<InetAddress> = emptyList(),
        val failureMessage: String? = null,
        val terminalFailure: Boolean = false,
        val cacheTtlSeconds: Long = 0L,
    )

    private sealed interface QueryOutcome {
        data class Success(val resolvedAddresses: List<InetAddress>, val cacheTtlSeconds: Long) : QueryOutcome

        data class RetryableFailure(val message: String) : QueryOutcome

        data class TerminalFailure(val message: String, val cacheTtlSeconds: Long) : QueryOutcome
    }

    companion object {
        private const val DNS_WORKER_THREADS = 16
        private const val DNS_QUEUE_CAPACITY = 64
        private const val MAX_CACHE_ENTRIES = 512
        private const val MAX_CACHE_TTL_SECONDS = 300L
        private const val COALESCED_WAIT_MS = 6_000L
        private const val PER_SERVER_WAIT_MS = 5_000L
        private const val MAX_SINGLE_FAMILY_WAIT_MS = 15_000L
        private const val SECONDARY_FAMILY_GRACE_MS = 150L
        private const val SEND_TIMEOUT_MS = 2_000
        private const val RESPONSE_WAIT_MS = 2_000L
        private const val MAX_QUERY_ATTEMPTS = 2
        private const val MAX_UDP_DNS_BYTES = 4_096
        private const val DNS_HEADER_LEN = 12
        private const val DNS_QUESTION_SUFFIX_LEN = 4
        private const val TYPE_A = 1
        private const val TYPE_CNAME = 5
        private const val TYPE_SOA = 6
        private const val TYPE_AAAA = 28
        private const val CLASS_IN = 1
        private const val DNS_RCODE_NXDOMAIN = 3
        private const val MAX_NAME_LABELS = 64
        private const val MAX_NAME_JUMPS = 16
        private const val MAX_DNS_LABEL_LEN = 63
    }
}
