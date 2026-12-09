package io.github.evokelektrique.tunnelforge

import android.util.Log
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URI
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

internal enum class DnsProtocol(
    val wireValue: String,
    val shortLabel: String,
    val displayLabel: String,
    val defaultPort: Int,
) {
    dnsOverTcp("dnsOverTcp", "TCP", "DNS-over-TCP", 53),
    dnsOverUdp("dnsOverUdp", "UDP", "DNS-over-UDP", 53),
    dnsOverTls("dnsOverTls", "TLS", "DNS-over-TLS", 853),
    dnsOverHttps("dnsOverHttps", "HTTPS", "DNS-over-HTTPS", 443),
    ;

    val requiresHostname: Boolean
        get() = false

    companion object {
        fun fromWireValue(raw: String?): DnsProtocol =
            entries.firstOrNull { it.wireValue == raw } ?: dnsOverUdp
    }
}

internal data class DnsServerConfig(
    val host: String,
    val protocol: DnsProtocol,
)

internal data class ResolvedDnsServerConfig(
    val host: String,
    val protocol: DnsProtocol,
    val resolvedIpv4: String = "",
    val resolvedIpv4Candidates: List<String> =
        if (resolvedIpv4.isNotEmpty()) listOf(resolvedIpv4) else emptyList(),
    val resolvedIp: String = resolvedIpv4,
    val resolvedIpCandidates: List<String> =
        resolvedIpv4Candidates.ifEmpty { if (resolvedIp.isNotEmpty()) listOf(resolvedIp) else emptyList() },
    val tlsHostname: String = host,
    val requestAuthority: String = host,
    val requestPath: String = DOH_PATH,
    val overridePort: Int? = null,
) {
    val port: Int
        get() = overridePort ?: protocol.defaultPort

    val dohPath: String
        get() = requestPath

    val ipv4Candidates: List<String>
        get() = ipCandidates

    val ipCandidates: List<String>
        get() =
            resolvedIpCandidates
                .distinct()
                .ifEmpty {
                    resolvedIpv4Candidates.distinct().ifEmpty {
                        listOfNotNull(
                            resolvedIp.takeIf { it.isNotEmpty() }
                                ?: resolvedIpv4.takeIf { it.isNotEmpty() },
                        )
                    }
                }
}

private data class ParsedDoHEndpoint(
    val normalized: String,
    val hostname: String,
    val authority: String,
    val requestTarget: String,
    val port: Int,
)

internal object DnsConfigSupport {
    fun sanitize(raw: List<DnsServerConfig>?): List<DnsServerConfig> {
        val out = mutableListOf<DnsServerConfig>()
        val seen = linkedSetOf<String>()
        raw.orEmpty().forEach { entry ->
            val host = normalizeHost(entry)
            if (host.isEmpty()) return@forEach
            if (!isValid(entry.copy(host = host))) return@forEach
            val fingerprint = "${entry.protocol.wireValue}:$host"
            if (!seen.add(fingerprint)) return@forEach
            out.add(entry.copy(host = host))
        }
        return out
    }

    fun negotiatedServers(
        primaryDns: IntArray,
        secondaryDns: IntArray,
        primaryDnsIpv6: ByteArray? = null,
        secondaryDnsIpv6: ByteArray? = null,
    ): List<ResolvedDnsServerConfig> {
        val out = mutableListOf<ResolvedDnsServerConfig>()
        val seen = linkedSetOf<String>()
        listOfNotNull(ipv4FromOctets(primaryDns), ipv4FromOctets(secondaryDns)).forEach { ip ->
            if (seen.add(ip)) {
                out.add(
                    ResolvedDnsServerConfig(
                        host = ip,
                        protocol = DnsProtocol.dnsOverUdp,
                        resolvedIpv4 = ip,
                        resolvedIp = ip,
                    ),
                )
            }
        }
        listOfNotNull(ipv6FromBytes(primaryDnsIpv6), ipv6FromBytes(secondaryDnsIpv6)).forEach { ip6 ->
            if (seen.add(ip6)) {
                out.add(
                    ResolvedDnsServerConfig(
                        host = ip6,
                        protocol = DnsProtocol.dnsOverUdp,
                        resolvedIpv4 = "",
                        resolvedIp = ip6,
                        resolvedIpCandidates = listOf(ip6),
                    ),
                )
            }
        }
        return out
    }

    @Throws(IOException::class)
    fun resolveUpstreamServers(
        servers: List<DnsServerConfig>,
        disableIpv6: Boolean = false,
        hostnameResolver: (String) -> List<String> = { host -> resolveIpHostnameCandidates(host, disableIpv6) },
    ): List<ResolvedDnsServerConfig> {
        val sanitized = sanitize(servers)
        val out = mutableListOf<ResolvedDnsServerConfig>()
        sanitized.forEach { server ->
            val dohEndpoint =
                if (server.protocol == DnsProtocol.dnsOverHttps) {
                    parseDoHEndpoint(server.host)
                } else {
                    null
                }
            val resolveHost = dohEndpoint?.hostname ?: server.host
            val rawCandidates =
                resolveHost.toIpLiteralOrNull()?.let { listOf(it) }
                    ?: hostnameResolver(resolveHost).distinct()
            val filtered =
                if (disableIpv6) {
                    rawCandidates.filter { it.toIpv4LiteralOrNull() != null }
                } else {
                    val v4 = rawCandidates.filter { it.toIpv4LiteralOrNull() != null }
                    val v6 = rawCandidates.mapNotNull { it.toIpv6LiteralOrNull() }
                    (v4 + v6).distinct()
                }
            val resolvedIp =
                filtered.firstOrNull()
                    ?: throw IOException("Could not resolve IP address for ${resolveHost.trim()}")
            val v4Candidates = filtered.filter { it.toIpv4LiteralOrNull() != null }
            val defaultAuthority =
                if (resolveHost.toIpv6LiteralOrNull() != null) "[$resolveHost]" else resolveHost
            out.add(
                ResolvedDnsServerConfig(
                    host = server.host,
                    protocol = server.protocol,
                    resolvedIpv4 = v4Candidates.firstOrNull() ?: "",
                    resolvedIpv4Candidates = v4Candidates,
                    resolvedIp = resolvedIp,
                    resolvedIpCandidates = filtered,
                    tlsHostname = dohEndpoint?.hostname ?: resolveHost,
                    requestAuthority = dohEndpoint?.authority ?: defaultAuthority,
                    requestPath = dohEndpoint?.requestTarget ?: DOH_PATH,
                    overridePort = dohEndpoint?.port,
                ),
            )
        }
        return out
    }

    fun isValid(server: DnsServerConfig): Boolean {
        val host = normalizeHost(server)
        if (host.isEmpty()) return false
        return when (server.protocol) {
            DnsProtocol.dnsOverUdp, DnsProtocol.dnsOverTcp -> host.isUsableDnsIpLiteral()
            DnsProtocol.dnsOverTls -> host.isUsableDnsIpLiteral() || isValidHostname(host)
            DnsProtocol.dnsOverHttps -> parseDoHEndpoint(host) != null
        }
    }

    fun validationMessage(label: String, server: DnsServerConfig): String {
        val requirement =
            when (server.protocol) {
                DnsProtocol.dnsOverTcp, DnsProtocol.dnsOverUdp ->
                    "an IPv4 or IPv6 address"
                DnsProtocol.dnsOverTls ->
                    "a hostname or IPv4/IPv6 address"
                DnsProtocol.dnsOverHttps -> "a hostname, IPv4/IPv6 address, or HTTPS URL"
            }
        return "$label must be $requirement for ${server.protocol.displayLabel}"
    }

    private fun normalizeHost(server: DnsServerConfig): String {
        val host = server.host.trim()
        if (host.isEmpty()) return ""
        return if (server.protocol == DnsProtocol.dnsOverHttps) {
            parseDoHEndpoint(host)?.normalized ?: host
        } else {
            host.toIpv6LiteralOrNull() ?: host.toIpv4LiteralOrNull() ?: host
        }
    }

    private fun hasControlOrWhitespace(value: String): Boolean =
        value.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7f }

    private fun parseDoHEndpoint(value: String): ParsedDoHEndpoint? {
        val token = value.trim()
        if (token.isEmpty() || hasControlOrWhitespace(token) || token.contains('#')) return null
        val hasScheme = token.contains("://")
        if (hasScheme && !token.startsWith("https://", ignoreCase = true)) return null
        if (!hasScheme && !token.startsWith('[') && !token.contains('/') && !token.contains('?')) {
            val bareIpv6 = token.toIpv6LiteralOrNull()
            if (bareIpv6 != null) {
                if (!isUsableDnsIpv6(bareIpv6)) return null
                return ParsedDoHEndpoint(
                    normalized = bareIpv6,
                    hostname = bareIpv6,
                    authority = "[$bareIpv6]",
                    requestTarget = DOH_PATH,
                    port = DnsProtocol.dnsOverHttps.defaultPort,
                )
            }
        }

        val afterScheme = if (hasScheme) token.substring("https://".length) else token
        var authorityEnd = afterScheme.length
        val pathSep = afterScheme.indexOf('/')
        val querySep = afterScheme.indexOf('?')
        if (pathSep in 0 until authorityEnd) authorityEnd = pathSep
        if (querySep in 0 until authorityEnd) authorityEnd = querySep
        val rawAuthority = afterScheme.substring(0, authorityEnd)
        if (rawAuthority.isEmpty() || rawAuthority.contains('@')) return null

        val rawHost: String
        val isBracketed: Boolean
        var explicitPort: Int? = null
        if (rawAuthority.startsWith('[')) {
            val closeIdx = rawAuthority.indexOf(']')
            if (closeIdx < 0) return null
            rawHost = rawAuthority.substring(1, closeIdx)
            isBracketed = true
            val rest = rawAuthority.substring(closeIdx + 1)
            if (rest.isNotEmpty()) {
                if (!rest.startsWith(':')) return null
                val portStr = rest.substring(1)
                if (portStr.isEmpty() || !portStr.all { it in '0'..'9' }) return null
                val parsedPort = portStr.toIntOrNull() ?: return null
                if (parsedPort !in 1..65535) return null
                explicitPort = parsedPort
            }
        } else {
            isBracketed = false
            val colonIdx = rawAuthority.indexOf(':')
            if (colonIdx >= 0) {
                if (rawAuthority.indexOf(':', colonIdx + 1) >= 0) return null
                rawHost = rawAuthority.substring(0, colonIdx)
                val portStr = rawAuthority.substring(colonIdx + 1)
                if (rawHost.isEmpty() || portStr.isEmpty() || !portStr.all { it in '0'..'9' }) return null
                val parsedPort = portStr.toIntOrNull() ?: return null
                if (parsedPort !in 1..65535) return null
                explicitPort = parsedPort
            } else {
                rawHost = rawAuthority
            }
        }

        val normalizedHost: String
        val hostIsIpv6: Boolean
        if (isBracketed) {
            if (!isUsableDnsIpv6(rawHost)) return null
            normalizedHost = rawHost.toIpv6LiteralOrNull() ?: return null
            hostIsIpv6 = true
        } else if (isUsableDnsIpv4(rawHost)) {
            normalizedHost = rawHost.toIpv4LiteralOrNull() ?: return null
            hostIsIpv6 = false
        } else if (isValidHostname(rawHost)) {
            normalizedHost = rawHost
            hostIsIpv6 = false
        } else {
            return null
        }

        val parseTarget = if (hasScheme) token else "https://$token"
        val uri =
            try {
                URI(parseTarget)
            } catch (_: IllegalArgumentException) {
                return null
            }
        if (uri.scheme?.lowercase() != "https" || !uri.userInfo.isNullOrEmpty() || !uri.fragment.isNullOrEmpty()) {
            return null
        }
        if (uri.host.isNullOrEmpty()) return null

        val explicitTarget =
            hasScheme ||
                token.contains('/') ||
                token.contains('?') ||
                explicitPort != null
        val authorityHost = if (hostIsIpv6) "[$normalizedHost]" else normalizedHost
        val authority = buildString {
            append(authorityHost)
            if (explicitPort != null) {
                append(':')
                append(explicitPort)
            }
        }
        val path =
            when {
                !uri.rawPath.isNullOrEmpty() -> uri.rawPath
                explicitTarget -> "/"
                else -> DOH_PATH
            }
        val query = if (uri.rawQuery.isNullOrEmpty()) "" else "?${uri.rawQuery}"
        val normalized =
            if (hasScheme) {
                "https://$authority$path$query"
            } else if (explicitTarget) {
                "$authority$path$query"
            } else {
                normalizedHost
            }
        return ParsedDoHEndpoint(
            normalized = normalized,
            hostname = normalizedHost,
            authority = authority,
            requestTarget = path + query,
            port = explicitPort ?: DnsProtocol.dnsOverHttps.defaultPort,
        )
    }

    private fun resolveIpHostnameCandidates(host: String, disableIpv6: Boolean = false): List<String> {
        val addrs = InetAddress.getAllByName(host.trim())
        val v4 = addrs.filterIsInstance<Inet4Address>().mapNotNull { it.hostAddress }
        val v6 =
            if (disableIpv6) {
                emptyList()
            } else {
                addrs.filterIsInstance<Inet6Address>().map { it.address.toRfc5952Ipv6Literal() }
            }
        val resolved = (v4 + v6).distinct()
        if (resolved.isEmpty()) {
            throw IOException("Could not resolve IP address for ${host.trim()}")
        }
        return resolved
    }

    private fun ipv6FromBytes(bytes: ByteArray?): String? {
        if (bytes == null || bytes.size < 16) return null
        val slice = if (bytes.size == 16) bytes else bytes.copyOf(16)
        if (slice.all { it == 0.toByte() }) return null
        return slice.toRfc5952Ipv6Literal()
    }

    private fun ipv4FromOctets(octets: IntArray?): String? {
        if (octets == null || octets.size < 4) return null
        val values = IntArray(4)
        for (i in 0..3) {
            val value = octets[i]
            if (value !in 0..255) return null
            values[i] = value
        }
        if (values.all { it == 0 }) return null
        return "${values[0]}.${values[1]}.${values[2]}.${values[3]}"
    }

    private fun isValidHostname(host: String): Boolean {
        if (host.isEmpty() ||
            host.length > 253 ||
            hasControlOrWhitespace(host) ||
            host.startsWith('.') ||
            host.endsWith('.') ||
            host.contains("://") ||
            host.contains('/') ||
            host.contains('?') ||
            host.contains('#') ||
            host.contains(':')
        ) {
            return false
        }
        val labels = host.split('.')
        if (labels.size < 2) return false
        if (labels.any { it.isEmpty() || it.length > 63 }) return false
        if (!labels.all { LABEL_PATTERN.matches(it) }) return false
        val tld = labels.last()
        return ALPHA_TLD_PATTERN.matches(tld) || PUNYCODE_TLD_PATTERN.matches(tld)
    }

    private val LABEL_PATTERN = Regex("^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
    private val ALPHA_TLD_PATTERN = Regex("^[A-Za-z]{2,63}$")
    private val PUNYCODE_TLD_PATTERN = Regex(
        "^xn--[A-Za-z0-9](?:[A-Za-z0-9-]{0,57}[A-Za-z0-9])?$",
        RegexOption.IGNORE_CASE,
    )
}

internal interface DnsExchangeClient {
    @Throws(IOException::class)
    fun exchange(query: ByteArray): ByteArray
}

internal interface DnsSocketProtector {
    @Throws(IOException::class)
    fun protect(socket: Socket): Boolean

    @Throws(IOException::class)
    fun protect(socket: DatagramSocket): Boolean

    object None : DnsSocketProtector {
        override fun protect(socket: Socket): Boolean = true

        override fun protect(socket: DatagramSocket): Boolean = true
    }
}

internal class DirectDnsExchangeClient(
    private val servers: List<ResolvedDnsServerConfig>,
    private val logger: (Int, String) -> Unit,
    private val socketProtector: DnsSocketProtector = DnsSocketProtector.None,
    private val nowMs: () -> Long = { System.currentTimeMillis() },
    private val physicalHasIpv4: () -> Boolean = { true },
    private val physicalHasIpv6: () -> Boolean = { true },
    private val tunnelHasIpv4: Boolean = true,
    private val tunnelHasIpv6: Boolean = true,
) : DnsExchangeClient {
    private val protectFallbackLogged = AtomicBoolean(false)
    private val protectedRouteFailures = ConcurrentHashMap<DnsUpstreamKey, Long>()
    private val preferredUpstreams = ConcurrentHashMap<DnsServerKey, DnsUpstreamPreference>()

    @Throws(IOException::class)
    override fun exchange(query: ByteArray): ByteArray {
        var lastError: IOException? = null
        for ((index, server) in servers.withIndex()) {
            try {
                return exchangeWithServer(query, server)
            } catch (e: IOException) {
                lastError = e
                val hasNext = index < servers.lastIndex
        logger(
            Log.WARN,
            "dns upstream failover protocol=${server.protocol.wireValue} host=${server.host} ip=${server.resolvedIp.ifEmpty { server.resolvedIpv4 }} error=${e.message}${if (hasNext) " next=${servers[index + 1].host}" else ""}",
        )
            }
        }
        throw lastError ?: IOException("No DNS upstream servers are available.")
    }

    @Throws(IOException::class)
    private fun exchangeWithServer(query: ByteArray, server: ResolvedDnsServerConfig): ByteArray {
        var lastError: IOException? = null
        val candidateOrder = orderedCandidates(server)
        for ((index, candidateIp) in candidateOrder.withIndex()) {
            val routeOrder = orderedRoutes(server, candidateIp)
            for (route in routeOrder) {
                try {
                    val response = exchangeWithCandidate(query, server, candidateIp, route)
                    rememberSuccess(server, candidateIp, route)
                    return response
                } catch (e: IOException) {
                    lastError = e
                    val phase = e.failurePhase
                    if (route == DnsUpstreamRoute.Protected && phase == DnsFailurePhase.Connect) {
                        markProtectedRouteFailed(server, candidateIp)
                    }
                    if (route == DnsUpstreamRoute.Protected && shouldTryVpnFallback(server, e, routeOrder)) {
                        logger(
                            Log.WARN,
                            "dns upstream route failed protocol=${server.protocol.wireValue} host=${server.host} ip=$candidateIp candidate=${index + 1}/${candidateOrder.size} route=protected phase=${phase.logValue} error=${e.message}; retrying route=vpn",
                        )
                        continue
                    }
                    logger(
                        Log.WARN,
                        "dns upstream route failed protocol=${server.protocol.wireValue} host=${server.host} ip=$candidateIp candidate=${index + 1}/${candidateOrder.size} route=${route.logValue} phase=${phase.logValue} error=${e.message}",
                    )
                    break
                }
            }
        }
        throw lastError ?: IOException("DNS upstream ${server.host} has no usable IP candidates.")
    }

    @Throws(IOException::class)
    private fun exchangeWithCandidate(
        query: ByteArray,
        server: ResolvedDnsServerConfig,
        candidateIp: String,
        route: DnsUpstreamRoute,
    ): ByteArray {
        return when (server.protocol) {
            DnsProtocol.dnsOverUdp -> exchangeUdp(query, server, candidateIp, route)
            DnsProtocol.dnsOverTcp -> exchangeTcp(query, server, candidateIp, route)
            DnsProtocol.dnsOverTls -> exchangeTls(query, server, candidateIp, route)
            DnsProtocol.dnsOverHttps -> exchangeHttps(query, server, candidateIp, route)
        }
    }

    @Throws(IOException::class)
    private fun exchangeUdp(
        query: ByteArray,
        server: ResolvedDnsServerConfig,
        candidateIp: String,
        route: DnsUpstreamRoute,
    ): ByteArray {
        DatagramSocket().use { socket ->
            if (route == DnsUpstreamRoute.Protected) {
                protectDatagramSocket(socket, server, candidateIp)
            }
            socket.soTimeout = DNS_READ_TIMEOUT_MS
            try {
                socket.connect(InetSocketAddress(candidateIp, server.port))
                socket.send(DatagramPacket(query, query.size))
            } catch (e: IOException) {
                throw DnsUpstreamIOException(DnsFailurePhase.Connect, "DNS-over-UDP connect/send failed: ${e.message}", e)
            }
            val buffer = ByteArray(MAX_DNS_PACKET_LEN)
            val packet = DatagramPacket(buffer, buffer.size)
            try {
                socket.receive(packet)
            } catch (e: IOException) {
                throw DnsUpstreamIOException(DnsFailurePhase.Connect, "DNS-over-UDP receive failed: ${e.message}", e)
            }
            return packet.data.copyOf(packet.length)
        }
    }

    @Throws(IOException::class)
    private fun exchangeTcp(
        query: ByteArray,
        server: ResolvedDnsServerConfig,
        candidateIp: String,
        route: DnsUpstreamRoute,
    ): ByteArray =
        openPlainSocket(server, candidateIp, route).use { socket ->
            try {
                exchangeDnsOverStream(socket.getInputStream(), socket.getOutputStream(), query)
            } catch (e: IOException) {
                throw DnsUpstreamIOException(DnsFailurePhase.Exchange, "DNS-over-TCP exchange failed: ${e.message}", e)
            }
        }

    @Throws(IOException::class)
    private fun exchangeTls(
        query: ByteArray,
        server: ResolvedDnsServerConfig,
        candidateIp: String,
        route: DnsUpstreamRoute,
    ): ByteArray =
        openPlainSocket(server, candidateIp, route).use { plainSocket ->
            withTlsStreams(
                socket = plainSocket,
                server = server,
                onTlsFailure = { e -> throw DnsUpstreamIOException(DnsFailurePhase.Tls, "TLS failed: ${e.message}", e) },
            ) { input, output ->
                try {
                    exchangeDnsOverStream(input, output, query)
                } catch (e: IOException) {
                    throw DnsUpstreamIOException(DnsFailurePhase.Exchange, "DNS-over-TLS exchange failed: ${e.message}", e)
                }
            }
        }

    @Throws(IOException::class)
    private fun exchangeHttps(
        query: ByteArray,
        server: ResolvedDnsServerConfig,
        candidateIp: String,
        route: DnsUpstreamRoute,
    ): ByteArray =
        openPlainSocket(server, candidateIp, route).use { plainSocket ->
            withTlsStreams(
                socket = plainSocket,
                server = server,
                onTlsFailure = { e -> throw DnsUpstreamIOException(DnsFailurePhase.Tls, "TLS failed: ${e.message}", e) },
            ) { input, output ->
                try {
                    exchangeDnsOverHttps(input, output, query, server)
                } catch (e: IOException) {
                    throw DnsUpstreamIOException(DnsFailurePhase.Exchange, "DNS-over-HTTPS exchange failed: ${e.message}", e)
                }
            }
        }

    @Throws(IOException::class)
    private fun openPlainSocket(
        server: ResolvedDnsServerConfig,
        candidateIp: String,
        route: DnsUpstreamRoute,
    ): Socket {
        val socket = Socket()
        try {
            socket.bind(null)
            if (route == DnsUpstreamRoute.Protected) {
                protectSocket(socket, server, candidateIp)
            }
            try {
                socket.connect(InetSocketAddress(candidateIp, server.port), DNS_CONNECT_TIMEOUT_MS)
            } catch (e: IOException) {
                throw DnsUpstreamIOException(DnsFailurePhase.Connect, "connect failed: ${e.message}", e)
            }
            socket.soTimeout = DNS_READ_TIMEOUT_MS
            return socket
        } catch (e: IOException) {
            try {
                socket.close()
            } catch (_: IOException) {
            }
            throw e
        } catch (e: RuntimeException) {
            try {
                socket.close()
            } catch (_: IOException) {
            }
            throw e
        }
    }

    @Throws(IOException::class)
    private fun protectSocket(socket: Socket, server: ResolvedDnsServerConfig, candidateIp: String) {
        if (!socketProtector.protect(socket)) {
            logProtectFallback(server, candidateIp)
        }
    }

    @Throws(IOException::class)
    private fun protectDatagramSocket(socket: DatagramSocket, server: ResolvedDnsServerConfig, candidateIp: String) {
        if (!socketProtector.protect(socket)) {
            logProtectFallback(server, candidateIp)
        }
    }

    private fun logProtectFallback(server: ResolvedDnsServerConfig, candidateIp: String) {
        if (protectFallbackLogged.compareAndSet(false, true)) {
            logger(
                Log.WARN,
                "dns upstream protect failed protocol=${server.protocol.wireValue} host=${server.host} ip=$candidateIp route=protected phase=protect; routing upstream through VPN fallback",
            )
        }
    }

    private fun orderedCandidates(server: ResolvedDnsServerConfig): List<String> {
        val candidates = server.ipv4Candidates
        val preferred = preferredUpstreams[server.key]?.candidateIp
        return if (preferred != null && candidates.contains(preferred)) {
            listOf(preferred) + candidates.filterNot { it == preferred }
        } else {
            candidates
        }
    }

    private fun orderedRoutes(server: ResolvedDnsServerConfig, candidateIp: String): List<DnsUpstreamRoute> {
        // Private IPv4 (RFC 1918 / CGNAT) and IPv6 ULA / link-local resolvers are tunnel-internal: route via TUN.
        if (isPrivateIp(candidateIp)) return listOf(DnsUpstreamRoute.UnprotectedFallback)
        val isIpv6 = candidateIp.toIpv6LiteralOrNull() != null
        val tunnelCanReach = if (isIpv6) tunnelHasIpv6 else tunnelHasIpv4
        if (server.protocol == DnsProtocol.dnsOverTls || server.protocol == DnsProtocol.dnsOverHttps) {
            return if (tunnelCanReach) listOf(DnsUpstreamRoute.UnprotectedFallback) else emptyList()
        }
        val physicalCanReach = if (isIpv6) physicalHasIpv6() else physicalHasIpv4()
        if (!physicalCanReach && tunnelCanReach) {
            return listOf(DnsUpstreamRoute.UnprotectedFallback)
        }
        val canFallbackViaTunnel = tunnelCanReach && (server.protocol.supportsRouteFallback || !physicalCanReach)
        if (!canFallbackViaTunnel) return listOf(DnsUpstreamRoute.Protected)
        val preferred = preferredUpstreams[server.key]
        if (preferred?.candidateIp == candidateIp && preferred.route == DnsUpstreamRoute.UnprotectedFallback) {
            return listOf(DnsUpstreamRoute.UnprotectedFallback, DnsUpstreamRoute.Protected)
        }
        return if (isProtectedRoutePenalized(server, candidateIp)) {
            listOf(DnsUpstreamRoute.UnprotectedFallback)
        } else {
            listOf(DnsUpstreamRoute.Protected, DnsUpstreamRoute.UnprotectedFallback)
        }
    }

    private fun shouldTryVpnFallback(
        server: ResolvedDnsServerConfig,
        error: IOException,
        routeOrder: List<DnsUpstreamRoute>,
    ): Boolean =
        error.failurePhase == DnsFailurePhase.Connect &&
            routeOrder.contains(DnsUpstreamRoute.UnprotectedFallback)

    private fun markProtectedRouteFailed(server: ResolvedDnsServerConfig, candidateIp: String) {
        protectedRouteFailures[server.upstreamKey(candidateIp)] = nowMs() + PROTECTED_ROUTE_FAILURE_TTL_MS
    }

    private fun rememberSuccess(server: ResolvedDnsServerConfig, candidateIp: String, route: DnsUpstreamRoute) {
        preferredUpstreams[server.key] = DnsUpstreamPreference(candidateIp, route)
        if (route == DnsUpstreamRoute.Protected) {
            protectedRouteFailures.remove(server.upstreamKey(candidateIp))
        }
    }

    private fun isProtectedRoutePenalized(server: ResolvedDnsServerConfig, candidateIp: String): Boolean {
        val key = server.upstreamKey(candidateIp)
        val expiresAt = protectedRouteFailures[key] ?: return false
        if (expiresAt > nowMs()) return true
        protectedRouteFailures.remove(key)
        return false
    }

    private val IOException.failurePhase: DnsFailurePhase
        get() = (this as? DnsUpstreamIOException)?.phase ?: DnsFailurePhase.Exchange

    private enum class DnsUpstreamRoute {
        Protected,
        UnprotectedFallback,
    }

    private val DnsUpstreamRoute.logValue: String
        get() =
            when (this) {
                DnsUpstreamRoute.Protected -> "protected"
                DnsUpstreamRoute.UnprotectedFallback -> "vpn"
            }

    /** RFC 1918, CGNAT (100.64.0.0/10), IPv6 ULA (fc00::/7), and IPv6 link-local (fe80::/10). */
    private fun isPrivateIp(ip: String): Boolean {
        val v6 = ip.toIpv6BytesOrNull()
        if (v6 != null) {
            val b0 = v6[0].toInt() and 0xff
            val b1 = v6[1].toInt() and 0xff
            return (b0 and 0xfe) == 0xfc || (b0 == 0xfe && (b1 and 0xc0) == 0x80)
        }
        val parts = ip.trim().split('.')
        if (parts.size != 4) return false
        val octets = parts.map { it.toIntOrNull() ?: return false }
        if (octets.any { it !in 0..255 }) return false
        val a = octets[0]
        val b = octets[1]
        return a == 10 ||
            (a == 172 && b in 16..31) ||
            (a == 192 && b == 168) ||
            (a == 100 && b in 64..127)
    }

    private val DnsProtocol.supportsRouteFallback: Boolean
        get() =
            this == DnsProtocol.dnsOverUdp ||
                this == DnsProtocol.dnsOverTcp ||
                this == DnsProtocol.dnsOverTls ||
                this == DnsProtocol.dnsOverHttps

    private val ResolvedDnsServerConfig.key: DnsServerKey
        get() = DnsServerKey(host = host, protocol = protocol, port = port)

    private fun ResolvedDnsServerConfig.upstreamKey(candidateIp: String): DnsUpstreamKey =
        DnsUpstreamKey(host = host, protocol = protocol, port = port, candidateIp = candidateIp)

    private data class DnsServerKey(
        val host: String,
        val protocol: DnsProtocol,
        val port: Int,
    )

    private data class DnsUpstreamKey(
        val host: String,
        val protocol: DnsProtocol,
        val port: Int,
        val candidateIp: String,
    )

    private data class DnsUpstreamPreference(
        val candidateIp: String,
        val route: DnsUpstreamRoute,
    )

    private enum class DnsFailurePhase(val logValue: String) {
        Connect("connect"),
        Tls("tls"),
        Exchange("exchange"),
    }

    private class DnsUpstreamIOException(
        val phase: DnsFailurePhase,
        message: String,
        cause: IOException,
    ) : IOException(message, cause)

    companion object {
        private const val PROTECTED_ROUTE_FAILURE_TTL_MS = 60_000L
    }
}

internal fun exchangeDnsOverStream(
    input: InputStream,
    output: OutputStream,
    query: ByteArray,
): ByteArray {
    writeFramedDnsMessage(output, query)
    output.flush()
    return readFramedDnsMessage(input) ?: throw EOFException("DNS-over-stream response was empty.")
}

internal fun writeFramedDnsMessage(output: OutputStream, payload: ByteArray) {
    val length = payload.size
    output.write((length ushr 8) and 0xff)
    output.write(length and 0xff)
    output.write(payload)
}

internal fun readFramedDnsMessage(input: InputStream): ByteArray? {
    val hi = input.read()
    if (hi < 0) return null
    val lo = input.read()
    if (lo < 0) throw EOFException("Truncated DNS-over-stream length prefix.")
    val length = (hi shl 8) or lo
    return readFully(input, length)
}

internal fun exchangeDnsOverHttps(
    input: InputStream,
    output: OutputStream,
    query: ByteArray,
    server: ResolvedDnsServerConfig,
): ByteArray {
    val headers =
        buildString {
            append("POST ${server.dohPath} HTTP/1.1\r\n")
            append("Host: ${server.requestAuthority}\r\n")
            append("Accept: application/dns-message\r\n")
            append("Content-Type: application/dns-message\r\n")
            append("Content-Length: ${query.size}\r\n")
            append("Connection: close\r\n")
            append("\r\n")
        }.toByteArray(StandardCharsets.US_ASCII)
    output.write(headers)
    output.write(query)
    output.flush()

    val buffered = BufferedInputStream(input)
    val statusLine = readHttpLine(buffered)
    val parts = statusLine.split(' ')
    if (parts.size < 2) {
        throw IOException("Malformed DNS-over-HTTPS status line: $statusLine")
    }
    val statusCode =
        parts[1].toIntOrNull()
            ?: throw IOException("Malformed DNS-over-HTTPS status code: $statusLine")
    if (statusCode != 200) {
        throw IOException("DNS-over-HTTPS server returned HTTP $statusCode")
    }

    val headersMap = linkedMapOf<String, String>()
    var headerCount = 0
    while (true) {
        val line = readHttpLine(buffered)
        if (line.isEmpty()) break
        headerCount++
        if (headerCount > MAX_DOH_HEADER_COUNT) {
            throw IOException("Too many DNS-over-HTTPS response headers.")
        }
        val colon = line.indexOf(':')
        if (colon <= 0) continue
        val name = line.substring(0, colon).trim().lowercase()
        val value = line.substring(colon + 1).trim()
        headersMap[name] = value
    }

    val transferEncoding = headersMap["transfer-encoding"]?.lowercase()
    if (transferEncoding == "chunked") {
        return readChunkedBody(buffered)
    }
    val rawContentLength = headersMap["content-length"]
    if (rawContentLength != null) {
        val contentLength =
            rawContentLength.trim().toIntOrNull()
                ?: throw IOException("Malformed DNS-over-HTTPS Content-Length.")
        if (contentLength !in 0..MAX_DNS_PACKET_LEN) {
            throw IOException("Invalid or oversized DNS-over-HTTPS Content-Length: $contentLength")
        }
        return readFully(buffered, contentLength)
    }
    return readBoundedBytes(buffered, MAX_DNS_PACKET_LEN)
}

internal fun <T> withTlsStreams(
    socket: Socket,
    server: ResolvedDnsServerConfig,
    onTlsFailure: ((IOException) -> Nothing)? = null,
    block: (InputStream, OutputStream) -> T,
): T {
    val sslSocket =
        try {
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val rawHost = server.tlsHostname.trim()
            val peerHost =
                if (rawHost.startsWith('[') && rawHost.endsWith(']') && rawHost.length > 2) {
                    rawHost.substring(1, rawHost.length - 1)
                } else {
                    rawHost
                }
            val tls = factory.createSocket(socket, peerHost, server.port, true) as SSLSocket
            val parameters = tls.sslParameters
            parameters.endpointIdentificationAlgorithm = "HTTPS"
            // RFC 6066 section 3: omit SNI for IPv4/IPv6 literals while keeping strict HTTPS IP-SAN verification.
            if (peerHost.toIpLiteralOrNull() == null) {
                try {
                    parameters.serverNames = listOf(SNIHostName(peerHost))
                } catch (_: IllegalArgumentException) {
                }
            }
            tls.sslParameters = parameters
            tls.soTimeout = DNS_READ_TIMEOUT_MS
            tls.startHandshake()
            tls
        } catch (e: IOException) {
            if (onTlsFailure != null) onTlsFailure(e) else throw e
        }
    return sslSocket.use { tls ->
        block(tls.getInputStream(), tls.getOutputStream())
    }
}

internal fun readHttpLine(input: InputStream): String {
    val buffer = ByteArrayOutputStream()
    while (true) {
        val next = input.read()
        if (next < 0) throw EOFException("Unexpected EOF while reading HTTP line.")
        if (next == '\n'.code) break
        if (next != '\r'.code) {
            if (buffer.size() >= MAX_DOH_HEADER_LINE_BYTES) {
                throw IOException("DNS-over-HTTPS HTTP line exceeds $MAX_DOH_HEADER_LINE_BYTES bytes.")
            }
            buffer.write(next)
        }
    }
    return buffer.toString(StandardCharsets.US_ASCII.name())
}

internal fun readChunkedBody(input: InputStream): ByteArray {
    val output = ByteArrayOutputStream()
    var totalBytes = 0
    while (true) {
        val sizeLine = readHttpLine(input)
        val rawSize = sizeLine.substringBefore(';').trim()
        val chunkSize =
            try {
                rawSize.toInt(16)
            } catch (e: NumberFormatException) {
                throw IOException("Malformed chunked DNS-over-HTTPS chunk size.", e)
            }
        if (chunkSize < 0 || chunkSize > MAX_DNS_PACKET_LEN - totalBytes) {
            throw IOException("Chunked DNS-over-HTTPS response exceeds $MAX_DNS_PACKET_LEN bytes.")
        }
        if (chunkSize == 0) {
            var trailers = 0
            while (readHttpLine(input).isNotEmpty()) {
                trailers++
                if (trailers > MAX_DOH_HEADER_COUNT) {
                    throw IOException("Too many DNS-over-HTTPS chunk trailers.")
                }
            }
            return output.toByteArray()
        }
        output.write(readFully(input, chunkSize))
        totalBytes += chunkSize
        val cr = input.read()
        val lf = input.read()
        if (cr != '\r'.code || lf != '\n'.code) {
            throw IOException("Malformed chunked DNS-over-HTTPS body.")
        }
    }
}

private fun readBoundedBytes(input: InputStream, maxBytes: Int): ByteArray {
    val output = ByteArrayOutputStream()
    val buffer = ByteArray(4096)
    var remaining = maxBytes
    while (remaining > 0) {
        val read = input.read(buffer, 0, minOf(buffer.size, remaining))
        if (read < 0) return output.toByteArray()
        output.write(buffer, 0, read)
        remaining -= read
    }
    if (input.read() >= 0) {
        throw IOException("DNS-over-HTTPS response exceeds $maxBytes bytes.")
    }
    return output.toByteArray()
}

internal fun readFully(input: InputStream, length: Int): ByteArray {
    if (length !in 0..MAX_DNS_STREAM_FRAME_LEN) {
        throw IOException("Invalid DNS message length: $length")
    }
    val out = ByteArray(length)
    var offset = 0
    while (offset < length) {
        val read = input.read(out, offset, length - offset)
        if (read < 0) throw EOFException("Unexpected EOF while reading $length bytes.")
        offset += read
    }
    return out
}

private const val DNS_CONNECT_TIMEOUT_MS = 5_000
private const val DNS_READ_TIMEOUT_MS = 5_000
private const val MAX_DNS_PACKET_LEN = 65_507
private const val MAX_DNS_STREAM_FRAME_LEN = 65_535
private const val MAX_DOH_HEADER_LINE_BYTES = 8_192
private const val MAX_DOH_HEADER_COUNT = 64
private const val DOH_PATH = "/dns-query"
