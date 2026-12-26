package io.github.evokelektrique.tunnelforge

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Looper
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.ServerSocket
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

data class ProxyExposureInfo(
    val active: Boolean,
    val bindAddress: String,
    val displayAddress: String,
    val httpPort: Int,
    val socksPort: Int,
    val lanRequested: Boolean,
    val lanActive: Boolean,
    val warning: String? = null,
    val lanIpv6Address: String? = null,
) {
    fun displayAddresses(): List<String> {
        val addresses = linkedSetOf<String>()
        if (lanActive && displayAddress != LOOPBACK) {
            addresses += LOOPBACK
        }
        addresses += displayAddress
        if (lanActive && !lanIpv6Address.isNullOrBlank()) {
            addresses += lanIpv6Address
        }
        return addresses.toList()
    }

    fun endpointSummary(httpEnabled: Boolean = true, socksEnabled: Boolean = true): String {
        val hosts = displayAddresses()
        val endpoints = mutableListOf<String>()
        if (httpEnabled) {
            endpoints.add("HTTP ${hosts.joinToString(", ") { formatHostPort(it, httpPort) }}")
        }
        if (socksEnabled) {
            endpoints.add("SOCKS5 ${hosts.joinToString(", ") { formatHostPort(it, socksPort) }}")
        }
        val separator = if (hosts.size > 1) "; " else ", "
        return endpoints.joinToString(separator)
    }

    private fun formatHostPort(host: String, port: Int): String =
        if (host.contains(':') && !host.startsWith("[")) "[$host]:$port" else "$host:$port"

    fun listenerBindAddresses(ipv6LoopbackAvailable: Boolean = canBindIpv6Loopback()): List<String> {
        val addresses = linkedSetOf<String>()
        addresses += LOOPBACK
        if (ipv6LoopbackAvailable) {
            addresses += LOOPBACK_IPV6
        }
        if (lanActive && bindAddress != LOOPBACK && bindAddress != LOOPBACK_IPV6) {
            addresses += bindAddress
        }
        if (lanActive && !lanIpv6Address.isNullOrBlank()) {
            addresses += lanIpv6Address
        }
        return addresses.toList()
    }

    companion object {
        internal const val LOOPBACK = "127.0.0.1"
        internal const val LOOPBACK_IPV6 = "::1"

        private fun canBindIpv6Loopback(): Boolean =
            runCatching {
                ServerSocket().use { it.bind(InetSocketAddress(LOOPBACK_IPV6, 0)) }
            }.isSuccess

        fun inactive(
            httpPort: Int = 0,
            socksPort: Int = 0,
            lanRequested: Boolean = false,
        ): ProxyExposureInfo =
            ProxyExposureInfo(
                active = false,
                bindAddress = LOOPBACK,
                displayAddress = LOOPBACK,
                httpPort = httpPort,
                socksPort = socksPort,
                lanRequested = lanRequested,
                lanActive = false,
            )

        fun loopback(
            httpPort: Int,
            socksPort: Int,
            lanRequested: Boolean,
            warning: String? = null,
            active: Boolean = true,
        ): ProxyExposureInfo =
            ProxyExposureInfo(
                active = active,
                bindAddress = LOOPBACK,
                displayAddress = LOOPBACK,
                httpPort = httpPort,
                socksPort = socksPort,
                lanRequested = lanRequested,
                lanActive = false,
                warning = warning,
            )
    }
}

internal enum class ProxyInterfaceTransport {
    HOTSPOT,
    WIFI,
    ETHERNET,
    OTHER,
    CELLULAR,
}

internal data class ProxyInterfaceCandidate(
    val interfaceName: String,
    val address: String,
    val transport: ProxyInterfaceTransport,
    val isActive: Boolean = false,
    val isPrivateAddress: Boolean = false,
)

internal object ProxyExposurePlanner {
    const val LAN_UNAVAILABLE_WARNING =
        "LAN sharing is enabled, but no shareable local IPv4 is currently available."

    fun choose(
        httpPort: Int,
        socksPort: Int,
        lanRequested: Boolean,
        candidates: List<ProxyInterfaceCandidate>,
    ): ProxyExposureInfo {
        if (!lanRequested) {
            return ProxyExposureInfo.loopback(
                httpPort = httpPort,
                socksPort = socksPort,
                lanRequested = false,
            )
        }
        val shareable =
            candidates
                .asSequence()
                .filter(::isShareable)
                .sortedWith(
                    compareBy<ProxyInterfaceCandidate>(
                        { it.transport.rank() },
                        { if (it.isActive) 0 else 1 },
                        { if (it.isPrivateAddress) 0 else 1 },
                        { it.interfaceName },
                        { it.address },
                    ),
                ).toList()
        val chosenV4 = shareable.firstOrNull { !it.address.contains(':') }
        val chosenV6 = shareable.firstOrNull { it.address.contains(':') }
        val primary = chosenV4 ?: chosenV6
            ?: return ProxyExposureInfo.loopback(
                httpPort = httpPort,
                socksPort = socksPort,
                lanRequested = true,
                warning = LAN_UNAVAILABLE_WARNING,
            )
        val normalizedPrimary = primary.address.toIpLiteralOrNull() ?: primary.address
        val normalizedLanV6 = chosenV6?.address?.let { it.toIpv6LiteralOrNull() ?: it }
        return ProxyExposureInfo(
            active = true,
            bindAddress = normalizedPrimary,
            displayAddress = normalizedPrimary,
            httpPort = httpPort,
            socksPort = socksPort,
            lanRequested = true,
            lanActive = true,
            lanIpv6Address = normalizedLanV6,
        )
    }

    private fun isShareable(candidate: ProxyInterfaceCandidate): Boolean =
        when (candidate.transport) {
            ProxyInterfaceTransport.CELLULAR -> false
            else -> candidate.isPrivateAddress
        }

    private fun ProxyInterfaceTransport.rank(): Int =
        when (this) {
            ProxyInterfaceTransport.HOTSPOT -> 0
            ProxyInterfaceTransport.WIFI -> 1
            ProxyInterfaceTransport.ETHERNET -> 2
            ProxyInterfaceTransport.OTHER -> 3
            ProxyInterfaceTransport.CELLULAR -> 4
        }
}

class LanProxyAddressResolver(
    private val context: Context,
) {
    fun resolve(
        httpPort: Int,
        socksPort: Int,
        lanRequested: Boolean,
    ): ProxyExposureInfo =
        ProxyExposurePlanner.choose(
            httpPort = httpPort,
            socksPort = socksPort,
            lanRequested = lanRequested,
            candidates = collectCandidates(),
        )

    internal fun collectCandidates(): List<ProxyInterfaceCandidate> {
        val connectivity = context.getSystemService(ConnectivityManager::class.java)
        val activeNetwork = connectivity?.activeNetwork
        val activeCaps = activeNetwork?.let { connectivity.getNetworkCapabilities(it) }
        val activeIsVpn = activeCaps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        val activePhysicalNetwork =
            if (activeNetwork != null && !activeIsVpn) {
                activeNetwork
            } else {
                ActiveNetworkMonitor.activePhysicalNetworkOrNull()
            }
        val activeInterface =
            activePhysicalNetwork?.let { network ->
                connectivity?.getLinkProperties(network)?.interfaceName
            }
        val metadataByInterface = linkedMapOf<String, ProxyInterfaceMetadata>()
        if (connectivity != null) {
            val candidateNetworks = LinkedHashMap<Long, Network>()
            for (network in ActiveNetworkMonitor.snapshotTrackedPhysicalNetworks()) {
                candidateNetworks.putIfAbsent(network.networkHandle, network)
            }
            if (activeNetwork != null && !activeIsVpn) {
                candidateNetworks.putIfAbsent(activeNetwork.networkHandle, activeNetwork)
            }
            if (candidateNetworks.isEmpty() && activeIsVpn) {
                for (network in probeNonVpnNetworks(connectivity)) {
                    candidateNetworks.putIfAbsent(network.networkHandle, network)
                }
            }
            for (network in candidateNetworks.values) {
                val capabilities = connectivity.getNetworkCapabilities(network) ?: continue
                if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                val linkProperties = connectivity.getLinkProperties(network) ?: continue
                recordNetworkLinkMetadata(
                    linkProperties = linkProperties,
                    capabilities = capabilities,
                    activeInterface = activeInterface,
                    metadataByInterface = metadataByInterface,
                )
            }
        }
        return collectInterfaceCandidates(activeInterface, metadataByInterface)
    }

    private fun probeNonVpnNetworks(connectivity: ConnectivityManager): List<Network> {
        // Avoid blocking the UI thread if called synchronously from main looper.
        if (Looper.myLooper() == Looper.getMainLooper()) return emptyList()
        val found = ConcurrentHashMap<Long, Network>()
        val firstSeen = CountDownLatch(1)
        val callback =
            object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    found[network.networkHandle] = network
                    firstSeen.countDown()
                }
            }
        val request =
            NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
        return try {
            connectivity.registerNetworkCallback(request, callback)
            try {
                firstSeen.await(100, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
            found.values.toList()
        } catch (_: Exception) {
            emptyList()
        } finally {
            runCatching { connectivity.unregisterNetworkCallback(callback) }
        }
    }

    private fun recordNetworkLinkMetadata(
        linkProperties: LinkProperties,
        capabilities: NetworkCapabilities,
        activeInterface: String?,
        metadataByInterface: MutableMap<String, ProxyInterfaceMetadata>,
    ) {
        val interfaceName = linkProperties.interfaceName ?: return
        val transport = resolveTransport(interfaceName, capabilities)
        if (!interfaceName.isIgnoredProxyLanInterface()) {
            val metadata =
                metadataByInterface.getOrPut(interfaceName) {
                    ProxyInterfaceMetadata(
                        transport = transport,
                        isActive = interfaceName == activeInterface,
                    )
                }
            metadata.isActive = metadata.isActive || interfaceName == activeInterface
            for (linkAddress in linkProperties.linkAddresses) {
                when (val address = linkAddress.address) {
                    is Inet4Address -> {
                        if (!address.isUsableProxyLanAddress()) continue
                        metadata.addresses.add(address.hostAddress ?: continue)
                    }
                    is Inet6Address -> {
                        if (!address.isUsableProxyLanIpv6Address()) continue
                        val clean = address.address.toRfc5952Ipv6Literal()
                        metadata.addresses.add(clean)
                    }
                }
            }
        }
        // Tag CLAT stacked interfaces (e.g. v4-rmnet_data0) with parent network transport so CGNAT/RFC1918 cellular IPs are never treated as LAN.
        val stacked =
            try {
                @Suppress("UNCHECKED_CAST")
                linkProperties.javaClass.getMethod("getStackedLinks").invoke(linkProperties) as? List<LinkProperties>
            } catch (_: Exception) {
                null
            }
        stacked?.forEach { stackedLp ->
            recordNetworkLinkMetadata(stackedLp, capabilities, activeInterface, metadataByInterface)
        }
        if (transport == ProxyInterfaceTransport.CELLULAR) {
            val stackedV4Name = "v4-$interfaceName"
            if (!stackedV4Name.isIgnoredProxyLanInterface()) {
                metadataByInterface.putIfAbsent(
                    stackedV4Name,
                    ProxyInterfaceMetadata(transport = transport, isActive = false),
                )
            }
        }
    }

    private fun collectInterfaceCandidates(
        activeInterface: String?,
        metadataByInterface: Map<String, ProxyInterfaceMetadata>,
    ): List<ProxyInterfaceCandidate> {
        val out = mutableListOf<ProxyInterfaceCandidate>()
        val seen = mutableSetOf<String>()
        for ((interfaceName, metadata) in metadataByInterface) {
            for (address in metadata.addresses) {
                addCandidate(
                    out = out,
                    seen = seen,
                    interfaceName = interfaceName,
                    address = address,
                    transport = metadata.transport,
                    isActive = metadata.isActive,
                    isPrivateAddress = isPrivateLanIp(address),
                )
            }
        }
        val interfaces =
            try {
                val enumeration = NetworkInterface.getNetworkInterfaces() ?: return out
                Collections.list(enumeration)
            } catch (_: Exception) {
                emptyList()
            }
        for (networkInterface in interfaces) {
            val interfaceName = networkInterface.name ?: continue
            if (interfaceName.isIgnoredProxyLanInterface()) continue
            try {
                if (!networkInterface.isUp || networkInterface.isLoopback) continue
            } catch (_: Exception) {
                continue
            }
            val transport =
                metadataByInterface[interfaceName]?.transport
                    ?: resolveTransport(interfaceName, capabilities = null)
            for (inetAddress in Collections.list(networkInterface.inetAddresses)) {
                when (inetAddress) {
                    is Inet4Address -> {
                        if (!inetAddress.isUsableProxyLanAddress()) continue
                        addCandidate(
                            out = out,
                            seen = seen,
                            interfaceName = interfaceName,
                            address = inetAddress.hostAddress ?: continue,
                            transport = transport,
                            isActive = interfaceName == activeInterface,
                            isPrivateAddress = inetAddress.isSiteLocalAddress,
                        )
                    }
                    is Inet6Address -> {
                        if (!inetAddress.isUsableProxyLanIpv6Address()) continue
                        val clean = inetAddress.address.toRfc5952Ipv6Literal()
                        addCandidate(
                            out = out,
                            seen = seen,
                            interfaceName = interfaceName,
                            address = clean,
                            transport = transport,
                            isActive = interfaceName == activeInterface,
                            isPrivateAddress = inetAddress.isUlaIpv6(),
                        )
                    }
                }
            }
        }
        return out
    }

    private fun addCandidate(
        out: MutableList<ProxyInterfaceCandidate>,
        seen: MutableSet<String>,
        interfaceName: String,
        address: String,
        transport: ProxyInterfaceTransport,
        isActive: Boolean,
        isPrivateAddress: Boolean,
    ) {
        val key = "$interfaceName/$address"
        if (!seen.add(key)) return
        out +=
            ProxyInterfaceCandidate(
                interfaceName = interfaceName,
                address = address,
                transport = transport,
                isActive = isActive,
                isPrivateAddress = isPrivateAddress,
            )
    }
}

private data class ProxyInterfaceMetadata(
    val transport: ProxyInterfaceTransport,
    var isActive: Boolean,
    val addresses: MutableSet<String> = linkedSetOf(),
)

internal fun resolveTransport(
    interfaceName: String,
    capabilities: NetworkCapabilities?,
): ProxyInterfaceTransport {
    if (interfaceName.isHotspotProxyLanInterface()) return ProxyInterfaceTransport.HOTSPOT
    if (capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true) {
        return ProxyInterfaceTransport.WIFI
    }
    if (capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true) {
        return ProxyInterfaceTransport.ETHERNET
    }
    if (capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true) {
        return ProxyInterfaceTransport.CELLULAR
    }
    return when {
        interfaceName.isWifiProxyLanInterface() -> ProxyInterfaceTransport.WIFI
        interfaceName.isEthernetProxyLanInterface() -> ProxyInterfaceTransport.ETHERNET
        interfaceName.isCellularProxyLanInterface() -> ProxyInterfaceTransport.CELLULAR
        else -> ProxyInterfaceTransport.OTHER
    }
}

private fun Inet4Address.isUsableProxyLanAddress(): Boolean =
    !isAnyLocalAddress && !isLoopbackAddress && !isLinkLocalAddress

private fun Inet6Address.isUsableProxyLanIpv6Address(): Boolean =
    !isAnyLocalAddress && !isLoopbackAddress && !isLinkLocalAddress && !isMulticastAddress

private fun Inet6Address.isUlaIpv6(): Boolean {
    val bytes = address
    return bytes.size == 16 && (bytes[0].toInt() and 0xfe) == 0xfc
}

private fun isPrivateLanIp(address: String): Boolean {
    if (address.contains(':')) {
        val bytes = address.toIpv6BytesOrNull() ?: return false
        return (bytes[0].toInt() and 0xfe) == 0xfc
    }
    return isPrivateIpv4(address)
}

private fun isPrivateIpv4(address: String): Boolean =
    address.startsWith("10.") ||
        address.startsWith("192.168.") ||
        address.startsWith("172.16.") ||
        address.startsWith("172.17.") ||
        address.startsWith("172.18.") ||
        address.startsWith("172.19.") ||
        address.startsWith("172.20.") ||
        address.startsWith("172.21.") ||
        address.startsWith("172.22.") ||
        address.startsWith("172.23.") ||
        address.startsWith("172.24.") ||
        address.startsWith("172.25.") ||
        address.startsWith("172.26.") ||
        address.startsWith("172.27.") ||
        address.startsWith("172.28.") ||
        address.startsWith("172.29.") ||
        address.startsWith("172.30.") ||
        address.startsWith("172.31.")

private fun String.isIgnoredProxyLanInterface(): Boolean {
    val normalized = lowercase()
    return normalized == "lo" ||
        normalized.startsWith("tun") ||
        normalized.startsWith("ppp") ||
        normalized.startsWith("ipsec") ||
        normalized.startsWith("wg") ||
        normalized.startsWith("tap") ||
        normalized.startsWith("clat") ||
        normalized.startsWith("dummy")
}

private fun String.isHotspotProxyLanInterface(): Boolean {
    val normalized = lowercase()
    return normalized.startsWith("ap") ||
        normalized.startsWith("swlan") ||
        normalized.startsWith("rndis")
}

private fun String.isWifiProxyLanInterface(): Boolean {
    val normalized = lowercase()
    return normalized.startsWith("wlan") || normalized.startsWith("wifi")
}

private fun String.isEthernetProxyLanInterface(): Boolean {
    val normalized = lowercase()
    return normalized.startsWith("eth")
}

private fun String.isCellularProxyLanInterface(): Boolean {
    val normalized = lowercase().removePrefix("v4-")
    return normalized.startsWith("rmnet") ||
        normalized.startsWith("ccmni") ||
        normalized.startsWith("pdp") ||
        normalized.startsWith("seth_lte") ||
        normalized.startsWith("wwan") ||
        normalized.startsWith("epdg") ||
        normalized.startsWith("radio")
}
