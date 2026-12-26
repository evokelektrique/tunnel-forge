package io.github.evokelektrique.tunnelforge

import android.content.Context
import android.util.Log

internal data class StartedLocalProxy(
    val runtime: LocalProxyRuntime,
    val effectiveConfig: ProxyRuntimeConfig,
    val effectiveExposure: ProxyExposureInfo,
    val portsChanged: Boolean,
)

/**
 * Shared local proxy bootstrap & teardown host used by both VPN Tunnel and Local Proxy Only modes.
 * Owns LAN exposure resolution, port allocation, runtime lifecycle, and exposure event emission.
 */
internal class LocalProxyHost(
    private val exposureResolver: (Int, Int, Boolean) -> ProxyExposureInfo,
    private val bindFailure: (Int, List<String>) -> Exception? = ProxyPortAllocator::bindFailure,
    private val emitExposure: (ProxyExposureInfo) -> Unit = { VpnTunnelEvents.emitProxyExposureChanged(it) },
    private val logger: (Int, String) -> Unit = { _, _ -> },
) {
    constructor(
        context: Context,
        logger: (Int, String) -> Unit,
    ) : this(
        exposureResolver = { httpPort, socksPort, lanRequested ->
            LanProxyAddressResolver(context).resolve(
                httpPort = httpPort,
                socksPort = socksPort,
                lanRequested = lanRequested,
            )
        },
        logger = logger,
    )

    private val lifecycleLock = Any()
    private var generation = 0L

    @Volatile
    private var activeRuntime: LocalProxyRuntime? = null

    @Volatile
    private var activeConfig: ProxyRuntimeConfig? = null

    fun activeRuntime(): LocalProxyRuntime? = activeRuntime

    fun activeConfig(): ProxyRuntimeConfig? = activeConfig

    @Throws(IllegalStateException::class)
    fun start(
        requestedConfig: ProxyRuntimeConfig,
        runtimeFactory: (ProxyRuntimeConfig, ProxyExposureInfo) -> LocalProxyRuntime,
    ): StartedLocalProxy {
        val startGen = synchronized(lifecycleLock) { ++generation }
        val exposure =
            exposureResolver(
                requestedConfig.httpPort,
                requestedConfig.socksPort,
                requestedConfig.allowLanConnections,
            )
        val bindHosts = exposure.listenerBindAddresses()
        val ipv6LoopbackAvailable = ProxyExposureInfo.LOOPBACK_IPV6 in bindHosts
        if (!ipv6LoopbackAvailable) {
            logger(Log.WARN, "IPv6 loopback unavailable, using IPv4 loopback only.")
        }
        var lastFailure: Exception? = null
        val portSelection =
            ProxyPortAllocator.choosePreferredThenRandom(
                requestedConfig.httpPort,
                requestedConfig.socksPort,
                bindHosts,
            ) { port, hosts ->
                val failure = bindFailure(port, hosts)
                if (failure != null) lastFailure = failure
                failure == null
            } ?: throw IllegalStateException(
                "Couldn't start local proxy listeners: no available HTTP/SOCKS5 ports after ${ProxyPortAllocator.RANDOM_CHECKS} random checks." +
                    (lastFailure?.let { " ${sanitizeLogMessage(it.toString())}" } ?: ""),
                lastFailure,
            )
        val effectiveConfig =
            requestedConfig.copy(
                httpPort = portSelection.httpPort,
                socksPort = portSelection.socksPort,
            )
        val effectiveExposure =
            exposure.copy(
                httpPort = portSelection.httpPort,
                socksPort = portSelection.socksPort,
                ipv6LoopbackAvailable = ipv6LoopbackAvailable,
            )
        val portsChanged = portSelection.differsFrom(requestedConfig.httpPort, requestedConfig.socksPort)
        if (portSelection.randomFallbackUsed) {
            logger(
                Log.WARN,
                "Default proxy ports unavailable; selected random fallback ports requestedHttp=${requestedConfig.httpPort} requestedSocks=${requestedConfig.socksPort} http=${portSelection.httpPort} socks=${portSelection.socksPort}",
            )
        } else if (portsChanged) {
            logger(
                Log.WARN,
                "Proxy listener ports changed requestedHttp=${requestedConfig.httpPort} requestedSocks=${requestedConfig.socksPort} http=${portSelection.httpPort} socks=${portSelection.socksPort}",
            )
        }
        val runtime = runtimeFactory(effectiveConfig, effectiveExposure)
        try {
            runtime.start()
            val aborted =
                synchronized(lifecycleLock) {
                    if (generation != startGen) {
                        true
                    } else {
                        activeRuntime = runtime
                        activeConfig = effectiveConfig
                        false
                    }
                }
            if (aborted) {
                runCatching { runtime.stop() }
                throw IllegalStateException("Local proxy was stopped while starting.")
            }
            emitExposure(effectiveExposure)
            effectiveExposure.warning?.let { warning -> logger(Log.WARN, warning) }
            logger(Log.INFO, "Local proxy ready ${runtime.endpointSummary()}")
            return StartedLocalProxy(
                runtime = runtime,
                effectiveConfig = effectiveConfig,
                effectiveExposure = effectiveExposure,
                portsChanged = portsChanged,
            )
        } catch (e: IllegalStateException) {
            throw e
        } catch (e: Exception) {
            runCatching { runtime.stop() }
            throw IllegalStateException(
                "Couldn't start local proxy listeners: ${e.message ?: e.javaClass.simpleName}",
                e,
            )
        }
    }

    fun stop(fallbackConfig: ProxyRuntimeConfig? = activeConfig) {
        val runtime =
            synchronized(lifecycleLock) {
                generation++
                val captured = activeRuntime
                activeRuntime = null
                activeConfig = null
                captured
            }
        if (runtime != null) {
            runCatching { runtime.stop() }
        }
        emitExposure(
            ProxyExposureInfo.inactive(
                httpPort = fallbackConfig?.httpPort ?: 0,
                socksPort = fallbackConfig?.socksPort ?: 0,
                lanRequested = fallbackConfig?.allowLanConnections ?: false,
            ),
        )
    }
}
