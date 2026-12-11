package io.github.evokelektrique.tunnelforge

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.system.OsConstants
import android.util.Log
import androidx.annotation.Keep
import androidx.core.app.NotificationCompat
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * Thin Android [VpnService] adapter for VPN Tunnel mode.
 *
 * Delegates session lifecycle, network recovery, negotiation, and snapshot state to
 * [TunnelSessionSupervisor], supplying [VpnTunDataplane] (TUN + kill-switch + manual DNS bridge +
 * local proxy) across the [TunnelDataplane] seam.
 */
@Keep
class TunnelVpnService : VpnService() {
    private val mainHandler = Handler(Looper.getMainLooper())
    private val notificationLock = Any()

    @Volatile
    private var foregroundNotificationActive = false

    private val pendingStopSelfRunnable =
        Runnable {
            if (!supervisor.hasActiveSession()) {
                runCatching { stopSelf() }.onFailure { AppLog.e(TAG, "stopSelf after tunnel", it) }
            }
        }

    private val proxyHost by lazy {
        LocalProxyHost(
            context = this,
            logger = { level, message ->
                VpnTunnelEvents.emitEngineLog(
                    level,
                    TAG,
                    "${TunnelSessionSupervisor.prefixAttempt(supervisor.currentAttemptId())}$message",
                )
            },
        )
    }

    private val dataplane by lazy { VpnTunDataplane() }

    private val supervisor: TunnelSessionSupervisor by lazy {
        TunnelSessionSupervisor(
            host =
                object : TunnelSessionHost {
                    override val connectionMode: String = VpnContract.MODE_VPN_TUNNEL
                    override val logTag: String = TAG
                    override val connectingDetailTemplate: (String) -> String = { label ->
                        "Connecting to ${label.ifEmpty { "VPN" }}..."
                    }
                    override val restoringSnapshotDetail: String = "Restoring active VPN tunnel session..."

                    override fun createNetworkPort(onTransition: (NetworkTransitionEvent) -> Unit): TunnelNetworkPort =
                        ActiveNetworkMonitorPort(ActiveNetworkMonitor(this@TunnelVpnService, onTransition))

                    override fun emitState(
                        attemptId: String,
                        state: String,
                        detail: String,
                        failure: Map<String, Any>?,
                    ) {
                        VpnTunnelEvents.emit(
                            state,
                            detail,
                            attemptId,
                            failure,
                            tunnelIpStack = supervisor.currentTunnelIpStack,
                        )
                    }

                    override fun emitEngineLog(level: Int, message: String) {
                        VpnTunnelEvents.emitEngineLog(level, TAG, message)
                    }

                    override fun updateNotificationForState(state: String, customText: String?) {
                        val text =
                            customText
                                ?: when (state) {
                                    VpnContract.TUNNEL_CONNECTED -> connectedNotificationText()
                                    VpnContract.TUNNEL_WAITING_FOR_NETWORK ->
                                        AppLocaleSupport.getString(
                                            this@TunnelVpnService,
                                            R.string.vpn_notification_waiting_network,
                                        )
                                    VpnContract.TUNNEL_RECONNECTING ->
                                        AppLocaleSupport.getString(
                                            this@TunnelVpnService,
                                            R.string.vpn_notification_reconnecting,
                                        )
                                    else ->
                                        AppLocaleSupport.getString(
                                            this@TunnelVpnService,
                                            R.string.vpn_notification_connecting,
                                        )
                                }
                        updateForegroundNotification(text)
                    }

                    override fun showStalledReconnectAlert(profileLabel: String) {
                        TunnelDisconnectNotification.showStalledReconnect(this@TunnelVpnService, profileLabel)
                    }

                    override fun cancelReconnectAlert() {
                        TunnelDisconnectNotification.cancelReconnectAlert(this@TunnelVpnService)
                    }

                    override fun cancelAllDisconnectAlerts() {
                        TunnelDisconnectNotification.cancelAll(this@TunnelVpnService)
                    }

                    override fun postDisconnectAlert(
                        exitCode: Int,
                        detail: String,
                        failure: Map<String, Any>?,
                        profileLabel: String,
                        wasConnected: Boolean,
                        userStopRequested: Boolean,
                    ) {
                        if (!TunnelDisconnectNotification.shouldPostDisconnectAlert(
                                userStopRequested = userStopRequested,
                                hasEverConnected = wasConnected,
                                isAppForeground = AppForegroundTracker.isForeground(),
                            )
                        ) {
                            return
                        }
                        TunnelDisconnectNotification.show(
                            context = this@TunnelVpnService,
                            detail = detail,
                            failure = failure,
                            profileLabel = profileLabel,
                            exitCode = exitCode,
                            wasConnected = wasConnected,
                        )
                    }

                    override fun onSessionFinalized(attemptId: String, worker: Thread, shouldStopService: Boolean) {
                        if (shouldStopService && !supervisor.hasActiveSession()) {
                            mainHandler.post {
                                if (!supervisor.hasActiveSession()) {
                                    runCatching { stopForegroundNotification() }
                                    schedulePendingStopSelf()
                                }
                            }
                        }
                    }

                    override fun runServerDnsDiagnostics(attemptId: String, server: String) {
                        TunnelSessionSupervisor.emitServerDnsDiagnostics(attemptId, server) { level, message ->
                            VpnTunnelEvents.emitEngineLog(level, TAG, message)
                        }
                    }
                },
            nativePort =
                VpnBridgeTunnelNativePort(
                    socketProtectionEnabled = true,
                    nativeLibraryDirProvider = { applicationInfo.nativeLibraryDir },
                    tag = TAG,
                ),
            dataplane = dataplane,
        )
    }

    private fun cancelPendingStopSelf() {
        mainHandler.removeCallbacks(pendingStopSelfRunnable)
    }

    private fun schedulePendingStopSelf() {
        mainHandler.removeCallbacks(pendingStopSelfRunnable)
        mainHandler.postDelayed(pendingStopSelfRunnable, 300L)
    }

    override fun onCreate() {
        super.onCreate()
        instance = this
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        supervisor.markTaskRemovedIfActive()
        super.onTaskRemoved(rootIntent)
    }

    override fun onRevoke() {
        cancelPendingStopSelf()
        val reported = supervisor.handleSystemTermination(revoked = true)
        if (reported) {
            stopForegroundNotification()
        } else {
            VpnTunnelEvents.emitEngineLog(
                Log.WARN,
                TAG,
                "${TunnelSessionSupervisor.prefixAttempt(supervisor.currentAttemptId())}VPN disconnect reason=revoked_by_android (no active session)",
            )
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        cancelPendingStopSelf()
        val batteryAttemptId = supervisor.lastAttemptId()
        val reported =
            supervisor.handleSystemTermination(revoked = false) { attemptId ->
                BatteryOptimizationDiagnostics.emitForVpnEvent(
                    context = this,
                    tag = TAG,
                    attemptPrefix = TunnelSessionSupervisor.prefixAttempt(attemptId.ifEmpty { batteryAttemptId }),
                    stage = "vpn_destroy",
                )
            }
        if (!reported && batteryAttemptId.isNotEmpty()) {
            BatteryOptimizationDiagnostics.emitForVpnEvent(
                context = this,
                tag = TAG,
                attemptPrefix = TunnelSessionSupervisor.prefixAttempt(batteryAttemptId),
                stage = "vpn_destroy",
            )
        }
        synchronized(notificationLock) {
            foregroundNotificationActive = false
        }
        instance = null
        super.onDestroy()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                cancelPendingStopSelf()
                val attemptId = TunnelLaunchConfig.extractAttemptId(intent)
                VpnTunnelEvents.emitEngineLog(
                    Log.INFO,
                    TAG,
                    "${TunnelSessionSupervisor.prefixAttempt(attemptId)}ACTION_STOP: tearing down tunnel",
                )
                if (supervisor.handleAppStop(attemptId) || !supervisor.hasActiveSession()) {
                    stopForegroundNotification()
                    stopSelf()
                }
                return START_NOT_STICKY
            }

            ACTION_START -> {
                cancelPendingStopSelf()
                startForegroundWithType(
                    buildNotification(AppLocaleSupport.getString(this, R.string.vpn_notification_connecting)),
                )
                val attemptId = TunnelLaunchConfig.extractAttemptId(intent)
                val config = TunnelLaunchConfig.fromIntent(intent)
                val validationError = config?.validationError()
                if (config == null || validationError != null) {
                    val detail = validationError ?: "Invalid tunnel arguments from the app."
                    VpnTunnelEvents.emitEngineLog(
                        Log.ERROR,
                        TAG,
                        "${TunnelSessionSupervisor.prefixAttempt(attemptId)}ACTION_START rejected: $detail",
                    )
                    VpnTunnelEvents.emit(VpnContract.TUNNEL_FAILED, detail, attemptId)
                    stopForegroundNotification()
                    stopSelf()
                    return START_NOT_STICKY
                }
                if (VpnService.prepare(this) != null) {
                    val detail = "VPN permission is required before connecting."
                    VpnTunnelEvents.emit(VpnContract.TUNNEL_FAILED, detail, attemptId)
                    stopForegroundNotification()
                    stopSelf()
                    return START_NOT_STICKY
                }
                BatteryOptimizationDiagnostics.emitForVpnEvent(
                    context = this,
                    tag = TAG,
                    attemptPrefix = TunnelSessionSupervisor.prefixAttempt(attemptId),
                    stage = "vpn_start",
                )
                supervisor.startSession(config = config, attemptId = attemptId, threadName = "vpn-tunnel-supervisor")
                return START_NOT_STICKY
            }

            else -> {
                if (!supervisor.hasActiveSession()) {
                    stopSelf()
                }
                return START_NOT_STICKY
            }
        }
    }

    private inner class VpnTunDataplane : TunnelDataplane {
        @Volatile
        private var tunInterface: ParcelFileDescriptor? = null

        @Volatile
        private var blockingTunInterface: ParcelFileDescriptor? = null

        @Volatile
        private var vpnDnsPacketBridge: VpnDnsPacketBridge? = null

        @Volatile
        private var engineThread: Thread? = null

        @Volatile
        private var activeAttemptCtx: TunnelDataplaneAttemptContext? = null

        override fun onBeforeAttempt(config: TunnelLaunchConfig, hasEverConnected: Boolean, attemptId: String): TunnelAttemptOutcome? {
            if (prepare(this@TunnelVpnService) != null) {
                return TunnelAttemptOutcome(
                    kind = TunnelAttemptOutcomeKind.FATAL_FAILURE,
                    detail = "VPN permission was revoked.",
                    failure = VpnAndroidFailure.map(VpnAndroidFailure.CODE_VPN_PERMISSION_REVOKED),
                )
            }
            if (hasEverConnected) {
                activateBlockingTun(attemptId, allowDirectLan = config.allowDirectLan)
            }
            return null
        }

        override fun runAttempt(ctx: TunnelDataplaneAttemptContext): TunnelAttemptOutcome {
            val prefix = TunnelSessionSupervisor.prefixAttempt(ctx.attemptId)
            val negotiated = ctx.negotiated
            val config = ctx.config
            val addressForTun = negotiated.clientIpv4String ?: TUN_LOCAL_IPV4

            val builderDnsServers =
                tunDnsServersForBuilder(
                    dnsAutomatic = config.dnsAutomatic,
                    automaticDnsServers = negotiated.automaticDnsServers,
                    hasIpv4 = negotiated.haveIpv4,
                    hasIpv6 = negotiated.haveIpv6,
                )
            if ((config.dnsAutomatic && builderDnsServers.isEmpty()) ||
                (!config.dnsAutomatic && negotiated.manualDnsServers.isEmpty())
            ) {
                val msg =
                    when {
                        !config.dnsAutomatic -> "Manual DNS requires at least one DNS server."
                        !negotiated.haveIpv4 && negotiated.haveIpv6 -> "IPv6-only tunnel did not receive an IPv6 DNS server."
                        else -> "PPP negotiation did not provide any DNS servers."
                    }
                return TunnelAttemptOutcome(TunnelAttemptOutcomeKind.FATAL_FAILURE, msg)
            }

            if (!config.dnsAutomatic) {
                val dnsLogger = { level: Int, message: String ->
                    VpnTunnelEvents.emitEngineLog(level, TAG, "$prefix$message")
                }
                vpnDnsPacketBridge =
                    VpnDnsPacketBridge(
                        virtualDnsIpv4 = if (negotiated.haveIpv4) MANUAL_DNS_VIRTUAL_IPV4 else "",
                        virtualDnsIpv6 = if (negotiated.haveIpv6) MANUAL_DNS_VIRTUAL_IPV6 else null,
                        exchangeClient =
                            DirectDnsExchangeClient(
                                servers = negotiated.manualDnsServers,
                                logger = dnsLogger,
                                socketProtector = serviceDnsSocketProtector(),
                                physicalHasIpv4 = { ctx.network.hasUsableIpv4() },
                                physicalHasIpv6 = { ctx.network.hasUsableIpv6() },
                                tunnelHasIpv4 = negotiated.haveIpv4,
                                tunnelHasIpv6 = negotiated.haveIpv6,
                            ),
                        logger = dnsLogger,
                    ).also { it.start() }
                val rc4 =
                    VpnBridge.nativeSetVpnDnsInterceptIpv4(if (negotiated.haveIpv4) MANUAL_DNS_VIRTUAL_IPV4 else null)
                val rc6 =
                    VpnBridge.nativeSetVpnDnsInterceptIpv6(if (negotiated.haveIpv6) MANUAL_DNS_VIRTUAL_IPV6 else null)
                if (rc4 != 0 || rc6 != 0) {
                    closeLiveDataplane()
                    return TunnelAttemptOutcome(TunnelAttemptOutcomeKind.FATAL_FAILURE, "Manual DNS intercept setup failed.")
                }
            } else {
                VpnBridge.nativeSetVpnDnsInterceptIpv4(null)
                VpnBridge.nativeSetVpnDnsInterceptIpv6(null)
            }

            val effectiveInclusive =
                effectiveInclusivePackages(
                    splitTunnelEnabled = config.splitTunnelEnabled,
                    splitTunnelMode = config.splitTunnelMode,
                    inclusivePackages = config.inclusivePackages,
                    selfPackageName = packageName,
                )
            val effectiveExclusive =
                effectiveExclusivePackages(
                    splitTunnelEnabled = config.splitTunnelEnabled,
                    splitTunnelMode = config.splitTunnelMode,
                    exclusivePackages = config.exclusivePackages,
                    selfPackageName = packageName,
                )

            val clientIpv6 = negotiated.clientIpv6String
            val hasIpv4 = negotiated.haveIpv4
            val hasIpv6 = negotiated.haveIpv6 && clientIpv6 != null
            val builder =
                Builder()
                    .setSession(getString(R.string.vpn_session_name))
                    .setMtu(negotiated.effectiveMtu)
            if (hasIpv4) {
                builder.addAddress(addressForTun, 32)
                builder.allowFamily(OsConstants.AF_INET)
            }
            if (hasIpv6) {
                builder.addAddress(clientIpv6, negotiated.prefixLen6)
                builder.allowFamily(OsConstants.AF_INET6)
            }
            for (dnsServer in builderDnsServers) {
                builder.addDnsServer(dnsServer)
            }
            val parsedDnsServers =
                builderDnsServers.mapNotNull { ip ->
                    runCatching { InetAddress.getByName(ip) }.getOrNull()
                }
            val routePlan =
                VpnRoutePlanner.planRoutes(
                    hasIpv4 = hasIpv4,
                    hasIpv6 = hasIpv6,
                    allowDirectLan = config.allowDirectLan,
                    supportsExcludeRoute = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU,
                    vpnDnsServers = parsedDnsServers,
                    excludedServerPeers = resolveVpnServerPeers(config.server, negotiated.peerAddress),
                )
            applyRoutePlan(builder, routePlan)
            if (config.splitTunnelEnabled && config.splitTunnelMode == VpnContract.SPLIT_TUNNEL_MODE_INCLUSIVE) {
                for (pkg in effectiveInclusive) {
                    try {
                        builder.addAllowedApplication(pkg)
                    } catch (_: PackageManager.NameNotFoundException) {
                        throw IllegalArgumentException("Package not installed: $pkg")
                    }
                }
            } else if (config.splitTunnelEnabled && config.splitTunnelMode == VpnContract.SPLIT_TUNNEL_MODE_EXCLUSIVE) {
                for (pkg in effectiveExclusive) {
                    try {
                        builder.addDisallowedApplication(pkg)
                    } catch (_: PackageManager.NameNotFoundException) {
                        throw IllegalArgumentException("Package not installed: $pkg")
                    }
                }
            }

            val livePfd = builder.establish() ?: throw IllegalStateException("TUN establish() returned null")
            val oldLive = tunInterface
            val oldBlocking = blockingTunInterface
            tunInterface = livePfd
            blockingTunInterface = null
            closePfdQuietly(oldBlocking)
            closePfdQuietly(oldLive)

            if (ctx.isStopRequested() || !ctx.isAttemptCurrent()) {
                return TunnelAttemptOutcome(TunnelAttemptOutcomeKind.CLEAN_STOP, "Stopped by app")
            }

            VpnTunnelEvents.emitEngineLog(
                Log.INFO,
                TAG,
                "${prefix}TUN established stack=${negotiated.tunnelIpStack} mtu=${negotiated.effectiveMtu} directLan=${config.allowDirectLan}; starting loop",
            )
            engineThread = ctx.worker
            activeAttemptCtx = ctx
            val code =
                try {
                    VpnBridge.nativeStartLoop(livePfd.fd)
                } finally {
                    if (engineThread === ctx.worker) engineThread = null
                    if (activeAttemptCtx === ctx) activeAttemptCtx = null
                }
            VpnTunnelEvents.emitEngineLog(Log.DEBUG, TAG, "${prefix}nativeStartLoop exited with code=$code")

            if (ctx.isStopRequested() || !ctx.isAttemptCurrent()) {
                return TunnelAttemptOutcome(TunnelAttemptOutcomeKind.CLEAN_STOP, "Stopped by app")
            }
            val interrupt = ctx.networkInterruptEvent()
            if (code != VpnBridge.EXIT_PEER_CLOSED &&
                (interrupt != null ||
                    code == VpnBridge.EXIT_NETWORK_LOST ||
                    code == VpnBridge.EXIT_PEER_UNREACHABLE)
            ) {
                val effectiveCode =
                    if (code == VpnBridge.EXIT_NETWORK_LOST || code == VpnBridge.EXIT_PEER_UNREACHABLE) {
                        code
                    } else {
                        VpnBridge.EXIT_NETWORK_LOST
                    }
                return TunnelAttemptOutcome(
                    kind = TunnelAttemptOutcomeKind.RECOVERABLE_DISCONNECT,
                    detail = TunnelSessionSupervisor.tunnelExitDetail(effectiveCode),
                    failure = VpnBridge.failure(effectiveCode),
                    exitCode = effectiveCode,
                )
            }
            if (code != 0) {
                val failure = VpnBridge.failure(code)
                val detail = TunnelSessionSupervisor.tunnelExitDetail(code)
                return if (!TunnelReconnectPolicy.isTerminalFailure(code, failure)) {
                    TunnelAttemptOutcome(TunnelAttemptOutcomeKind.RECOVERABLE_DISCONNECT, detail, failure, exitCode = code)
                } else {
                    TunnelAttemptOutcome(TunnelAttemptOutcomeKind.FATAL_FAILURE, detail, failure, exitCode = code)
                }
            }
            return TunnelAttemptOutcome(TunnelAttemptOutcomeKind.CLEAN_STOP, "Disconnected by peer or tunnel closed")
        }

        override fun teardownAttempt(preserveKillSwitch: Boolean) {
            if (preserveKillSwitch) {
                activateBlockingTun(
                    supervisor.currentAttemptId(),
                    allowDirectLan = supervisor.currentConfig()?.allowDirectLan == true,
                )
            }
            prepareShutdown("teardown attempt")
            closeTunInterfaceOnly()
            if (!preserveKillSwitch) {
                closeBlockingTunInterfaceOnly()
            }
        }

        override fun prepareShutdown(stopReason: String) {
            runCatching { vpnDnsPacketBridge?.close() }
            vpnDnsPacketBridge = null
            VpnBridge.nativeSetVpnDnsInterceptIpv4(null)
            VpnBridge.nativeSetVpnDnsInterceptIpv6(null)
            proxyHost.stop(supervisor.currentConfig()?.toProxyRuntimeConfig())
        }

        override fun closeAfterWorkerExit(stopReason: String) {
            closeTunInterfaceOnly()
            closeBlockingTunInterfaceOnly()
        }

        override fun shutdownAll(stopReason: String) {
            prepareShutdown(stopReason)
            closeAfterWorkerExit(stopReason)
        }

        override fun currentProxyExposure(config: TunnelLaunchConfig?, connected: Boolean): ProxyExposureInfo? =
            proxyHost.activeRuntime()?.exposureInfo()
                ?: (proxyHost.activeConfig() ?: config?.toProxyRuntimeConfig())?.let {
                    ProxyExposureInfo.loopback(
                        httpPort = it.httpPort,
                        socksPort = it.socksPort,
                        lanRequested = it.allowLanConnections,
                        active = connected,
                    )
                }

        override fun connectedSnapshotDetail(config: TunnelLaunchConfig?): String = connectedNotificationText()

        fun handleNativeReady(detail: String, worker: Thread) {
            val ctx = activeAttemptCtx
            if (ctx == null || engineThread !== worker || ctx.isStopRequested() || !ctx.isAttemptCurrent()) {
                return
            }
            val prefix = TunnelSessionSupervisor.prefixAttempt(ctx.attemptId)
            val logger = { level: Int, message: String -> VpnTunnelEvents.emitEngineLog(level, TAG, "$prefix$message") }
            try {
                if (proxyHost.activeRuntime() == null) {
                    proxyHost.start(ctx.config.toProxyRuntimeConfig()) { effectiveConfig, effectiveExposure ->
                        ProxyServerRuntime(
                            config = localProxyRuntimeConfig(effectiveConfig, effectiveExposure),
                            transport =
                                DirectSocketProxyTransport(
                                    logger = logger,
                                    allowIpv4 = ctx.negotiated.haveIpv4,
                                    allowIpv6 = ctx.negotiated.haveIpv6,
                                ),
                            levelLogger = logger,
                        )
                    }
                }
            } catch (e: Exception) {
                AppLog.e(TAG, "${prefix}local proxy startup failed", e)
                val failure = VpnAndroidFailure.map(VpnAndroidFailure.CODE_LOCAL_PROXY_FAILED)
                val failDetail = e.message ?: "Local proxy startup failed"
                supervisor.failActiveSession(ctx.attemptId, "local_proxy_startup_failed", failDetail, failure)
                mainHandler.post {
                    if (!supervisor.hasActiveSession()) {
                        runCatching { stopForegroundNotification() }
                        runCatching { stopSelf() }
                    }
                }
                return
            }
            ctx.markConnected(detail, connectedNotificationText())
        }

        fun isEngineWorkerCurrent(worker: Thread): Boolean = engineThread === worker

        private fun activateBlockingTun(attemptId: String, allowDirectLan: Boolean) {
            if (blockingTunInterface != null) return
            if (VpnService.prepare(this@TunnelVpnService) != null) return
            try {
                val builder =
                    Builder()
                        .setSession(getString(R.string.vpn_session_name))
                        .setMtu(DEFAULT_TUN_MTU)
                        .addAddress(TUN_LOCAL_IPV4, 32)
                        .addAddress(BLOCKING_TUN_IPV6, 128)
                        .addDisallowedApplication(packageName)
                val blockingPlan =
                    VpnRoutePlanner.planRoutes(
                        hasIpv4 = true,
                        hasIpv6 = true,
                        allowDirectLan = allowDirectLan,
                        supportsExcludeRoute = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU,
                        vpnDnsServers = emptyList(),
                        excludedServerPeers = emptyList(),
                    )
                applyRoutePlan(builder, blockingPlan)
                val pfd = builder.establish()
                blockingTunInterface = pfd
                if (pfd != null) {
                    VpnTunnelEvents.emitEngineLog(
                        Log.INFO,
                        TAG,
                        "${TunnelSessionSupervisor.prefixAttempt(attemptId)}Blocking kill-switch TUN active",
                    )
                }
            } catch (e: Exception) {
                VpnTunnelEvents.emitEngineLog(
                    Log.WARN,
                    TAG,
                    "${TunnelSessionSupervisor.prefixAttempt(attemptId)}Could not establish blocking TUN: ${e.message ?: e.javaClass.simpleName}",
                )
            }
        }

        private fun closeLiveDataplane() {
            prepareShutdown("close live dataplane")
            closeTunInterfaceOnly()
        }

        private fun closeTunInterfaceOnly() {
            val oldTun = tunInterface
            tunInterface = null
            closePfdQuietly(oldTun)
        }

        private fun closeBlockingTunInterfaceOnly() {
            val oldBlocking = blockingTunInterface
            blockingTunInterface = null
            closePfdQuietly(oldBlocking)
        }
    }

    private fun resolveVpnServerPeers(server: String, connectedPeer: InetAddress? = null): List<InetAddress> =
        try {
            connectedPeer?.let { listOf(it) }
                ?: InetAddress.getAllByName(server.trim().removePrefix("[").removeSuffix("]")).toList()
        } catch (e: Exception) {
            AppLog.w(TAG, "Could not resolve VPN server for route exclusion: ${e.message}")
            emptyList()
        }

    private fun applyRoutePlan(builder: Builder, plan: VpnRoutePlan) {
        for (route in plan.includedRoutes) {
            builder.addRoute(route.address, route.prefixLength)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            for (excluded in plan.excludedRoutes) {
                builder.excludeRoute(IpPrefix(excluded.address, excluded.prefixLength))
            }
        }
    }

    private fun serviceDnsSocketProtector(): DnsSocketProtector =
        object : DnsSocketProtector {
            override fun protect(socket: Socket): Boolean = this@TunnelVpnService.protect(socket)
            override fun protect(socket: DatagramSocket): Boolean = this@TunnelVpnService.protect(socket)
        }

    private fun closePfdQuietly(pfd: ParcelFileDescriptor?) {
        if (pfd == null) return
        runCatching { pfd.close() }
    }

    private fun isVpnDefaultNetworkActive(
        cm: ConnectivityManager? = getSystemService(CONNECTIVITY_SERVICE) as? ConnectivityManager,
    ): Boolean {
        val manager = cm ?: return true
        val active = manager.activeNetwork ?: return false
        val caps = manager.getNetworkCapabilities(active) ?: return false
        val lp = manager.getLinkProperties(active)
        return caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) && !lp?.dnsServers.isNullOrEmpty()
    }

    private fun awaitVpnDefaultNetworkReady(worker: Thread, maxWaitMs: Long = VPN_NETWORK_READY_TIMEOUT_MS) {
        val cm = getSystemService(CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        if (isVpnDefaultNetworkActive(cm)) return
        val readyLatch = CountDownLatch(1)
        val callback =
            object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    if (isVpnDefaultNetworkActive(cm)) readyLatch.countDown()
                }
                override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                    if (isVpnDefaultNetworkActive(cm)) readyLatch.countDown()
                }
                override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                    if (isVpnDefaultNetworkActive(cm)) readyLatch.countDown()
                }
            }
        var registered = false
        try {
            cm.registerDefaultNetworkCallback(callback)
            registered = true
        } catch (_: Exception) {
            return
        }
        val deadlineMs = SystemClock.elapsedRealtime() + maxWaitMs
        try {
            while (!isVpnDefaultNetworkActive(cm)) {
                if (supervisor.isStopRequested() || !dataplane.isEngineWorkerCurrent(worker)) return
                val remMs = deadlineMs - SystemClock.elapsedRealtime()
                if (remMs <= 0L) return
                if (readyLatch.await(minOf(remMs, 50L), TimeUnit.MILLISECONDS)) break
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        } finally {
            if (registered) {
                runCatching { cm.unregisterNetworkCallback(callback) }
            }
        }
    }

    private fun connectedNotificationText(): String {
        val label = supervisor.currentConfig()?.displayLabel.orEmpty()
        return if (label.isNotEmpty()) {
            AppLocaleSupport.getString(this, R.string.vpn_notification_connected_profile, label)
        } else {
            AppLocaleSupport.getString(this, R.string.vpn_notification_connected)
        }
    }

    private fun startForegroundWithType(notification: Notification) {
        synchronized(notificationLock) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
            foregroundNotificationActive = true
        }
    }

    private fun stopForegroundNotification() {
        synchronized(notificationLock) {
            foregroundNotificationActive = false
            stopForeground(STOP_FOREGROUND_REMOVE)
        }
    }

    private fun updateForegroundNotification(text: String) {
        synchronized(notificationLock) {
            if (!foregroundNotificationActive) return
            val notification = buildNotification(text)
            val nm = getSystemService(NOTIFICATION_SERVICE) as? NotificationManager ?: return
            try {
                nm.notify(NOTIFICATION_ID, notification)
            } catch (_: SecurityException) {
                runCatching { startForegroundWithType(notification) }
            }
        }
    }

    private fun refreshForegroundNotificationIfActive() {
        val text =
            when (supervisor.currentTunnelState) {
                VpnContract.TUNNEL_CONNECTED -> connectedNotificationText()
                VpnContract.TUNNEL_WAITING_FOR_NETWORK ->
                    AppLocaleSupport.getString(this, R.string.vpn_notification_waiting_network)
                VpnContract.TUNNEL_RECONNECTING ->
                    AppLocaleSupport.getString(this, R.string.vpn_notification_reconnecting)
                else -> AppLocaleSupport.getString(this, R.string.vpn_notification_connecting)
            }
        updateForegroundNotification(text)
    }

    private fun buildNotification(text: String): Notification {
        createChannelIfNeeded()
        val launchIntent = packageManager.getLaunchIntentForPackage(packageName)
        val pending =
            launchIntent?.let {
                PendingIntent.getActivity(
                    this,
                    0,
                    it,
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
            }
        val stopIntent =
            Intent(this, TunnelVpnService::class.java).apply {
                action = ACTION_STOP
            }
        val stopPending =
            PendingIntent.getService(
                this,
                REQUEST_CODE_DISCONNECT,
                stopIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(AppLocaleSupport.getString(this, R.string.vpn_notification_title))
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .setContentIntent(pending)
            .addAction(
                0,
                AppLocaleSupport.getString(this, R.string.vpn_notification_action_disconnect),
                stopPending,
            )
            .build()
    }

    private fun createChannelIfNeeded() {
        val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        nm.createNotificationChannel(
            NotificationChannel(
                CHANNEL_ID,
                AppLocaleSupport.getString(this, R.string.vpn_notification_channel_name),
                NotificationManager.IMPORTANCE_LOW,
            ),
        )
    }

    companion object {
        private const val TAG = "TunnelVpnService"
        const val ACTION_START = "io.github.evokelektrique.tunnelforge.action.START"
        const val ACTION_STOP = "io.github.evokelektrique.tunnelforge.action.STOP"

        private const val CHANNEL_ID = "tunnel_forge_vpn"
        private const val NOTIFICATION_ID = 7101
        private const val REQUEST_CODE_DISCONNECT = 7102

        const val AUTO_TUN_MTU = TunnelLaunchConfig.AUTO_TUN_MTU
        const val DEFAULT_TUN_MTU = TunnelLaunchConfig.DEFAULT_TUN_MTU
        private const val TUN_LOCAL_IPV4 = "10.0.0.2"
        private const val BLOCKING_TUN_IPV6 = "fd00:7466::2"
        internal const val MANUAL_DNS_VIRTUAL_IPV4 = "198.18.0.1"
        internal const val MANUAL_DNS_VIRTUAL_IPV6 = "fd00:7466::53"
        internal const val DEFAULT_NATIVE_EXIT_STOPPED = 12
        internal const val PPTP_GRE_HELPER_LIB_NAME = L2tpRootPolicy.PPTP_GRE_HELPER_LIB_NAME
        private const val VPN_NETWORK_READY_TIMEOUT_MS = 1_000L

        fun sanitizeMtu(value: Int): Int = TunnelLaunchConfig.sanitizeMtu(value)
        fun sanitizeOptionalMtu(value: Int?): Int? = TunnelLaunchConfig.sanitizeOptionalMtu(value)

        private fun normalizedPackages(packages: List<String>?): List<String> =
            packages?.map { it.trim() }?.filter { it.isNotEmpty() }?.distinct().orEmpty()

        internal fun requestedInclusivePackages(
            splitTunnelEnabled: Boolean,
            splitTunnelMode: String,
            inclusivePackages: List<String>?,
        ): List<String> =
            if (splitTunnelEnabled && splitTunnelMode == VpnContract.SPLIT_TUNNEL_MODE_INCLUSIVE) {
                normalizedPackages(inclusivePackages)
            } else {
                emptyList()
            }

        internal fun effectiveInclusivePackages(
            splitTunnelEnabled: Boolean,
            splitTunnelMode: String,
            inclusivePackages: List<String>?,
            selfPackageName: String,
        ): List<String> =
            if (splitTunnelEnabled && splitTunnelMode == VpnContract.SPLIT_TUNNEL_MODE_INCLUSIVE) {
                (requestedInclusivePackages(splitTunnelEnabled, splitTunnelMode, inclusivePackages) + selfPackageName).distinct()
            } else {
                emptyList()
            }

        internal fun requestedExclusivePackages(
            splitTunnelEnabled: Boolean,
            splitTunnelMode: String,
            exclusivePackages: List<String>?,
            selfPackageName: String,
        ): List<String> =
            if (splitTunnelEnabled && splitTunnelMode == VpnContract.SPLIT_TUNNEL_MODE_EXCLUSIVE) {
                normalizedPackages(exclusivePackages).filterNot { it == selfPackageName }
            } else {
                emptyList()
            }

        internal fun effectiveExclusivePackages(
            splitTunnelEnabled: Boolean,
            splitTunnelMode: String,
            exclusivePackages: List<String>?,
            selfPackageName: String,
        ): List<String> =
            requestedExclusivePackages(splitTunnelEnabled, splitTunnelMode, exclusivePackages, selfPackageName)

        internal fun computeTunnelIpStack(hasIpv4: Boolean, hasIpv6: Boolean): String =
            TunnelSessionSupervisor.computeTunnelIpStack(hasIpv4, hasIpv6)

        internal fun tunDnsServersForBuilder(
            dnsAutomatic: Boolean,
            automaticDnsServers: List<ResolvedDnsServerConfig>,
            hasIpv4: Boolean = true,
            hasIpv6: Boolean = false,
        ): List<String> =
            if (dnsAutomatic) {
                val all =
                    automaticDnsServers.mapNotNull { it.resolvedIp.ifEmpty { it.resolvedIpv4 }.takeIf(String::isNotEmpty) }
                all.filter { ip ->
                    val isV6 = ip.contains(':')
                    (isV6 && hasIpv6) || (!isV6 && hasIpv4)
                }
            } else {
                buildList {
                    if (hasIpv4) add(MANUAL_DNS_VIRTUAL_IPV4)
                    if (hasIpv6) add(MANUAL_DNS_VIRTUAL_IPV6)
                }
            }

        internal fun localProxyRuntimeConfig(
            config: ProxyRuntimeConfig,
            exposure: ProxyExposureInfo,
        ): ProxyRuntimeConfig =
            config.copy(
                exposure = exposure,
                maxConcurrentClients = null,
            )

        @Volatile
        private var instance: TunnelVpnService? = null

        @JvmStatic
        fun stopActiveSessionForModeSwitch(reason: String): Boolean {
            val svc = instance ?: return false
            svc.cancelPendingStopSelf()
            if (!svc.supervisor.stopForModeSwitch(reason)) return false
            runCatching {
                svc.stopForegroundNotification()
                svc.stopSelf()
            }
            return true
        }

        internal fun refreshNotificationLanguage(context: Context) {
            val nm = context.getSystemService(NOTIFICATION_SERVICE) as? NotificationManager
            if (nm != null && nm.getNotificationChannel(CHANNEL_ID) != null) {
                nm.createNotificationChannel(
                    NotificationChannel(
                        CHANNEL_ID,
                        AppLocaleSupport.getString(context, R.string.vpn_notification_channel_name),
                        NotificationManager.IMPORTANCE_LOW,
                    ),
                )
            }
            instance?.refreshForegroundNotificationIfActive()
        }

        @JvmStatic
        fun protectSocketFd(fd: Int): Boolean {
            val svc = instance ?: return false
            val protected =
                try {
                    svc.protect(fd)
                } catch (e: Exception) {
                    AppLog.e(TAG, "protect failed for fd=$fd", e)
                    return false
                }
            if (!protected) {
                VpnTunnelEvents.emitEngineLog(Log.WARN, TAG, "protectSocketFd fd=$fd protect=false")
                return false
            }
            val port = svc.supervisor.activeNetworkPort as? ActiveNetworkMonitorPort
            if (port == null) {
                VpnTunnelEvents.emitEngineLog(Log.DEBUG, TAG, "protectSocketFd fd=$fd protect=true bindNet=none")
            } else {
                port.monitor.bindSocketFd(fd, TAG, "protectSocketFd fd=$fd protect=true")
            }
            return true
        }

        @JvmStatic
        fun onNativeTunnelReady(detail: String?) {
            val svc = instance ?: return
            val readyDetail = detail?.takeIf { it.isNotBlank() } ?: "TUN interface ready; tunnel loop active"
            val worker = Thread.currentThread()
            Thread(
                {
                    if (!svc.isVpnDefaultNetworkActive()) {
                        svc.awaitVpnDefaultNetworkReady(worker = worker)
                    }
                    svc.dataplane.handleNativeReady(readyDetail, worker)
                },
                "vpn-net-ready",
            ).apply { isDaemon = true }.start()
        }

        @JvmStatic
        fun runtimeSnapshot(): Map<String, Any?>? = instance?.supervisor?.runtimeSnapshot()
    }
}
