package io.github.evokelektrique.tunnelforge

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.os.SystemClock
import android.util.Log
import androidx.core.app.NotificationCompat
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Thin Android foreground [Service] adapter for Local Proxy Only mode.
 *
 * Delegates session lifecycle, network recovery, negotiation, and snapshot state to
 * [TunnelSessionSupervisor], supplying [ProxyGvisorDataplane] (tuned Go gVisor over
 * AF_UNIX SOCK_SEQPACKET + shared [ProxyServerRuntime] + RFC 2308 cached DNS) across
 * the [TunnelDataplane] seam.
 */
class ProxyTunnelService : Service() {
    private val notificationLock = Any()

    @Volatile
    private var foregroundNotificationActive = false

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

    private val dataplane by lazy { ProxyGvisorDataplane() }
    private val wakeLock by lazy { BoundedWakeLock(this) }

    private val supervisor: TunnelSessionSupervisor by lazy {
        TunnelSessionSupervisor(
            host =
                object : TunnelSessionHost {
                    override val connectionMode: String = VpnContract.MODE_PROXY_ONLY
                    override val logTag: String = TAG
                    override val connectingDetailTemplate: (String) -> String = { label ->
                        "Negotiating tunnel for local proxy (${label.ifEmpty { "profile" }})..."
                    }
                    override val restoringSnapshotDetail: String = "Restoring active local proxy session..."

                    override fun createNetworkPort(onTransition: (NetworkTransitionEvent) -> Unit): TunnelNetworkPort =
                        ActiveNetworkMonitorPort(ActiveNetworkMonitor(this@ProxyTunnelService, onTransition))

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
                                    VpnContract.TUNNEL_WAITING_FOR_NETWORK -> {
                                        wakeLock.release()
                                        AppLocaleSupport.getString(
                                            this@ProxyTunnelService,
                                            R.string.proxy_notification_waiting_network,
                                        )
                                    }
                                    VpnContract.TUNNEL_RECONNECTING ->
                                        AppLocaleSupport.getString(
                                            this@ProxyTunnelService,
                                            R.string.vpn_notification_reconnecting,
                                        )
                                    else ->
                                        AppLocaleSupport.getString(
                                            this@ProxyTunnelService,
                                            R.string.proxy_notification_starting,
                                        )
                                }
                        updateForegroundNotification(text)
                    }

                    override fun showStalledReconnectAlert(profileLabel: String) {
                        TunnelDisconnectNotification.showStalledReconnect(this@ProxyTunnelService, profileLabel)
                    }

                    override fun cancelReconnectAlert() {
                        TunnelDisconnectNotification.cancelReconnectAlert(this@ProxyTunnelService)
                    }

                    override fun cancelAllDisconnectAlerts() {
                        TunnelDisconnectNotification.cancelAll(this@ProxyTunnelService)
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
                            context = this@ProxyTunnelService,
                            detail = detail,
                            failure = failure,
                            profileLabel = profileLabel,
                            exitCode = exitCode,
                            wasConnected = wasConnected,
                        )
                    }

                    override fun onSessionFinalized(attemptId: String, worker: Thread, shouldStopService: Boolean) {
                        if (shouldStopService && !supervisor.hasActiveSession()) {
                            stopForegroundNotification()
                            stopSelf()
                        }
                    }

                    override fun runServerDnsDiagnostics(attemptId: String, server: String) {
                        TunnelSessionSupervisor.emitServerDnsDiagnostics(attemptId, server) { level, message ->
                            VpnTunnelEvents.emitEngineLog(level, TAG, message)
                        }
                    }
                },
            nativePort =
                run {
                    val delegate =
                        VpnBridgeTunnelNativePort(
                            socketProtectionEnabled = false,
                            nativeLibraryDirProvider = { applicationInfo.nativeLibraryDir },
                            tag = TAG,
                        )
                    object : TunnelNativePort {
                        override fun negotiate(
                            config: TunnelLaunchConfig,
                            attemptId: String,
                            network: TunnelNetworkPort,
                        ): NativeNegotiatedTunnel {
                            wakeLock.acquireNegotiation()
                            return delegate.negotiate(config, attemptId, network)
                        }

                        override fun failure(exitCode: Int): Map<String, Any>? = delegate.failure(exitCode)

                        override fun closePendingNegotiatedSession() = delegate.closePendingNegotiatedSession()
                    }
                },
            dataplane = dataplane,
        )
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        instance = this
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        supervisor.markTaskRemovedIfActive()
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        val batteryAttemptId = supervisor.lastAttemptId()
        val reported =
            supervisor.handleSystemTermination(revoked = false) { attemptId ->
                BatteryOptimizationDiagnostics.emitForVpnEvent(
                    context = this,
                    tag = TAG,
                    attemptPrefix = TunnelSessionSupervisor.prefixAttempt(attemptId.ifEmpty { batteryAttemptId }),
                    stage = "proxy_destroy",
                )
            }
        if (!reported && batteryAttemptId.isNotEmpty()) {
            BatteryOptimizationDiagnostics.emitForVpnEvent(
                context = this,
                tag = TAG,
                attemptPrefix = TunnelSessionSupervisor.prefixAttempt(batteryAttemptId),
                stage = "proxy_destroy",
            )
        }
        wakeLock.release()
        synchronized(notificationLock) {
            foregroundNotificationActive = false
        }
        instance = null
        super.onDestroy()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                VpnTunnelEvents.emitEngineLog(Log.INFO, TAG, "ACTION_STOP: tearing down proxy service")
                val requestedAttemptId = TunnelLaunchConfig.extractAttemptId(intent)
                if (supervisor.handleAppStop(requestedAttemptId) || !supervisor.hasActiveSession()) {
                    stopForegroundNotification()
                    stopSelf()
                }
                return START_NOT_STICKY
            }

            ACTION_START -> {
                startForegroundWithType(
                    buildNotification(AppLocaleSupport.getString(this, R.string.proxy_notification_starting)),
                )
                val attemptId = TunnelLaunchConfig.extractAttemptId(intent)
                val config = TunnelLaunchConfig.fromIntent(intent)
                val validationError = config?.validationError()
                if (config == null || validationError != null) {
                    val detail = validationError ?: "Invalid proxy arguments from the app."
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
                BatteryOptimizationDiagnostics.emitForVpnEvent(
                    context = this,
                    tag = TAG,
                    attemptPrefix = TunnelSessionSupervisor.prefixAttempt(attemptId),
                    stage = "proxy_start",
                )
                wakeLock.acquireNegotiation()
                supervisor.startSession(config = config, attemptId = attemptId, threadName = "proxy-tunnel-supervisor")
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

    private class BoundedWakeLock(context: Context) {
        private val powerLock: PowerManager.WakeLock? =
            runCatching {
                val pm = context.applicationContext?.getSystemService(Context.POWER_SERVICE) as? PowerManager
                pm?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "TunnelForge:ProxyDataplane")?.apply {
                    setReferenceCounted(false)
                }
            }.getOrNull()
        private val lastRenewMs = AtomicLong(0L)

        fun acquireNegotiation() {
            val now = SystemClock.elapsedRealtime()
            lastRenewMs.set(now)
            runCatching { powerLock?.acquire(NEGOTIATION_LEASE_MS) }
        }

        fun onActivity() {
            val now = SystemClock.elapsedRealtime()
            val prev = lastRenewMs.get()
            if (now - prev < ACTIVITY_RENEW_THROTTLE_MS) return
            if (!lastRenewMs.compareAndSet(prev, now)) return
            runCatching { powerLock?.acquire(ACTIVITY_LEASE_MS) }
        }

        fun release() {
            lastRenewMs.set(0L)
            runCatching {
                if (powerLock?.isHeld == true) {
                    powerLock.release()
                }
            }
        }

        private companion object {
            private const val NEGOTIATION_LEASE_MS = 30_000L
            private const val ACTIVITY_LEASE_MS = 15_000L
            private const val ACTIVITY_RENEW_THROTTLE_MS = 5_000L
        }
    }

    private inner class ProxyGvisorDataplane : TunnelDataplane {
        @Volatile
        private var loopThread: Thread? = null

        private val gvisorActive = AtomicBoolean(false)

        override fun runAttempt(ctx: TunnelDataplaneAttemptContext): TunnelAttemptOutcome {
            val prefix = TunnelSessionSupervisor.prefixAttempt(ctx.attemptId)
            val negotiated = ctx.negotiated
            val effectiveDnsServers =
                if (ctx.config.dnsAutomatic) negotiated.automaticDnsServers else negotiated.manualDnsServers

            val loopExitCode = AtomicInteger(0)
            var loopFailure: Map<String, Any>? = null
            var loopTerminalDetail: String? = null
            var loopCrashed = false
            var dnsResolver: TunneledDnsResolver? = null
            var localLoop: Thread? = null

            wakeLock.acquireNegotiation()
            VpnTunnelEvents.emitEngineLog(
                Log.DEBUG,
                TAG,
                "${prefix}Negotiated tunnel stack=${negotiated.tunnelIpStack} haveV4=${negotiated.haveIpv4} clientIpv4=${negotiated.clientIpv4String ?: "none"} haveV6=${negotiated.haveIpv6} prefix6=${negotiated.prefixLen6} negotiatedMtu=${negotiated.effectiveMtu}; starting native seqpacket gVisor stack",
            )
            ctx.updateConnectingDetail("Tunnel negotiated. Starting gVisor local-proxy TCP stack...")

            try {
                val stackGen =
                    VpnBridge.nativeGvisorStart(
                        clientIpv4 = if (negotiated.haveIpv4) negotiated.clientIpv4Bytes else null,
                        hasIpv4 = negotiated.haveIpv4,
                        clientIpv6 = if (negotiated.haveIpv6) negotiated.clientIpv6Bytes else null,
                        prefixLen = negotiated.prefixLen6,
                        hasIpv6 = negotiated.haveIpv6,
                        mtu = negotiated.effectiveMtu,
                    )
                if (stackGen <= 0L) {
                    return TunnelAttemptOutcome(
                        TunnelAttemptOutcomeKind.FATAL_FAILURE,
                        "gVisor local proxy TCP stack did not start: code $stackGen",
                    )
                }
                gvisorActive.set(true)

                val startedLoop =
                    Thread(
                        {
                            try {
                                VpnTunnelEvents.emitEngineLog(Log.DEBUG, TAG, "${prefix}nativeStartProxyLoop thread running")
                                val code = VpnBridge.nativeStartProxyLoop()
                                loopExitCode.set(code)
                                VpnTunnelEvents.emitEngineLog(
                                    Log.DEBUG,
                                    TAG,
                                    "${prefix}nativeStartProxyLoop exited with code=$code",
                                )
                                if (code != 0) {
                                    loopFailure = VpnBridge.failure(code)
                                    loopTerminalDetail = TunnelSessionSupervisor.tunnelExitDetail(code)
                                } else if (!ctx.isStopRequested() && ctx.networkInterruptEvent() == null) {
                                    loopTerminalDetail =
                                        if (supervisor.isConnected()) {
                                            "Local proxy connection was lost."
                                        } else {
                                            "Native local proxy TCP stack stopped before becoming ready"
                                        }
                                }
                            } catch (t: Throwable) {
                                loopCrashed = true
                                AppLog.e(TAG, "${prefix}nativeStartProxyLoop failed", t)
                                loopTerminalDetail = t.message ?: "nativeStartProxyLoop crashed"
                            }
                        },
                        "proxy-loop",
                    )
                localLoop = startedLoop
                loopThread = startedLoop
                startedLoop.start()

                if (!awaitNativeProxyLoopReady(ctx)) {
                    return when {
                        ctx.isStopRequested() -> TunnelAttemptOutcome(TunnelAttemptOutcomeKind.CLEAN_STOP)
                        ctx.networkInterruptEvent() != null || !ctx.network.hasUsableNetwork() ->
                            TunnelAttemptOutcome(
                                TunnelAttemptOutcomeKind.RECOVERABLE_DISCONNECT,
                                "Network changed during proxy startup",
                            )
                        else ->
                            TunnelAttemptOutcome(
                                TunnelAttemptOutcomeKind.FATAL_FAILURE,
                                "Native proxy seqpacket loop did not become ready",
                            )
                    }
                }
                VpnTunnelEvents.emitEngineLog(Log.INFO, TAG, "${prefix}gVisor proxy dataplane ready gen=$stackGen")

                val compatibleDnsServers =
                    effectiveDnsServers.filter { server ->
                        server.ipCandidates.any { ip ->
                            val isV6 = ip.toIpv6LiteralOrNull() != null
                            (isV6 && negotiated.haveIpv6) || (!isV6 && negotiated.haveIpv4)
                        }
                    }
                if (compatibleDnsServers.isEmpty()) {
                    val detail =
                        if (!ctx.config.dnsAutomatic) {
                            "No compatible manual DNS server is available for tunnel stack ${negotiated.tunnelIpStack}."
                        } else if (!negotiated.haveIpv4 && negotiated.haveIpv6) {
                            "IPv6-only tunnel did not receive an IPv6 DNS server."
                        } else {
                            "PPP negotiation did not provide any compatible DNS servers."
                        }
                    VpnTunnelEvents.emitEngineLog(Log.ERROR, TAG, "${prefix}$detail")
                    return TunnelAttemptOutcome(TunnelAttemptOutcomeKind.FATAL_FAILURE, detail)
                }

                val openIdCounter = AtomicInteger(1)
                val resolver =
                    TunneledDnsResolver(
                        dnsServers = compatibleDnsServers,
                        openTunneledSocket = { dnsServer ->
                            openGvisorTunneledSocket(
                                server = dnsServer,
                                backend = VpnBridgeGvisorTcpBackend,
                                stackGeneration = stackGen,
                                openIdCounter = openIdCounter,
                                allowIpv4 = negotiated.haveIpv4,
                                allowIpv6 = negotiated.haveIpv6,
                            )
                        },
                        logger = { level, message -> VpnTunnelEvents.emitEngineLog(level, TAG, "$prefix$message") },
                        udpBackend = VpnBridgeGvisorUdpBackend,
                        stackGeneration = stackGen,
                        hasIpv4 = negotiated.haveIpv4,
                        hasIpv6 = negotiated.haveIpv6,
                    )
                dnsResolver = resolver

                val transport =
                    GvisorProxyTransport(
                        tunneledCandidatesResolver = { host, fam -> resolver.resolveCandidates(host, fam) },
                        requireTunneledDns = true,
                        backend = VpnBridgeGvisorTcpBackend,
                        udpBackend = VpnBridgeGvisorUdpBackend,
                        stackGeneration = stackGen,
                        logger = { level, message -> VpnTunnelEvents.emitEngineLog(level, TAG, "$prefix$message") },
                        allowIpv4 = negotiated.haveIpv4,
                        allowIpv6 = negotiated.haveIpv6,
                        nextSessionId = openIdCounter,
                        onActivity = { wakeLock.onActivity() },
                    )

                val requestedProxy =
                    ctx.config.toProxyRuntimeConfig(
                        maxConcurrentClients = PROXY_ONLY_MAX_CONCURRENT_CLIENTS,
                        suppressUpstreamHttpErrors = true,
                    )
                val startedProxy =
                    try {
                        proxyHost.start(requestedProxy) { effectiveConfig, effectiveExposure ->
                            ProxyServerRuntime(
                                config = effectiveConfig.copy(exposure = effectiveExposure),
                                levelLogger = { level, message ->
                                    VpnTunnelEvents.emitEngineLog(level, TAG, "$prefix$message")
                                },
                                transport = transport,
                                connectTimeoutMs = PROXY_ONLY_CONNECT_TIMEOUT_MS,
                            )
                        }
                    } catch (e: IllegalStateException) {
                        return TunnelAttemptOutcome(
                            TunnelAttemptOutcomeKind.FATAL_FAILURE,
                            e.message ?: "Couldn't start local proxy listeners.",
                            VpnAndroidFailure.map(VpnAndroidFailure.CODE_LOCAL_PROXY_FAILED),
                        )
                    }

                val summary = startedProxy.runtime.endpointSummary()
                val connectedDetail =
                    if (startedProxy.portsChanged) {
                        "Proxy ports changed: $summary"
                    } else {
                        "gVisor TCP/UDP stack active. $summary. Hostnames resolve via tunneled DNS before connect."
                    }
                ctx.markConnected(connectedDetail, summary)
                startedLoop.join()

                if (ctx.isStopRequested() || !ctx.isAttemptCurrent()) {
                    return TunnelAttemptOutcome(TunnelAttemptOutcomeKind.CLEAN_STOP)
                }
                val code = loopExitCode.get()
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
                        failure = loopFailure ?: VpnBridge.failure(effectiveCode),
                        exitCode = effectiveCode,
                    )
                }
                if (loopCrashed || code != 0) {
                    val failure = loopFailure ?: VpnBridge.failure(code)
                    val detail = loopTerminalDetail ?: TunnelSessionSupervisor.tunnelExitDetail(code)
                    return if (!loopCrashed && !TunnelReconnectPolicy.isTerminalFailure(code, failure)) {
                        TunnelAttemptOutcome(TunnelAttemptOutcomeKind.RECOVERABLE_DISCONNECT, detail, failure, code)
                    } else {
                        TunnelAttemptOutcome(TunnelAttemptOutcomeKind.FATAL_FAILURE, detail, failure, code)
                    }
                }
                return TunnelAttemptOutcome(
                    kind = TunnelAttemptOutcomeKind.CLEAN_STOP,
                    detail = loopTerminalDetail ?: "Local proxy disconnected unexpectedly.",
                )
            } finally {
                proxyHost.stop(ctx.config.toProxyRuntimeConfig())
                dnsResolver?.close()
                ctx.stopNativeOwner("proxy dataplane finally")
                stopGvisorOnce()
                localLoop?.let { loop ->
                    try {
                        loop.join(LOOP_JOIN_TIMEOUT_MS)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                    }
                    if (loopThread === loop) {
                        loopThread = null
                    }
                }
                wakeLock.release()
            }
        }

        private fun awaitNativeProxyLoopReady(ctx: TunnelDataplaneAttemptContext): Boolean {
            val deadlineMs = System.nanoTime() / 1_000_000L + READY_TIMEOUT_MS
            while (!ctx.isStopRequested() && ctx.isAttemptCurrent()) {
                val remaining = deadlineMs - System.nanoTime() / 1_000_000L
                if (remaining <= 0L) return false
                val slice = minOf(remaining, READY_POLL_SLICE_MS.toLong()).toInt().coerceAtLeast(1)
                when (VpnBridge.nativeWaitProxyLoopReady(slice)) {
                    1 -> return true
                    -1 -> return false
                    else -> continue
                }
            }
            return false
        }

        private fun stopGvisorOnce() {
            if (gvisorActive.compareAndSet(true, false)) {
                runCatching { VpnBridge.nativeGvisorStop() }
            }
        }

        override fun teardownAttempt(preserveKillSwitch: Boolean) {
            wakeLock.release()
        }

        override fun prepareShutdown(stopReason: String) {
            proxyHost.stop(supervisor.currentConfig()?.toProxyRuntimeConfig())
            stopGvisorOnce()
            wakeLock.release()
        }

        override fun closeAfterWorkerExit(stopReason: String) {
            val capturedLoop = loopThread
            if (capturedLoop != null && capturedLoop !== Thread.currentThread() && capturedLoop.isAlive) {
                try {
                    capturedLoop.join(LOOP_JOIN_TIMEOUT_MS)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                }
            }
            if (loopThread === capturedLoop) {
                loopThread = null
            }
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

        override fun connectedSnapshotDetail(config: TunnelLaunchConfig?): String =
            "Local proxy listeners are active."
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
                VpnContract.TUNNEL_CONNECTED ->
                    proxyHost.activeRuntime()?.endpointSummary()
                        ?: AppLocaleSupport.getString(this, R.string.proxy_notification_starting)
                VpnContract.TUNNEL_WAITING_FOR_NETWORK ->
                    AppLocaleSupport.getString(this, R.string.proxy_notification_waiting_network)
                VpnContract.TUNNEL_RECONNECTING ->
                    AppLocaleSupport.getString(this, R.string.vpn_notification_reconnecting)
                else -> AppLocaleSupport.getString(this, R.string.proxy_notification_starting)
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
            Intent(this, ProxyTunnelService::class.java).apply {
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
            .setContentTitle(AppLocaleSupport.getString(this, R.string.proxy_notification_title))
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
                AppLocaleSupport.getString(this, R.string.proxy_notification_title),
                NotificationManager.IMPORTANCE_LOW,
            ),
        )
    }

    companion object {
        private const val TAG = "ProxyTunnelService"
        const val ACTION_START = "io.github.evokelektrique.tunnelforge.action.PROXY_START"
        const val ACTION_STOP = "io.github.evokelektrique.tunnelforge.action.PROXY_STOP"
        const val DEFAULT_HTTP_PORT = TunnelLaunchConfig.DEFAULT_HTTP_PORT
        const val DEFAULT_SOCKS_PORT = TunnelLaunchConfig.DEFAULT_SOCKS_PORT
        const val DEFAULT_LINK_MTU = TunnelLaunchConfig.DEFAULT_TUN_MTU
        internal const val WORKER_JOIN_TIMEOUT_MS = 5_000L
        private const val LOOP_JOIN_TIMEOUT_MS = 5_000L
        private const val READY_TIMEOUT_MS = 4_000L
        private const val READY_POLL_SLICE_MS = 250
        internal val PROXY_ONLY_MAX_CONCURRENT_CLIENTS: Int? = 256
        internal const val PROXY_ONLY_CONNECT_TIMEOUT_MS = 15_000L
        internal const val PROXY_PACKET_MAX_BYTES = 4096

        private const val CHANNEL_ID = "tunnel_forge_proxy"
        private const val NOTIFICATION_ID = 7111
        private const val REQUEST_CODE_DISCONNECT = 7112

        @Volatile
        private var instance: ProxyTunnelService? = null

        @JvmStatic
        fun bindSocketToPhysicalNetwork(fd: Int): Boolean {
            if (fd < 0) {
                VpnTunnelEvents.emitEngineLog(Log.WARN, TAG, "bindSocketToPhysicalNetwork invalid fd=$fd")
                return false
            }
            val port = instance?.supervisor?.activeNetworkPort as? ActiveNetworkMonitorPort
            if (port == null) {
                VpnTunnelEvents.emitEngineLog(Log.WARN, TAG, "bindSocketToPhysicalNetwork fd=$fd no active network port")
                return false
            }
            val bound = port.monitor.bindSocketFd(fd, TAG, "bindSocketToPhysicalNetwork fd=$fd", noNetworkLogLevel = Log.WARN)
            if (!bound) {
                VpnTunnelEvents.emitEngineLog(Log.WARN, TAG, "bindSocketToPhysicalNetwork fd=$fd bind failed (fail-closed)")
            }
            return bound
        }

        @JvmStatic
        fun stopActiveSessionForModeSwitch(reason: String): Boolean {
            val svc = instance ?: return false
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
                        AppLocaleSupport.getString(context, R.string.proxy_notification_title),
                        NotificationManager.IMPORTANCE_LOW,
                    ),
                )
            }
            instance?.refreshForegroundNotificationIfActive()
        }

        @JvmStatic
        fun runtimeSnapshot(): Map<String, Any?>? = instance?.supervisor?.runtimeSnapshot()
    }
}
