package io.github.evokelektrique.tunnelforge

import android.os.Looper
import android.os.SystemClock
import android.util.Log
import java.io.IOException
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

internal enum class TunnelAttemptOutcomeKind {
    CLEAN_STOP,
    RECOVERABLE_DISCONNECT,
    FATAL_FAILURE,
}

internal data class TunnelAttemptOutcome(
    val kind: TunnelAttemptOutcomeKind,
    val detail: String = "",
    val failure: Map<String, Any>? = null,
    val exitCode: Int = 0,
)

internal data class ValidatedNegotiation(
    val effectiveMtu: Int,
    val haveIpv4: Boolean,
    val haveIpv6: Boolean,
    val clientIpv4Bytes: IntArray,
    val clientIpv4String: String?,
    val clientIpv6Bytes: ByteArray,
    val clientIpv6String: String?,
    val prefixLen6: Int,
    val peerAddress: InetAddress?,
    val tunnelIpStack: String,
    val automaticDnsServers: List<ResolvedDnsServerConfig>,
    val manualDnsServers: List<ResolvedDnsServerConfig>,
)

internal interface TunnelNetworkPort {
    fun start()
    fun stop()
    fun hasUsableNetwork(): Boolean
    fun hasUsableIpv4(): Boolean
    fun hasUsableIpv6(): Boolean
    fun activeInterfaceName(forIpv6: Boolean): String?
    fun describeNetworkState(): String
    fun markTunnelConnected()
    fun resetTunnelConnected()
}

internal class ActiveNetworkMonitorPort(
    internal val monitor: ActiveNetworkMonitor,
) : TunnelNetworkPort {
    override fun start() = monitor.start()
    override fun stop() = monitor.stop()
    override fun hasUsableNetwork(): Boolean = monitor.hasUsableNetwork()
    override fun hasUsableIpv4(): Boolean = monitor.hasUsableIpv4()
    override fun hasUsableIpv6(): Boolean = monitor.hasUsableIpv6()
    override fun activeInterfaceName(forIpv6: Boolean): String? = monitor.activeInterfaceName(forIpv6)
    override fun describeNetworkState(): String = monitor.describeNetworkState()
    override fun markTunnelConnected() = monitor.markTunnelConnected()
    override fun resetTunnelConnected() = monitor.resetTunnelConnected()
}

internal interface TunnelNativePort {
    fun negotiate(config: TunnelLaunchConfig, attemptId: String, network: TunnelNetworkPort): NativeNegotiatedTunnel
    fun failure(exitCode: Int): Map<String, Any>?
    fun closePendingNegotiatedSession() {}
}

internal class VpnBridgeTunnelNativePort(
    private val socketProtectionEnabled: Boolean,
    private val nativeLibraryDirProvider: () -> String,
    private val tag: String,
) : TunnelNativePort {
    override fun negotiate(
        config: TunnelLaunchConfig,
        attemptId: String,
        network: TunnelNetworkPort,
    ): NativeNegotiatedTunnel {
        val prefix = TunnelSessionSupervisor.prefixAttempt(attemptId)
        val rootConfig =
            L2tpRootPolicy.resolveForAttempt(
                nativeLibraryDir = nativeLibraryDirProvider(),
                bindInterface = network.activeInterfaceName(forIpv6 = false).orEmpty(),
                bindInterfaceV6 = network.activeInterfaceName(forIpv6 = true).orEmpty(),
                protocol = config.protocol,
                forceUserspaceVpn = config.forceUserspaceVpn,
                l2tpv3Mode = config.l2tpv3Mode,
                attemptPrefix = prefix,
                tag = tag,
            )
        val ipsecAuthConfig =
            IpsecCertificateHelper.resolveNativeIpsecAuth(
                protocol = config.protocol,
                ipsecAuth = config.ipsecAuth,
                clientCertPem = config.clientCertPem,
                clientKeyPem = config.clientKeyPem,
                caCertPem = config.caCertPem,
                verifyServerCert = config.verifyServerCert,
            )
        return VpnBridge.nativeNegotiate(
            config.toNativeConfig(
                socketProtectionEnabled = socketProtectionEnabled,
                rootConfig = rootConfig,
                ipsecAuthConfig = ipsecAuthConfig,
            ),
        )
    }

    override fun failure(exitCode: Int): Map<String, Any>? = VpnBridge.failure(exitCode)

    override fun closePendingNegotiatedSession() {
        VpnBridge.nativeCloseNegotiatedSession()
    }
}

internal data class TunnelDataplaneAttemptContext(
    val attemptId: String,
    val worker: Thread,
    val config: TunnelLaunchConfig,
    val negotiated: ValidatedNegotiation,
    val hasEverConnected: Boolean,
    val network: TunnelNetworkPort,
    val isStopRequested: () -> Boolean,
    val isAttemptCurrent: () -> Boolean,
    val networkInterruptEvent: () -> NetworkTransitionEvent?,
    val markConnected: (connectedDetail: String, notificationText: String) -> Unit,
    val updateConnectingDetail: (String) -> Unit,
    val stopNativeOwner: (reason: String) -> Unit = {},
)

/**
 * Two-adapter dataplane seam separating Android VPN TUN mode from Local Proxy Only (gVisor) mode.
 */
internal interface TunnelDataplane {
    fun onBeforeAttempt(config: TunnelLaunchConfig, hasEverConnected: Boolean, attemptId: String): TunnelAttemptOutcome? = null
    fun runAttempt(ctx: TunnelDataplaneAttemptContext): TunnelAttemptOutcome
    fun teardownAttempt(preserveKillSwitch: Boolean) {}
    /** Non-blocking pre-join stop (wakes loops and closes proxy/DNS bridges without closing the TUN FD). */
    fun prepareShutdown(stopReason: String) = shutdownAll(stopReason)
    /** Post-join close invoked only after the native C worker thread has exited. */
    fun closeAfterWorkerExit(stopReason: String) {}
    fun shutdownAll(stopReason: String)
    fun currentProxyExposure(config: TunnelLaunchConfig?, connected: Boolean): ProxyExposureInfo?
    fun connectedSnapshotDetail(config: TunnelLaunchConfig?): String
}

internal interface TunnelSessionHost {
    val connectionMode: String
    val logTag: String
    val connectingDetailTemplate: (label: String) -> String
    val restoringSnapshotDetail: String

    fun createNetworkPort(onTransition: (NetworkTransitionEvent) -> Unit): TunnelNetworkPort
    fun emitState(attemptId: String, state: String, detail: String, failure: Map<String, Any>? = null)
    fun emitEngineLog(level: Int, message: String)
    fun updateNotificationForState(state: String, customText: String? = null)
    fun showStalledReconnectAlert(profileLabel: String)
    fun cancelReconnectAlert()
    fun cancelAllDisconnectAlerts()
    fun postDisconnectAlert(
        exitCode: Int,
        detail: String,
        failure: Map<String, Any>?,
        profileLabel: String,
        wasConnected: Boolean,
        userStopRequested: Boolean,
    )
    fun onSessionFinalized(attemptId: String, worker: Thread, shouldStopService: Boolean)
    fun runServerDnsDiagnostics(attemptId: String, server: String) {}
}

/**
 * Unified tunnel session supervisor shared by [TunnelVpnService] and [ProxyTunnelService].
 *
 * Owns attempt-ID fencing, native session acquisition/release, physical network transition
 * recovery, exponential backoff + stalled-reconnect alerting, native negotiation validation,
 * exit-code mapping, stop/destroy lifecycle, and runtime snapshots.
 */
internal class TunnelSessionSupervisor(
    private val host: TunnelSessionHost,
    private val nativePort: TunnelNativePort,
    private val dataplane: TunnelDataplane,
    private val nativeSessions: NativeTunnelSessionCoordinator = NativeTunnelSessions.shared,
    private val elapsedRealtimeMs: () -> Long = { SystemClock.elapsedRealtime() },
    private val workerJoinTimeoutMs: Long = DEFAULT_WORKER_JOIN_TIMEOUT_MS,
    private val stopExecutor: ExecutorService = defaultStopExecutor(),
    private val isMainThread: () -> Boolean = ::isAndroidMainThread,
) {
    private val stateLock = Any()
    private val waitLock = ReentrantLock()
    private val waitSignal = waitLock.newCondition()

    private class SessionHandle(
        val attemptId: String,
        val owner: NativeTunnelOwner,
    ) {
        val stopFlag = AtomicBoolean(false)
        @Volatile
        var worker: Thread? = null
        @Volatile
        var networkPort: TunnelNetworkPort? = null
    }

    private var activeSession: SessionHandle? = null
    private var activeWorker: Thread? = null
    private var activeAttemptId: String = ""
    private var activeConfig: TunnelLaunchConfig? = null
    private var lastSessionAttemptId: String = ""
    private var recordedDisconnectReason: String? = null
    private var taskRemovedDuringSession: Boolean = false
    private var pendingCleanupFuture: Future<*>? = null

    @Volatile
    var activeNetworkPort: TunnelNetworkPort? = null
        private set

    @Volatile
    private var stopRequested: Boolean = false

    @Volatile
    private var networkInterruptEvent: NetworkTransitionEvent? = null

    @Volatile
    var currentTunnelState: String = VpnContract.TUNNEL_CONNECTING
        private set

    @Volatile
    var currentTunnelDetail: String = ""
        private set

    @Volatile
    var currentTunnelIpStack: String = VpnContract.IP_STACK_UNKNOWN
        private set

    @Volatile
    private var sessionHasConnected: Boolean = false

    @Volatile
    private var connectedEmitted: Boolean = false

    @Volatile
    private var reconnectingAlertShown: Boolean = false

    private val terminalEmitted = AtomicBoolean(false)

    fun hasActiveSession(): Boolean =
        synchronized(stateLock) {
            activeWorker != null || activeAttemptId.isNotEmpty()
        }

    fun currentAttemptId(): String = synchronized(stateLock) { activeAttemptId }

    fun lastAttemptId(): String = synchronized(stateLock) { activeAttemptId.ifEmpty { lastSessionAttemptId } }

    fun currentConfig(): TunnelLaunchConfig? = synchronized(stateLock) { activeConfig }

    fun isStopRequested(): Boolean = stopRequested

    fun isConnected(): Boolean = connectedEmitted

    fun markTaskRemovedIfActive(): Boolean {
        if (!hasActiveSession()) return false
        synchronized(stateLock) {
            taskRemovedDuringSession = true
        }
        host.emitEngineLog(Log.INFO, "${prefixAttempt(currentAttemptId())}App task removed from recents while tunnel active")
        return true
    }

    fun startSession(
        config: TunnelLaunchConfig,
        attemptId: String,
        threadName: String,
    ) {
        val prevSession: SessionHandle?
        val prevCleanup: Future<*>?
        val prevNetwork: TunnelNetworkPort?
        val nextSession = SessionHandle(attemptId = attemptId, owner = nativeOwner(attemptId))
        synchronized(stateLock) {
            prevSession = activeSession
            prevSession?.stopFlag?.set(true)
            prevCleanup = pendingCleanupFuture
            prevNetwork = activeNetworkPort
            activeNetworkPort = null

            host.cancelAllDisconnectAlerts()
            stopRequested = false
            networkInterruptEvent = null
            connectedEmitted = false
            sessionHasConnected = false
            reconnectingAlertShown = false
            currentTunnelIpStack = VpnContract.IP_STACK_UNKNOWN
            recordedDisconnectReason = null
            taskRemovedDuringSession = false
            terminalEmitted.set(false)
            activeSession = nextSession
            activeAttemptId = attemptId
            if (attemptId.isNotEmpty()) {
                lastSessionAttemptId = attemptId
            }
            activeConfig = config
            val worker =
                Thread(
                    {
                        runSupervisorLoop(
                            session = nextSession,
                            config = config,
                            prevSession = prevSession,
                            prevCleanup = prevCleanup,
                            prevNetwork = prevNetwork,
                        )
                    },
                    threadName,
                )
            nextSession.worker = worker
            activeWorker = worker
            worker.start()
        }
    }

    /**
     * Handles an app-initiated ACTION_STOP. Ignores stale attempt IDs.
     * Returns true if an active session was torn down (and STOPPED was emitted).
     */
    fun handleAppStop(requestedAttemptId: String): Boolean {
        val activeId = currentAttemptId()
        if (shouldIgnoreStopRequest(requestedAttemptId, activeId)) {
            host.emitEngineLog(
                Log.DEBUG,
                "${prefixAttempt(requestedAttemptId)}Ignoring stale tunnel stop activeAttempt=$activeId",
            )
            return false
        }
        host.cancelAllDisconnectAlerts()
        val hadActive = shutdownActiveSession(reason = "stopped_by_app", recordReason = "stopped_by_app")
        if (hadActive) {
            emitTerminalOnce(activeId, VpnContract.TUNNEL_STOPPED, "Stopped by app")
        }
        return hadActive
    }

    /** Stops any active session synchronously before switching between VPN and Proxy modes. */
    fun stopForModeSwitch(reason: String): Boolean {
        val hadActive = shutdownActiveSession(reason = "mode switch: $reason", recordReason = "mode_switch")
        if (hadActive) {
            host.emitEngineLog(Log.DEBUG, "Stopped tunnel before mode switch reason=$reason")
        }
        return hadActive
    }

    /** Handles Android Service.onDestroy() or VpnService.onRevoke() unexpected system termination. */
    fun handleSystemTermination(
        revoked: Boolean,
        onBeforeShutdown: ((attemptId: String) -> Unit)? = null,
    ): Boolean {
        val attemptId = currentAttemptId()
        val wasStopRequested = stopRequested
        val hadActive = hasActiveSession()
        val config = currentConfig()
        val profileLabel = config?.displayLabel.orEmpty()
        val wasConnected = sessionHasConnected
        val taskRemoved = synchronized(stateLock) { taskRemovedDuringSession }

        if (hadActive && !wasStopRequested) {
            val (reason, uiDetail, failureCode) =
                when {
                    revoked -> Triple(
                        "revoked_by_android",
                        "Disconnected: VPN revoked by Android",
                        VpnAndroidFailure.CODE_VPN_REVOKED,
                    )
                    taskRemoved -> Triple(
                        "destroyed_by_system_after_task_removed",
                        "Disconnected: service stopped after app removed from recents",
                        VpnAndroidFailure.CODE_TASK_REMOVED,
                    )
                    else -> Triple(
                        "destroyed_by_android_system",
                        "Disconnected: stopped by Android system",
                        VpnAndroidFailure.CODE_SYSTEM_DESTROYED,
                    )
                }
            val failure = VpnAndroidFailure.map(failureCode)
            recordDisconnectReason(attemptId, reason, Log.WARN, uiDetail)
            onBeforeShutdown?.invoke(attemptId)
            host.postDisconnectAlert(
                exitCode = 0,
                detail = uiDetail,
                failure = failure,
                profileLabel = profileLabel,
                wasConnected = wasConnected,
                userStopRequested = false,
            )
            shutdownActiveSession(reason = reason, recordReason = reason)
            emitTerminalOnce(attemptId, VpnContract.TUNNEL_FAILED, uiDetail, failure)
            return true
        }
        if (hadActive) {
            shutdownActiveSession(reason = if (revoked) "revoked_after_stop" else "service_destroy")
        }
        return false
    }

    /** Invoked by VPN dataplane on native tunnel ready callback to mark the session connected. */
    fun markAttemptConnected(attemptId: String, connectedDetail: String, notificationText: String): Boolean {
        if (stopRequested || !isAttemptCurrent(attemptId)) return false
        if (connectedEmitted) return false
        connectedEmitted = true
        sessionHasConnected = true
        reconnectingAlertShown = false
        host.cancelReconnectAlert()
        activeNetworkPort?.markTunnelConnected()
        currentTunnelState = VpnContract.TUNNEL_CONNECTED
        currentTunnelDetail = connectedDetail
        host.emitState(attemptId, VpnContract.TUNNEL_CONNECTED, connectedDetail)
        host.updateNotificationForState(VpnContract.TUNNEL_CONNECTED, notificationText)
        return true
    }

    /** Fails an active session immediately from a post-ready callback (e.g., VPN local proxy startup crash). */
    fun failActiveSession(attemptId: String, reason: String, detail: String, failure: Map<String, Any>?) {
        if (!isAttemptCurrent(attemptId) || stopRequested) return
        val label = currentConfig()?.displayLabel.orEmpty()
        val wasConnected = sessionHasConnected
        recordDisconnectReason(attemptId, reason, Log.ERROR, detail)
        host.cancelReconnectAlert()
        host.postDisconnectAlert(
            exitCode = 0,
            detail = detail,
            failure = failure,
            profileLabel = label,
            wasConnected = wasConnected,
            userStopRequested = false,
        )
        emitTerminalOnce(attemptId, VpnContract.TUNNEL_FAILED, detail, failure)
        shutdownActiveSession(reason = reason, recordReason = reason)
    }

    fun runtimeSnapshot(): Map<String, Any?>? {
        if (!hasActiveSession()) return null
        val attemptId = currentAttemptId()
        val state = currentTunnelState
        val connected = state == VpnContract.TUNNEL_CONNECTED
        val config = currentConfig()
        val detail =
            when (state) {
                VpnContract.TUNNEL_CONNECTED -> dataplane.connectedSnapshotDetail(config)
                VpnContract.TUNNEL_WAITING_FOR_NETWORK,
                VpnContract.TUNNEL_RECONNECTING,
                -> currentTunnelDetail
                else -> host.restoringSnapshotDetail
            }
        return RuntimeStateSnapshot.tunnel(
            state = state,
            detail = detail,
            attemptId = attemptId,
            connectionMode = host.connectionMode,
            tunnelIpStack = currentTunnelIpStack,
            proxyExposure = dataplane.currentProxyExposure(config, connected),
        )
    }

    fun isAttemptCurrent(attemptId: String): Boolean =
        synchronized(stateLock) {
            attemptId.isEmpty() || activeAttemptId == attemptId
        }

    internal fun runSupervisorLoopForTest(attemptId: String, config: TunnelLaunchConfig) {
        val session = SessionHandle(attemptId = attemptId, owner = nativeOwner(attemptId))
        synchronized(stateLock) {
            stopRequested = false
            networkInterruptEvent = null
            connectedEmitted = false
            sessionHasConnected = false
            reconnectingAlertShown = false
            currentTunnelIpStack = VpnContract.IP_STACK_UNKNOWN
            recordedDisconnectReason = null
            terminalEmitted.set(false)
            activeSession = session
            activeAttemptId = attemptId
            activeConfig = config
            session.worker = Thread.currentThread()
            activeWorker = session.worker
        }
        runSupervisorLoop(session = session, config = config, prevSession = null, prevCleanup = null, prevNetwork = null)
    }

    private fun runSupervisorLoop(
        session: SessionHandle,
        config: TunnelLaunchConfig,
        prevSession: SessionHandle?,
        prevCleanup: Future<*>?,
        prevNetwork: TunnelNetworkPort?,
    ) {
        val attemptId = session.attemptId
        val currentWorker = Thread.currentThread()
        val owner = session.owner
        val label = config.displayLabel
        val connectingDetail = host.connectingDetailTemplate(label)
        var nativeOwnerAcquired = false
        var network: TunnelNetworkPort? = null

        val hasEverConnected = AtomicBoolean(false)
        try {
            stopPreviousWorker(prevSession, prevCleanup, prevNetwork, reason = "new tunnel start")
            if (session.stopFlag.get() || !isAttemptCurrent(attemptId)) {
                return
            }

            currentTunnelState = VpnContract.TUNNEL_CONNECTING
            currentTunnelDetail = connectingDetail
            host.emitState(attemptId, VpnContract.TUNNEL_CONNECTING, connectingDetail)
            host.emitEngineLog(Log.INFO, "${prefixAttempt(attemptId)}Starting tunnel session mode=${host.connectionMode}")

            nativeOwnerAcquired = nativeSessions.acquire(owner, reason = "${host.connectionMode} session start")
            if (!nativeOwnerAcquired) {
                val detail = "Tunnel engine is still stopping; try again."
                host.postDisconnectAlert(0, detail, null, label, wasConnected = false, userStopRequested = false)
                emitTerminalOnce(attemptId, VpnContract.TUNNEL_FAILED, detail)
                return
            }

            network =
                host.createNetworkPort { event ->
                    handleNetworkTransition(session, event)
                }.also {
                    session.networkPort = it
                    synchronized(stateLock) {
                        if (activeSession === session) {
                            activeNetworkPort = it
                        }
                    }
                    it.start()
                }

            val reconnectAttempt = AtomicInteger(0)
            var immediateSwitchReconnect = false

            while (!session.stopFlag.get() && !stopRequested && isAttemptCurrent(attemptId)) {
                network.resetTunnelConnected()
                connectedEmitted = false

                if (!network.hasUsableNetwork()) {
                    dataplane.onBeforeAttempt(config, hasEverConnected.get(), attemptId)?.let { preOutcome ->
                        handleTerminalPreAttemptFailure(attemptId, label, hasEverConnected.get(), preOutcome)
                        break
                    }
                    currentTunnelState = VpnContract.TUNNEL_WAITING_FOR_NETWORK
                    currentTunnelDetail = "Waiting for network"
                    host.emitState(attemptId, VpnContract.TUNNEL_WAITING_FOR_NETWORK, currentTunnelDetail)
                    host.updateNotificationForState(VpnContract.TUNNEL_WAITING_FOR_NETWORK)
                    waitForRecoveryCondition(session, timeoutMs = null, waitForNetwork = true, network = network)
                    immediateSwitchReconnect = true
                    reconnectAttempt.set(0)
                    continue
                }

                if (hasEverConnected.get()) {
                    dataplane.onBeforeAttempt(config, hasEverConnected = true, attemptId = attemptId)?.let { preOutcome ->
                        handleTerminalPreAttemptFailure(attemptId, label, hasEverConnected = true, preOutcome)
                        break
                    }
                    currentTunnelState = VpnContract.TUNNEL_RECONNECTING
                    currentTunnelDetail = "Reconnecting..."
                    host.emitState(attemptId, VpnContract.TUNNEL_RECONNECTING, currentTunnelDetail)
                    host.updateNotificationForState(VpnContract.TUNNEL_RECONNECTING)
                    val delayMs =
                        if (immediateSwitchReconnect) {
                            0L
                        } else {
                            TunnelReconnectPolicy.backoffMsForAttempt(reconnectAttempt.get())
                        }
                    immediateSwitchReconnect = false
                    if (delayMs > 0L) {
                        host.emitEngineLog(
                            Log.INFO,
                            "${prefixAttempt(attemptId)}Reconnecting tunnel in ${delayMs}ms (attempt=${reconnectAttempt.get() + 1})",
                        )
                        waitForRecoveryCondition(session, timeoutMs = delayMs, waitForNetwork = false, network = network)
                    }
                    if (session.stopFlag.get() || stopRequested || !isAttemptCurrent(attemptId)) break
                    if (!network.hasUsableNetwork()) continue
                } else {
                    dataplane.onBeforeAttempt(config, hasEverConnected = false, attemptId = attemptId)?.let { preOutcome ->
                        handleTerminalPreAttemptFailure(attemptId, label, hasEverConnected = false, preOutcome)
                        break
                    }
                    immediateSwitchReconnect = false
                    if (currentTunnelState != VpnContract.TUNNEL_CONNECTING) {
                        currentTunnelState = VpnContract.TUNNEL_CONNECTING
                        currentTunnelDetail = connectingDetail
                        host.emitState(attemptId, VpnContract.TUNNEL_CONNECTING, connectingDetail)
                        host.updateNotificationForState(VpnContract.TUNNEL_CONNECTING)
                    }
                }

                networkInterruptEvent = null
                val outcome =
                    executeSingleAttempt(
                        session = session,
                        worker = currentWorker,
                        config = config,
                        hasEverConnected = hasEverConnected.get(),
                        network = network,
                        onConnected = {
                            hasEverConnected.set(true)
                            reconnectAttempt.set(0)
                        },
                    )
                val preserveKillSwitch =
                    outcome.kind == TunnelAttemptOutcomeKind.RECOVERABLE_DISCONNECT &&
                        !session.stopFlag.get() &&
                        !stopRequested &&
                        isAttemptCurrent(attemptId)
                dataplane.teardownAttempt(preserveKillSwitch = preserveKillSwitch)

                when (outcome.kind) {
                    TunnelAttemptOutcomeKind.CLEAN_STOP -> {
                        if (!session.stopFlag.get() && !stopRequested && !hasRecordedDisconnectReason()) {
                            val failure = outcome.failure ?: VpnAndroidFailure.map(VpnAndroidFailure.CODE_UNEXPECTED_STOP)
                            val detail = outcome.detail.ifBlank { "Tunnel disconnected unexpectedly." }
                            host.postDisconnectAlert(
                                exitCode = outcome.exitCode,
                                detail = detail,
                                failure = failure,
                                profileLabel = label,
                                wasConnected = hasEverConnected.get(),
                                userStopRequested = false,
                            )
                            emitTerminalOnce(attemptId, VpnContract.TUNNEL_FAILED, detail, failure)
                        }
                        break
                    }
                    TunnelAttemptOutcomeKind.FATAL_FAILURE -> {
                        host.cancelReconnectAlert()
                        host.postDisconnectAlert(
                            exitCode = outcome.exitCode,
                            detail = outcome.detail,
                            failure = outcome.failure,
                            profileLabel = label,
                            wasConnected = hasEverConnected.get(),
                            userStopRequested = false,
                        )
                        emitTerminalOnce(attemptId, VpnContract.TUNNEL_FAILED, outcome.detail, outcome.failure)
                        break
                    }
                    TunnelAttemptOutcomeKind.RECOVERABLE_DISCONNECT -> {
                        immediateSwitchReconnect =
                            networkInterruptEvent == NetworkTransitionEvent.ACTIVE_NETWORK_SWITCHED
                        if (!immediateSwitchReconnect && network.hasUsableNetwork()) {
                            reconnectAttempt.incrementAndGet()
                        } else if (!network.hasUsableNetwork()) {
                            reconnectAttempt.set(0)
                        }
                        if (TunnelReconnectPolicy.shouldPostStalledReconnectAlert(
                                onlineFailureCount = reconnectAttempt.get(),
                                alreadyNotified = reconnectingAlertShown,
                            )
                        ) {
                            reconnectingAlertShown = true
                            host.showStalledReconnectAlert(label)
                        }
                    }
                }
            }
        } catch (t: Throwable) {
            if (!session.stopFlag.get() && !stopRequested && isAttemptCurrent(attemptId)) {
                val detail = t.message ?: "Tunnel session failed"
                host.emitEngineLog(Log.ERROR, "${prefixAttempt(attemptId)}Tunnel supervisor failed: $detail")
                host.cancelReconnectAlert()
                host.postDisconnectAlert(0, detail, null, label, wasConnected = hasEverConnected.get(), userStopRequested = false)
                emitTerminalOnce(attemptId, VpnContract.TUNNEL_FAILED, detail)
            }
        } finally {
            network?.stop()
            val stillCurrent =
                synchronized(stateLock) {
                    if (activeNetworkPort === network) {
                        activeNetworkPort = null
                    }
                    activeSession === session && activeWorker === currentWorker
                }
            if (stillCurrent || nativeOwnerAcquired) {
                dataplane.prepareShutdown("supervisor finalizing")
                dataplane.closeAfterWorkerExit("supervisor finalizing")
            }
            if (stillCurrent) {
                sessionHasConnected = false
                connectedEmitted = false
                reconnectingAlertShown = false
                currentTunnelIpStack = VpnContract.IP_STACK_UNKNOWN
            }

            var shouldStopService = false
            synchronized(stateLock) {
                if (activeSession === session && activeWorker === currentWorker) {
                    activeSession = null
                    activeWorker = null
                    if (activeAttemptId == attemptId) {
                        activeAttemptId = ""
                    }
                    activeConfig = null
                    shouldStopService = true
                }
            }
            if (nativeOwnerAcquired) {
                nativeSessions.release(owner, reason = "${host.connectionMode} supervisor finalized")
            }
            host.onSessionFinalized(attemptId, currentWorker, shouldStopService)
        }
    }

    private fun handleTerminalPreAttemptFailure(
        attemptId: String,
        label: String,
        hasEverConnected: Boolean,
        outcome: TunnelAttemptOutcome,
    ) {
        host.cancelReconnectAlert()
        host.postDisconnectAlert(
            exitCode = outcome.exitCode,
            detail = outcome.detail,
            failure = outcome.failure,
            profileLabel = label,
            wasConnected = hasEverConnected,
            userStopRequested = false,
        )
        emitTerminalOnce(attemptId, VpnContract.TUNNEL_FAILED, outcome.detail, outcome.failure)
    }

    private fun executeSingleAttempt(
        session: SessionHandle,
        worker: Thread,
        config: TunnelLaunchConfig,
        hasEverConnected: Boolean,
        network: TunnelNetworkPort,
        onConnected: () -> Unit,
    ): TunnelAttemptOutcome {
        val attemptId = session.attemptId
        host.emitEngineLog(Log.DEBUG, "${prefixAttempt(attemptId)}active_network ${network.describeNetworkState()}")
        host.runServerDnsDiagnostics(attemptId, config.server)

        val negotiatedRaw = nativePort.negotiate(config, attemptId, network)
        val negResult = negotiatedRaw.exitCode
        host.emitEngineLog(Log.DEBUG, "${prefixAttempt(attemptId)}nativeNegotiate finished with exit code=$negResult")

        if (session.stopFlag.get() || stopRequested || !isAttemptCurrent(attemptId)) {
            if (negResult == 0) nativePort.closePendingNegotiatedSession()
            return TunnelAttemptOutcome(TunnelAttemptOutcomeKind.CLEAN_STOP, "Stopped by app")
        }
        val negInterrupt = networkInterruptEvent
        if (negResult == VpnBridge.EXIT_STOPPED && negInterrupt == null) {
            return TunnelAttemptOutcome(TunnelAttemptOutcomeKind.CLEAN_STOP, "Canceled before tunnel establishment")
        }
        if (negResult != 0 || negInterrupt != null) {
            if (negResult == 0) nativePort.closePendingNegotiatedSession()
            val code = if (negResult != 0) negResult else VpnBridge.EXIT_NETWORK_LOST
            val failure = negotiatedRaw.failureMap(code) ?: nativePort.failure(code)
            val detail = tunnelExitDetail(code)
            val usableNow = network.hasUsableNetwork()
            if (negInterrupt == null &&
                TunnelReconnectPolicy.shouldFailOnInitialAttempt(
                    hasEverConnected = hasEverConnected || sessionHasConnected,
                    hasUsableNetwork = usableNow,
                    exitCode = code,
                    failure = failure,
                )
            ) {
                return TunnelAttemptOutcome(TunnelAttemptOutcomeKind.FATAL_FAILURE, detail, failure, exitCode = code)
            }
            host.emitEngineLog(
                Log.WARN,
                "${prefixAttempt(attemptId)}Recoverable negotiation exit code=$code interrupt=$negInterrupt",
            )
            return TunnelAttemptOutcome(TunnelAttemptOutcomeKind.RECOVERABLE_DISCONNECT, detail, failure, exitCode = code)
        }

        val validated =
            try {
                validateNegotiation(config, negotiatedRaw, attemptId)
            } catch (e: IOException) {
                nativePort.closePendingNegotiatedSession()
                val detail = e.message ?: "Could not resolve manual DNS server."
                host.emitEngineLog(Log.WARN, "${prefixAttempt(attemptId)}Recoverable DNS resolution failure: $detail")
                return TunnelAttemptOutcome(TunnelAttemptOutcomeKind.RECOVERABLE_DISCONNECT, detail)
            }
                ?: run {
                    nativePort.closePendingNegotiatedSession()
                    return TunnelAttemptOutcome(
                        TunnelAttemptOutcomeKind.FATAL_FAILURE,
                        detail =
                            if (negotiatedRaw.haveIpv6 && !negotiatedRaw.haveIpv4) {
                                tunnelExitDetail(VpnBridge.EXIT_IPV6_MTU_TOO_SMALL)
                            } else {
                                "PPP negotiation did not provide IPv4 or IPv6."
                            },
                        exitCode = if (negotiatedRaw.haveIpv6 && !negotiatedRaw.haveIpv4) VpnBridge.EXIT_IPV6_MTU_TOO_SMALL else 0,
                    )
                }

        currentTunnelIpStack = validated.tunnelIpStack
        return try {
            dataplane.runAttempt(
                TunnelDataplaneAttemptContext(
                    attemptId = attemptId,
                    worker = worker,
                    config = config,
                    negotiated = validated,
                    hasEverConnected = hasEverConnected,
                    network = network,
                    isStopRequested = { session.stopFlag.get() || stopRequested },
                    isAttemptCurrent = { isAttemptCurrent(attemptId) },
                    networkInterruptEvent = { networkInterruptEvent },
                    markConnected = { connectedDetail, notificationText ->
                        if (markAttemptConnected(attemptId, connectedDetail, notificationText)) {
                            onConnected()
                        }
                    },
                    updateConnectingDetail = { detail ->
                        if (!hasEverConnected) {
                            currentTunnelState = VpnContract.TUNNEL_CONNECTING
                            currentTunnelDetail = detail
                            host.emitState(attemptId, VpnContract.TUNNEL_CONNECTING, detail)
                        }
                    },
                    stopNativeOwner = { reason ->
                        nativeSessions.stopOwner(session.owner, reason = reason)
                    },
                ),
            )
        } finally {
            // Safe no-op once the loop ran; releases C sockets/XFRM/keys if runAttempt returned before starting the loop.
            nativePort.closePendingNegotiatedSession()
        }
    }

    private fun validateNegotiation(
        config: TunnelLaunchConfig,
        raw: NativeNegotiatedTunnel,
        attemptId: String,
    ): ValidatedNegotiation? {
        val effectiveMtu =
            TunnelLaunchConfig.sanitizeMtu(
                raw.negotiatedMtu.takeIf { it > 0 } ?: (config.mtu ?: TunnelLaunchConfig.DEFAULT_TUN_MTU),
            )
        val ipv6String = formatIpv6OrNull(raw.clientIpv6)
        val prefixLen6 = raw.clientIpv6PrefixLen.takeIf { it in 1..128 } ?: 64
        val rawHaveIpv6 = raw.haveIpv6 && ipv6String != null
        val haveIpv6 = rawHaveIpv6 && effectiveMtu >= 1280
        if (rawHaveIpv6 && effectiveMtu < 1280) {
            host.emitEngineLog(
                Log.INFO,
                "${prefixAttempt(attemptId)}Skipping IPv6 because effectiveMtu=$effectiveMtu < 1280",
            )
        }
        val haveIpv4 = raw.haveIpv4
        if (!haveIpv4 && !haveIpv6) return null

        val clientIpv4String =
            if (haveIpv4 && raw.clientIpv4.size >= 4 && raw.clientIpv4.all { it in 0..255 } && raw.clientIpv4.any { it != 0 }) {
                "${raw.clientIpv4[0]}.${raw.clientIpv4[1]}.${raw.clientIpv4[2]}.${raw.clientIpv4[3]}"
            } else {
                null
            }
        val peerAddress = decodePeerIp(raw.peerIpAf, raw.peerIp)
        val automaticDns =
            DnsConfigSupport.negotiatedServers(
                raw.primaryDnsIpv4,
                raw.secondaryDnsIpv4,
                raw.primaryDnsIpv6,
                raw.secondaryDnsIpv6,
            )
        val manualDns =
            if (config.dnsAutomatic) {
                emptyList()
            } else {
                DnsConfigSupport.resolveUpstreamServers(config.dnsServers, disableIpv6 = config.disableIpv6)
            }
        return ValidatedNegotiation(
            effectiveMtu = effectiveMtu,
            haveIpv4 = haveIpv4,
            haveIpv6 = haveIpv6,
            clientIpv4Bytes = raw.clientIpv4,
            clientIpv4String = clientIpv4String,
            clientIpv6Bytes = raw.clientIpv6,
            clientIpv6String = ipv6String,
            prefixLen6 = prefixLen6,
            peerAddress = peerAddress,
            tunnelIpStack = computeTunnelIpStack(haveIpv4, haveIpv6),
            automaticDnsServers = automaticDns,
            manualDnsServers = manualDns,
        )
    }

    private fun handleNetworkTransition(
        session: SessionHandle,
        event: NetworkTransitionEvent,
    ) {
        val attemptId = session.attemptId
        if (session.stopFlag.get() || stopRequested || !isAttemptCurrent(attemptId)) return
        when (event) {
            NetworkTransitionEvent.GAINED_USABLE_NETWORK -> {
                host.emitEngineLog(Log.INFO, "${prefixAttempt(attemptId)}Physical network available; waking reconnect loop")
                waitLock.withLock { waitSignal.signalAll() }
            }
            NetworkTransitionEvent.ALL_NETWORKS_LOST,
            NetworkTransitionEvent.ACTIVE_NETWORK_SWITCHED,
            -> {
                host.emitEngineLog(Log.INFO, "${prefixAttempt(attemptId)}Network transition=$event; interrupting active tunnel")
                networkInterruptEvent = event
                nativeSessions.stopOwner(session.owner, reason = "${host.connectionMode} network transition $event")
                waitLock.withLock { waitSignal.signalAll() }
            }
            NetworkTransitionEvent.NONE -> Unit
        }
    }

    private fun waitForRecoveryCondition(
        session: SessionHandle,
        timeoutMs: Long?,
        waitForNetwork: Boolean,
        network: TunnelNetworkPort,
    ) {
        val attemptId = session.attemptId
        val deadlineMs = timeoutMs?.let { elapsedRealtimeMs() + it }
        waitLock.withLock {
            while (!session.stopFlag.get() && !stopRequested && isAttemptCurrent(attemptId)) {
                if (waitForNetwork) {
                    if (network.hasUsableNetwork()) return
                    try {
                        waitSignal.await(2_000L, TimeUnit.MILLISECONDS)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        return
                    }
                } else {
                    if (!network.hasUsableNetwork()) return
                    val remaining = (deadlineMs ?: return) - elapsedRealtimeMs()
                    if (remaining <= 0L) return
                    try {
                        waitSignal.await(remaining.coerceAtMost(2_000L), TimeUnit.MILLISECONDS)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        return
                    }
                }
            }
        }
    }

    private fun shutdownActiveSession(
        reason: String,
        recordReason: String? = null,
    ): Boolean {
        val capturedSession: SessionHandle?
        val capturedWorker: Thread?
        val capturedAttemptId: String
        val capturedNetwork: TunnelNetworkPort?
        val hadActive: Boolean
        synchronized(stateLock) {
            capturedSession = activeSession
            capturedWorker = activeWorker ?: capturedSession?.worker
            capturedAttemptId = activeAttemptId
            hadActive = capturedSession != null || capturedWorker != null || capturedAttemptId.isNotEmpty()
            capturedSession?.stopFlag?.set(true)
            stopRequested = true
            activeSession = null
            activeWorker = null
            activeAttemptId = ""
            activeConfig = null
            capturedNetwork = activeNetworkPort
            activeNetworkPort = null
        }
        if (recordReason != null && capturedAttemptId.isNotEmpty()) {
            recordDisconnectReason(capturedAttemptId, recordReason, Log.INFO)
        }
        waitLock.withLock { waitSignal.signalAll() }
        connectedEmitted = false
        sessionHasConnected = false
        currentTunnelIpStack = VpnContract.IP_STACK_UNKNOWN

        val owner = capturedSession?.owner ?: capturedAttemptId.takeIf { it.isNotEmpty() }?.let(::nativeOwner)
        val cleanupTask =
            Runnable {
                capturedNetwork?.stop()
                nativeSessions.stopOwner(owner, reason = reason)
                dataplane.prepareShutdown(reason)
                if (capturedWorker != null && capturedWorker !== Thread.currentThread()) {
                    capturedWorker.interrupt()
                    try {
                        capturedWorker.join(workerJoinTimeoutMs)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                    }
                }
                if (capturedWorker == null || !capturedWorker.isAlive) {
                    dataplane.closeAfterWorkerExit(reason)
                    if (owner != null) {
                        nativeSessions.release(owner, reason = "$reason completed")
                    }
                }
            }

        if (isMainThread()) {
            val future = stopExecutor.submit(cleanupTask)
            synchronized(stateLock) {
                pendingCleanupFuture = future
            }
        } else {
            cleanupTask.run()
        }
        return hadActive
    }

    private fun stopPreviousWorker(
        prevSession: SessionHandle?,
        prevCleanup: Future<*>?,
        prevNetwork: TunnelNetworkPort?,
        reason: String,
    ) {
        if (prevCleanup != null) {
            try {
                prevCleanup.get(workerJoinTimeoutMs + 1_000L, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            } catch (_: Exception) {
            }
        }
        if (prevSession == null && prevNetwork == null) return
        prevSession?.stopFlag?.set(true)
        prevNetwork?.stop()
        waitLock.withLock { waitSignal.signalAll() }
        val owner = prevSession?.owner
        val worker = prevSession?.worker
        nativeSessions.stopOwner(owner, reason = reason)
        dataplane.prepareShutdown(reason)
        if (worker != null && worker !== Thread.currentThread()) {
            worker.interrupt()
            try {
                worker.join(workerJoinTimeoutMs)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
        if (worker == null || !worker.isAlive) {
            dataplane.closeAfterWorkerExit(reason)
            if (owner != null) {
                nativeSessions.release(owner, reason = "$reason completed")
            }
        }
    }

    private fun emitTerminalOnce(
        attemptId: String,
        state: String,
        detail: String,
        failure: Map<String, Any>? = null,
    ) {
        if (!terminalEmitted.compareAndSet(false, true)) return
        currentTunnelState = state
        currentTunnelDetail = detail
        host.emitState(attemptId, state, detail, failure)
    }

    private fun hasRecordedDisconnectReason(): Boolean =
        synchronized(stateLock) { recordedDisconnectReason != null }

    private fun recordDisconnectReason(attemptId: String, reason: String, level: Int, detail: String? = null) {
        val shouldLog =
            synchronized(stateLock) {
                if (recordedDisconnectReason != null) {
                    false
                } else {
                    recordedDisconnectReason = reason
                    true
                }
            }
        if (!shouldLog) return
        val suffix = if (detail.isNullOrBlank()) "" else " ($detail)"
        host.emitEngineLog(level, "${prefixAttempt(attemptId)}Tunnel disconnect reason=$reason$suffix")
    }

    private fun nativeOwner(attemptId: String): NativeTunnelOwner =
        NativeTunnelOwner(host.connectionMode, attemptId)

    companion object {
        private const val DEFAULT_WORKER_JOIN_TIMEOUT_MS = 5_000L

        private fun defaultStopExecutor(): ExecutorService =
            Executors.newSingleThreadExecutor { runnable ->
                Thread(runnable, "tunnel-stop-lifecycle").apply { isDaemon = true }
            }

        private fun isAndroidMainThread(): Boolean =
            try {
                val main = Looper.getMainLooper()
                main != null && Looper.myLooper() === main
            } catch (_: RuntimeException) {
                false
            }

        internal fun prefixAttempt(attemptId: String): String =
            if (attemptId.isEmpty()) "" else "attempt=$attemptId "

        internal fun shouldIgnoreStopRequest(requestedAttemptId: String, activeAttemptId: String): Boolean =
            requestedAttemptId.isNotEmpty() && activeAttemptId.isNotEmpty() && requestedAttemptId != activeAttemptId

        internal fun computeTunnelIpStack(hasIpv4: Boolean, hasIpv6: Boolean): String =
            when {
                hasIpv4 && hasIpv6 -> VpnContract.IP_STACK_DUAL_STACK
                hasIpv4 -> VpnContract.IP_STACK_IPV4_ONLY
                hasIpv6 -> VpnContract.IP_STACK_IPV6_ONLY
                else -> VpnContract.IP_STACK_UNKNOWN
            }

        internal fun formatIpv6OrNull(bytes: ByteArray): String? {
            if (bytes.size < 16 || bytes.take(16).all { it == 0.toByte() }) return null
            return bytes.copyOf(16).toRfc5952Ipv6Literal()
        }

        internal fun decodePeerIp(af: Int, bytes: ByteArray): InetAddress? =
            when (af) {
                4 -> if (bytes.size >= 4) InetAddress.getByAddress(bytes.copyOfRange(0, 4)) else null
                6 -> if (bytes.size >= 16) InetAddress.getByAddress(bytes.copyOfRange(0, 16)) else null
                else -> null
            }

        internal fun tunnelExitDetail(code: Int): String =
            when (code) {
                1 -> "IPsec negotiation failed. Check the IPsec authentication and server settings."
                2 -> "L2TP handshake failed."
                3 -> "PPP negotiation failed."
                4 -> "Tunnel poll I/O error."
                5 -> "PPTP control handshake failed."
                6 -> "Root (su) is not available on this device. PPTP requires superuser access."
                7 -> "Superuser (root) permission was denied. Grant root access to TunnelForge to use PPTP."
                8 -> "Failed to open raw GRE socket for PPTP."
                9 -> "PPTP MPPE encryption negotiation failed."
                10 -> "Invalid tunnel arguments from the app."
                11 -> "Proxy transport is not implemented yet."
                12 -> "Tunnel stopped"
                13 -> "Network connection lost."
                14 -> "VPN server stopped responding."
                15 -> "VPN server closed the connection."
                16 -> "PPTP server requires MPPE encryption, but MPPE is turned off in this profile."
                17 -> "The VPN server did not accept the selected PPP authentication method."
                18 -> "Software compression negotiation failed."
                19 -> "Multi-link PPP negotiation failed."
                20 -> "IPv6 VPN server requires IPsec NAT-T (UDP/4500)."
                21 -> "PPTP does not support IPv6-only servers."
                22 -> "IPv6 requires an effective tunnel MTU of at least 1280."
                23 -> "Server certificate verification failed."
                24 -> "Client certificate or private key is invalid."
                else -> "Tunnel engine exited with code $code"
            }

        internal fun emitServerDnsDiagnostics(
            attemptId: String,
            server: String,
            logger: (Int, String) -> Unit,
        ) {
            val startNs = System.nanoTime()
            try {
                val addrs = InetAddress.getAllByName(server)
                val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
                val v4 = addrs.filterIsInstance<Inet4Address>()
                val v6 = addrs.filterIsInstance<Inet6Address>()
                val hasPrivateV4 = v4.any { it.isSiteLocalAddress || it.isLoopbackAddress || it.isLinkLocalAddress }
                logger(
                    Log.DEBUG,
                    "${prefixAttempt(attemptId)}server_dns v4Count=${v4.size} v6Count=${v6.size} hasPrivateV4=$hasPrivateV4 resolveMs=$elapsedMs",
                )
            } catch (e: Exception) {
                val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
                logger(
                    Log.WARN,
                    "${prefixAttempt(attemptId)}server_dns failed err=${e.javaClass.simpleName}:${e.message} resolveMs=$elapsedMs",
                )
            }
        }
    }
}
