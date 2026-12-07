package io.github.evokelektrique.tunnelforge

import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TunnelSessionSupervisorTest {
    private fun baseConfig(): TunnelLaunchConfig =
        TunnelLaunchConfig.fromMap(
            mapOf(
                VpnContract.ARG_SERVER to "vpn.example.com",
                VpnContract.ARG_PROFILE_NAME to "Office",
                VpnContract.ARG_USER to "alice",
                VpnContract.ARG_PASSWORD to "secret",
                VpnContract.ARG_PSK to "psk",
            ),
        )!!

    private fun okNegotiation(
        haveIpv4: Boolean = true,
        haveIpv6: Boolean = false,
        mtu: Int = 1400,
    ): NativeNegotiatedTunnel {
        val clientV6 = ByteArray(16)
        if (haveIpv6) {
            clientV6[0] = 0x20
            clientV6[1] = 0x01
            clientV6[2] = 0x0d
            clientV6[3] = 0xb8.toByte()
            clientV6[15] = 0x02
        }
        return NativeNegotiatedTunnel(
            exitCode = VpnBridge.EXIT_OK,
            haveIpv4 = haveIpv4,
            haveIpv6 = haveIpv6,
            clientIpv4 = if (haveIpv4) intArrayOf(10, 0, 0, 2) else IntArray(4),
            primaryDnsIpv4 = if (haveIpv4) intArrayOf(1, 1, 1, 1) else IntArray(4),
            secondaryDnsIpv4 = IntArray(4),
            clientIpv6 = clientV6,
            clientIpv6PrefixLen = if (haveIpv6) 64 else 0,
            primaryDnsIpv6 = ByteArray(16),
            secondaryDnsIpv6 = ByteArray(16),
            peerIpAf = 4,
            peerIp = byteArrayOf(203.toByte(), 0, 113, 9) + ByteArray(12),
            negotiatedMtu = mtu,
            failureKind = 0,
            failureCode = 0,
            failureGeneralError = 0,
        )
    }

    @Test
    fun `stale stop attempt is ignored while matching stop emits TUNNEL_STOPPED`() {
        val host = FakeHost()
        val dataplaneEntered = CountDownLatch(1)
        val releaseDataplane = CountDownLatch(1)
        val dataplane =
            FakeDataplane(
                onRun = { ctx ->
                    ctx.markConnected("connected", "Office")
                    dataplaneEntered.countDown()
                    releaseDataplane.await(5, TimeUnit.SECONDS)
                    TunnelAttemptOutcome(TunnelAttemptOutcomeKind.CLEAN_STOP)
                },
                onShutdown = { releaseDataplane.countDown() },
            )
        val supervisor =
            TunnelSessionSupervisor(
                host = host,
                nativePort = FakeNativePort { okNegotiation() },
                dataplane = dataplane,
                nativeSessions = NativeTunnelSessionCoordinator(stopNativeTunnel = { releaseDataplane.countDown() }, logger = { _, _ -> }),
            )

        supervisor.startSession(baseConfig(), attemptId = "a-2", threadName = "test-sup")
        assertTrue(dataplaneEntered.await(2, TimeUnit.SECONDS))

        assertFalse(supervisor.handleAppStop("a-1"))
        assertTrue(supervisor.hasActiveSession())

        assertTrue(supervisor.handleAppStop("a-2"))
        assertTrue(host.states.any { it.first == "a-2" && it.second == VpnContract.TUNNEL_STOPPED })
        assertFalse(supervisor.hasActiveSession())
    }

    @Test
    fun `initial terminal auth failure fails fast without reconnect loop`() {
        val host = FakeHost()
        val negCalls = AtomicInteger(0)
        val supervisor =
            TunnelSessionSupervisor(
                host = host,
                nativePort =
                    FakeNativePort {
                        negCalls.incrementAndGet()
                        NativeNegotiatedTunnel(
                            exitCode = VpnBridge.EXIT_PPP_AUTH_MISMATCH,
                            haveIpv4 = false,
                            haveIpv6 = false,
                            clientIpv4 = IntArray(4),
                            primaryDnsIpv4 = IntArray(4),
                            secondaryDnsIpv4 = IntArray(4),
                            clientIpv6 = ByteArray(16),
                            clientIpv6PrefixLen = 0,
                            primaryDnsIpv6 = ByteArray(16),
                            secondaryDnsIpv6 = ByteArray(16),
                            peerIpAf = 0,
                            peerIp = ByteArray(16),
                            negotiatedMtu = 0,
                            failureKind = 0,
                            failureCode = 0,
                            failureGeneralError = 0,
                        )
                    },
                dataplane = FakeDataplane(),
                nativeSessions = NativeTunnelSessionCoordinator(stopNativeTunnel = {}, logger = { _, _ -> }),
            )

        supervisor.runSupervisorLoopForTest("a-auth", baseConfig())
        assertEquals(1, negCalls.get())
        val terminal = host.states.last()
        assertEquals(VpnContract.TUNNEL_FAILED, terminal.second)
        assertEquals(TunnelSessionSupervisor.tunnelExitDetail(VpnBridge.EXIT_PPP_AUTH_MISMATCH), terminal.third)
    }

    @Test
    fun `network switch interrupts active attempt and reconnects immediately`() {
        val host = FakeHost()
        val firstConnected = CountDownLatch(1)
        val secondConnected = CountDownLatch(1)
        val releaseFirst = CountDownLatch(1)
        val releaseSecond = CountDownLatch(1)
        val attempts = AtomicInteger(0)

        val dataplane =
            FakeDataplane(
                onRun = { ctx ->
                    val n = attempts.incrementAndGet()
                    ctx.markConnected("connected #$n", "Office")
                    if (n == 1) {
                        firstConnected.countDown()
                        releaseFirst.await(5, TimeUnit.SECONDS)
                        TunnelAttemptOutcome(TunnelAttemptOutcomeKind.RECOVERABLE_DISCONNECT, "Network switch")
                    } else {
                        secondConnected.countDown()
                        releaseSecond.await(5, TimeUnit.SECONDS)
                        TunnelAttemptOutcome(TunnelAttemptOutcomeKind.CLEAN_STOP)
                    }
                },
                onShutdown = {
                    releaseFirst.countDown()
                    releaseSecond.countDown()
                },
            )

        val supervisor =
            TunnelSessionSupervisor(
                host = host,
                nativePort = FakeNativePort { okNegotiation() },
                dataplane = dataplane,
                nativeSessions =
                    NativeTunnelSessionCoordinator(
                        stopNativeTunnel = { releaseFirst.countDown() },
                        logger = { _, _ -> },
                    ),
            )

        supervisor.startSession(baseConfig(), attemptId = "a-switch", threadName = "test-switch")
        assertTrue(firstConnected.await(2, TimeUnit.SECONDS))

        host.emitNetworkTransition(NetworkTransitionEvent.ACTIVE_NETWORK_SWITCHED)
        assertTrue(secondConnected.await(2, TimeUnit.SECONDS))
        assertTrue(host.states.any { it.second == VpnContract.TUNNEL_RECONNECTING })
        assertTrue(dataplane.preserveKillSwitchSeen.get())

        supervisor.handleAppStop("a-switch")
    }

    @Test
    fun `ipv6-only negotiation with MTU below 1280 fails with EXIT_IPV6_MTU_TOO_SMALL`() {
        val host = FakeHost()
        val supervisor =
            TunnelSessionSupervisor(
                host = host,
                nativePort = FakeNativePort { okNegotiation(haveIpv4 = false, haveIpv6 = true, mtu = 1200) },
                dataplane = FakeDataplane(),
                nativeSessions = NativeTunnelSessionCoordinator(stopNativeTunnel = {}, logger = { _, _ -> }),
            )

        supervisor.runSupervisorLoopForTest("a-mtu", baseConfig())
        val terminal = host.states.last()
        assertEquals(VpnContract.TUNNEL_FAILED, terminal.second)
        assertEquals(TunnelSessionSupervisor.tunnelExitDetail(VpnBridge.EXIT_IPV6_MTU_TOO_SMALL), terminal.third)
    }

    @Test
    fun `tunnelExitDetail maps code 12 consistently to Tunnel stopped`() {
        assertEquals("Tunnel stopped", TunnelSessionSupervisor.tunnelExitDetail(VpnBridge.EXIT_STOPPED))
    }

    @Test
    fun `unexpected system termination reports disconnect alert and failure while post-stop does not`() {
        val host = FakeHost()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val supervisor =
            TunnelSessionSupervisor(
                host = host,
                nativePort = FakeNativePort { okNegotiation() },
                dataplane =
                    FakeDataplane(
                        onRun = { ctx ->
                            ctx.markConnected("ok", "Office")
                            entered.countDown()
                            release.await(5, TimeUnit.SECONDS)
                            TunnelAttemptOutcome(TunnelAttemptOutcomeKind.CLEAN_STOP)
                        },
                        onShutdown = { release.countDown() },
                    ),
                nativeSessions = NativeTunnelSessionCoordinator(stopNativeTunnel = { release.countDown() }, logger = { _, _ -> }),
            )

        supervisor.startSession(baseConfig(), attemptId = "a-sys", threadName = "test-sys")
        assertTrue(entered.await(2, TimeUnit.SECONDS))
        assertTrue(supervisor.markTaskRemovedIfActive())

        assertTrue(supervisor.handleSystemTermination(revoked = false))
        assertEquals(1, host.disconnectAlerts.size)
        assertTrue(host.states.any { it.second == VpnContract.TUNNEL_FAILED && it.third.contains("recents") })

        // Subsequent destroy after already stopped must not report again.
        assertFalse(supervisor.handleSystemTermination(revoked = false))
    }

    private class FakeNetworkPort(
        private val onTransition: (NetworkTransitionEvent) -> Unit,
    ) : TunnelNetworkPort {
        val usable = AtomicBoolean(true)
        override fun start() {}
        override fun stop() {}
        override fun hasUsableNetwork(): Boolean = usable.get()
        override fun hasUsableIpv4(): Boolean = true
        override fun hasUsableIpv6(): Boolean = false
        override fun activeInterfaceName(forIpv6: Boolean): String? = "wlan0"
        override fun describeNetworkState(): String = "wifi"
        override fun markTunnelConnected() {}
        override fun resetTunnelConnected() {}
        fun fire(event: NetworkTransitionEvent) = onTransition(event)
    }

    private class FakeHost : TunnelSessionHost {
        override val connectionMode: String = VpnContract.MODE_VPN_TUNNEL
        override val logTag: String = "TestSupervisor"
        override val connectingDetailTemplate: (String) -> String = { "Connecting $it" }
        override val restoringSnapshotDetail: String = "Restoring"

        val states = CopyOnWriteArrayList<Triple<String, String, String>>()
        val disconnectAlerts = CopyOnWriteArrayList<String>()
        private val networkRef = AtomicReference<FakeNetworkPort?>(null)

        fun emitNetworkTransition(event: NetworkTransitionEvent) {
            networkRef.get()?.fire(event)
        }

        override fun createNetworkPort(onTransition: (NetworkTransitionEvent) -> Unit): TunnelNetworkPort =
            FakeNetworkPort(onTransition).also { networkRef.set(it) }

        override fun emitState(attemptId: String, state: String, detail: String, failure: Map<String, Any>?) {
            states.add(Triple(attemptId, state, detail))
        }

        override fun emitEngineLog(level: Int, message: String) {}
        override fun updateNotificationForState(state: String, customText: String?) {}
        override fun showStalledReconnectAlert(profileLabel: String) {}
        override fun cancelReconnectAlert() {}
        override fun cancelAllDisconnectAlerts() {}
        override fun postDisconnectAlert(
            exitCode: Int,
            detail: String,
            failure: Map<String, Any>?,
            profileLabel: String,
            wasConnected: Boolean,
            userStopRequested: Boolean,
        ) {
            disconnectAlerts.add(detail)
        }

        override fun onSessionFinalized(attemptId: String, worker: Thread, shouldStopService: Boolean) {}
    }

    private class FakeNativePort(
        private val negotiateFn: () -> NativeNegotiatedTunnel,
    ) : TunnelNativePort {
        override fun negotiate(
            config: TunnelLaunchConfig,
            attemptId: String,
            network: TunnelNetworkPort,
        ): NativeNegotiatedTunnel = negotiateFn()

        override fun failure(exitCode: Int): Map<String, Any>? = null
    }

    private class FakeDataplane(
        private val onRun: (TunnelDataplaneAttemptContext) -> TunnelAttemptOutcome = {
            TunnelAttemptOutcome(TunnelAttemptOutcomeKind.CLEAN_STOP)
        },
        private val onShutdown: () -> Unit = {},
    ) : TunnelDataplane {
        val preserveKillSwitchSeen = AtomicBoolean(false)

        override fun runAttempt(ctx: TunnelDataplaneAttemptContext): TunnelAttemptOutcome = onRun(ctx)

        override fun teardownAttempt(preserveKillSwitch: Boolean) {
            if (preserveKillSwitch) preserveKillSwitchSeen.set(true)
        }

        override fun shutdownAll(stopReason: String) = onShutdown()
        override fun currentProxyExposure(config: TunnelLaunchConfig?, connected: Boolean): ProxyExposureInfo? = null
        override fun connectedSnapshotDetail(config: TunnelLaunchConfig?): String = "Connected"
    }
}
