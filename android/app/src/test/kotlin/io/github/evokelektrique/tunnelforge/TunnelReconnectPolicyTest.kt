package io.github.evokelektrique.tunnelforge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TunnelReconnectPolicyTest {
    @Test
    fun backoffDoublesAndCapsAtThirtySeconds() {
        assertEquals(1_000L, TunnelReconnectPolicy.backoffMsForAttempt(0))
        assertEquals(2_000L, TunnelReconnectPolicy.backoffMsForAttempt(1))
        assertEquals(4_000L, TunnelReconnectPolicy.backoffMsForAttempt(2))
        assertEquals(8_000L, TunnelReconnectPolicy.backoffMsForAttempt(3))
        assertEquals(16_000L, TunnelReconnectPolicy.backoffMsForAttempt(4))
        assertEquals(30_000L, TunnelReconnectPolicy.backoffMsForAttempt(5))
        assertEquals(30_000L, TunnelReconnectPolicy.backoffMsForAttempt(20))
    }

    @Test
    fun terminalClassifierStopsAuthAndInvalidConfigImmediately() {
        assertTrue(TunnelReconnectPolicy.isTerminalFailure(VpnBridge.EXIT_BAD_ARGS, null))
        assertTrue(TunnelReconnectPolicy.isTerminalFailure(VpnBridge.EXIT_STOPPED, null))
        assertTrue(
            TunnelReconnectPolicy.isTerminalFailure(
                VpnBridge.EXIT_PPP_FAILED,
                mapOf("namespace" to "mschap", "code" to 691, "generalError" to 0),
            ),
        )
        assertTrue(
            TunnelReconnectPolicy.isTerminalFailure(
                VpnBridge.EXIT_PPP_FAILED,
                mapOf("namespace" to "pap", "code" to 1, "generalError" to 0),
            ),
        )
        assertTrue(
            TunnelReconnectPolicy.isTerminalFailure(
                VpnBridge.EXIT_L2TP_FAILED,
                mapOf("namespace" to "l2tp-stopccn", "code" to 4, "generalError" to 0),
            ),
        )
        assertTrue(
            TunnelReconnectPolicy.isTerminalFailure(
                VpnBridge.EXIT_PEER_CLOSED,
                mapOf("namespace" to "l2tp-cdn", "code" to 1, "generalError" to 0),
            ),
        )
        assertTrue(
            TunnelReconnectPolicy.isTerminalFailure(
                VpnBridge.EXIT_PEER_CLOSED,
                null,
            ),
        )
        assertTrue(TunnelReconnectPolicy.isTerminalFailure(VpnBridge.EXIT_ROOT_UNAVAILABLE, null))
        assertTrue(TunnelReconnectPolicy.isTerminalFailure(VpnBridge.EXIT_ROOT_DENIED, null))
        assertTrue(TunnelReconnectPolicy.isTerminalFailure(VpnBridge.EXIT_GRE_SOCKET_FAILED, null))
        assertTrue(TunnelReconnectPolicy.isTerminalFailure(VpnBridge.EXIT_MPPE_FAILED, null))
        assertTrue(TunnelReconnectPolicy.isTerminalFailure(VpnBridge.EXIT_MPPE_REQUIRED_BY_PEER, null))
        assertTrue(TunnelReconnectPolicy.isTerminalFailure(VpnBridge.EXIT_PPP_AUTH_MISMATCH, null))
        assertTrue(TunnelReconnectPolicy.isTerminalFailure(VpnBridge.EXIT_COMPRESSION_FAILED, null))
        assertTrue(TunnelReconnectPolicy.isTerminalFailure(VpnBridge.EXIT_MULTILINK_FAILED, null))
        assertTrue(
            TunnelReconnectPolicy.isTerminalFailure(
                VpnBridge.EXIT_PPTP_FAILED,
                mapOf("namespace" to "pptp-ctrl", "code" to 4, "generalError" to 0),
            ),
        )
        assertTrue(
            TunnelReconnectPolicy.isTerminalFailure(
                VpnBridge.EXIT_PPTP_FAILED,
                mapOf("namespace" to "pptp-call", "code" to 7, "generalError" to 0),
            ),
        )
    }

    @Test
    fun recoverableClassifierRetriesNetworkLossAndDeadPeer() {
        assertFalse(TunnelReconnectPolicy.isTerminalFailure(VpnBridge.EXIT_NETWORK_LOST, null))
        assertFalse(TunnelReconnectPolicy.isTerminalFailure(VpnBridge.EXIT_PEER_UNREACHABLE, null))
        assertFalse(TunnelReconnectPolicy.isTerminalFailure(VpnBridge.EXIT_POLL_ERROR, null))
        assertFalse(
            TunnelReconnectPolicy.isTerminalFailure(
                VpnBridge.EXIT_L2TP_FAILED,
                mapOf("namespace" to "l2tp-stopccn", "code" to 1, "generalError" to 0),
            ),
        )
    }

    @Test
    fun initialAttemptFailsIkeOnlineButWaitsOffline() {
        assertTrue(
            TunnelReconnectPolicy.shouldFailOnInitialAttempt(
                hasEverConnected = false,
                hasUsableNetwork = true,
                exitCode = VpnBridge.EXIT_IKE_FAILED,
                failure = null,
            ),
        )
        assertFalse(
            TunnelReconnectPolicy.shouldFailOnInitialAttempt(
                hasEverConnected = false,
                hasUsableNetwork = false,
                exitCode = VpnBridge.EXIT_IKE_FAILED,
                failure = null,
            ),
        )
        assertFalse(
            TunnelReconnectPolicy.shouldFailOnInitialAttempt(
                hasEverConnected = true,
                hasUsableNetwork = true,
                exitCode = VpnBridge.EXIT_IKE_FAILED,
                failure = null,
            ),
        )
        assertTrue(
            TunnelReconnectPolicy.shouldFailOnInitialAttempt(
                hasEverConnected = false,
                hasUsableNetwork = true,
                exitCode = VpnBridge.EXIT_PPTP_FAILED,
                failure = null,
            ),
        )
        assertFalse(
            TunnelReconnectPolicy.shouldFailOnInitialAttempt(
                hasEverConnected = false,
                hasUsableNetwork = false,
                exitCode = VpnBridge.EXIT_PPTP_FAILED,
                failure = null,
            ),
        )
    }

    @Test
    fun networkTrackerHandlesLossSwitchAndRecovery() {
        val tracker = PhysicalNetworkTracker()
        assertFalse(tracker.hasUsableNetwork())

        // Cellular + WiFi available during startup
        assertEquals(
            NetworkTransitionEvent.GAINED_USABLE_NETWORK,
            tracker.onNetworkAvailable(handle = 1L, tier = TransportTier.CELLULAR),
        )
        assertEquals(
            NetworkTransitionEvent.NONE,
            tracker.onNetworkAvailable(handle = 2L, tier = TransportTier.WIFI),
        )
        assertTrue(tracker.hasUsableNetwork())

        // Mark connected on WiFi
        tracker.markConnected()

        // WiFi lost -> falls back to cellular -> active switch
        assertEquals(
            NetworkTransitionEvent.ACTIVE_NETWORK_SWITCHED,
            tracker.onNetworkLost(2L),
        )
        assertTrue(tracker.hasUsableNetwork())

        // Cellular lost -> all networks lost
        assertEquals(
            NetworkTransitionEvent.ALL_NETWORKS_LOST,
            tracker.onNetworkLost(1L),
        )
        assertFalse(tracker.hasUsableNetwork())

        // WiFi returns -> gained network
        assertEquals(
            NetworkTransitionEvent.GAINED_USABLE_NETWORK,
            tracker.onNetworkAvailable(handle = 3L, tier = TransportTier.WIFI),
        )
        assertTrue(tracker.hasUsableNetwork())
    }

    @Test
    fun keepsPreferredHandleOnEqualTierNetwork() {
        val tracker = PhysicalNetworkTracker()
        assertEquals(
            NetworkTransitionEvent.GAINED_USABLE_NETWORK,
            tracker.onNetworkAvailable(handle = 10L, tier = TransportTier.WIFI),
        )
        tracker.markConnected()
        assertEquals(10L, tracker.preferredHandle())

        assertEquals(
            NetworkTransitionEvent.NONE,
            tracker.onNetworkAvailable(handle = 11L, tier = TransportTier.WIFI),
        )
        assertEquals(10L, tracker.preferredHandle())
    }

    @Test
    fun disconnectNotificationFormatsSpecificReasonsAndAlertGates() {
        assertTrue(
            TunnelDisconnectNotification.isPeerTeardownFailure(
                VpnBridge.EXIT_PEER_CLOSED,
                null,
            ),
        )
        assertEquals(
            TunnelDisconnectNotification.LocalizedReasonSpec(R.string.tunnel_reason_cdn_1),
            TunnelDisconnectNotification.resolveReasonSpec(
                failure = mapOf("namespace" to "l2tp-cdn", "code" to 1, "generalError" to 0),
                exitCode = 0,
            ),
        )
        assertEquals(
            TunnelDisconnectNotification.LocalizedReasonSpec(R.string.tunnel_reason_stopccn_6),
            TunnelDisconnectNotification.resolveReasonSpec(
                failure = mapOf("namespace" to "l2tp-stopccn", "code" to 6, "generalError" to 0),
                exitCode = 0,
            ),
        )
        assertEquals(
            TunnelDisconnectNotification.LocalizedReasonSpec(
                R.string.tunnel_reason_stopccn_2,
                generalErrorResId = R.string.tunnel_reason_general_8,
            ),
            TunnelDisconnectNotification.resolveReasonSpec(
                failure = mapOf("namespace" to "l2tp-stopccn", "code" to 2, "generalError" to 8),
                exitCode = 0,
            ),
        )
        assertEquals(
            TunnelDisconnectNotification.LocalizedReasonSpec(R.string.tunnel_reason_auth_failed),
            TunnelDisconnectNotification.resolveReasonSpec(
                failure = mapOf("namespace" to "mschap", "code" to 691, "generalError" to 0),
                exitCode = 0,
            ),
        )
        assertEquals(
            TunnelDisconnectNotification.LocalizedReasonSpec(R.string.tunnel_reason_android_1),
            TunnelDisconnectNotification.resolveReasonSpec(
                failure = VpnAndroidFailure.map(VpnAndroidFailure.CODE_VPN_REVOKED),
                exitCode = 0,
            ),
        )
        assertEquals(
            TunnelDisconnectNotification.LocalizedReasonSpec(R.string.tunnel_reason_engine_7),
            TunnelDisconnectNotification.resolveReasonSpec(
                failure = mapOf("namespace" to "engine", "code" to VpnBridge.EXIT_ROOT_DENIED, "generalError" to 0),
                exitCode = 0,
            ),
        )
        assertEquals(
            TunnelDisconnectNotification.LocalizedReasonSpec(
                R.string.tunnel_reason_pptp_ctrl,
                formatArg = 4,
            ),
            TunnelDisconnectNotification.resolveReasonSpec(
                failure = mapOf("namespace" to "pptp-ctrl", "code" to 4, "generalError" to 0),
                exitCode = 0,
            ),
        )
        assertEquals(
            "Work: Connection lost. Reconnecting in background...",
            TunnelDisconnectNotification.formatStalledReconnectMessage(profileLabel = "Work"),
        )

        // Foreground gating: skip alert on initial connect failure in foreground; allow in background or after connect.
        assertFalse(
            TunnelDisconnectNotification.shouldPostDisconnectAlert(
                userStopRequested = false,
                hasEverConnected = false,
                isAppForeground = true,
            ),
        )
        assertTrue(
            TunnelDisconnectNotification.shouldPostDisconnectAlert(
                userStopRequested = false,
                hasEverConnected = false,
                isAppForeground = false,
            ),
        )
        assertTrue(
            TunnelDisconnectNotification.shouldPostDisconnectAlert(
                userStopRequested = false,
                hasEverConnected = true,
                isAppForeground = true,
            ),
        )
        assertFalse(
            TunnelDisconnectNotification.shouldPostDisconnectAlert(
                userStopRequested = true,
                hasEverConnected = true,
                isAppForeground = false,
            ),
        )

        // Stalled-reconnect alert threshold & one-shot suppression.
        assertFalse(TunnelReconnectPolicy.shouldPostStalledReconnectAlert(onlineFailureCount = 2, alreadyNotified = false))
        assertTrue(TunnelReconnectPolicy.shouldPostStalledReconnectAlert(onlineFailureCount = 3, alreadyNotified = false))
        assertFalse(TunnelReconnectPolicy.shouldPostStalledReconnectAlert(onlineFailureCount = 3, alreadyNotified = true))
    }

    @Test
    fun ipv6ExitCodesAreTerminalAndMapToDisconnectNotifications() {
        assertTrue(TunnelReconnectPolicy.isTerminalFailure(VpnBridge.EXIT_IPV6_NATT_REQUIRED, null))
        assertTrue(TunnelReconnectPolicy.isTerminalFailure(VpnBridge.EXIT_PPTP_IPV6_UNSUPPORTED, null))
        assertTrue(TunnelReconnectPolicy.isTerminalFailure(VpnBridge.EXIT_IPV6_MTU_TOO_SMALL, null))

        assertEquals(
            TunnelDisconnectNotification.LocalizedReasonSpec(R.string.tunnel_reason_engine_20),
            TunnelDisconnectNotification.resolveReasonSpec(failure = null, exitCode = VpnBridge.EXIT_IPV6_NATT_REQUIRED),
        )
        assertEquals(
            TunnelDisconnectNotification.LocalizedReasonSpec(R.string.tunnel_reason_engine_21),
            TunnelDisconnectNotification.resolveReasonSpec(failure = null, exitCode = VpnBridge.EXIT_PPTP_IPV6_UNSUPPORTED),
        )
        assertEquals(
            TunnelDisconnectNotification.LocalizedReasonSpec(R.string.tunnel_reason_engine_22),
            TunnelDisconnectNotification.resolveReasonSpec(failure = null, exitCode = VpnBridge.EXIT_IPV6_MTU_TOO_SMALL),
        )
    }

    @Test
    fun certExitCodesAreTerminalAndMapToDisconnectNotifications() {
        assertTrue(TunnelReconnectPolicy.isTerminalFailure(VpnBridge.EXIT_CERT_VERIFY_FAILED, null))
        assertTrue(TunnelReconnectPolicy.isTerminalFailure(VpnBridge.EXIT_CERT_INVALID, null))

        assertEquals(
            TunnelDisconnectNotification.LocalizedReasonSpec(R.string.tunnel_reason_engine_23),
            TunnelDisconnectNotification.resolveReasonSpec(failure = null, exitCode = VpnBridge.EXIT_CERT_VERIFY_FAILED),
        )
        assertEquals(
            TunnelDisconnectNotification.LocalizedReasonSpec(R.string.tunnel_reason_engine_24),
            TunnelDisconnectNotification.resolveReasonSpec(failure = null, exitCode = VpnBridge.EXIT_CERT_INVALID),
        )
    }

    @Test
    fun networkLinkSnapshotHandles464XlatStackedInterface() {
        val xlat =
            NetworkLinkSnapshot(
                baseInterfaceName = "rmnet_data0",
                stackedIpv4InterfaceName = "v4-rmnet_data0",
                hasDefaultV4 = false,
                hasDefaultV6 = true,
                hasIpv4Address = false,
                hasGlobalIpv6Address = true,
            )
        assertTrue(xlat.hasUsableIpv4())
        assertTrue(xlat.hasUsableIpv6())
        assertEquals("v4-rmnet_data0", xlat.interfaceNameForFamily(forIpv6 = false))
        assertEquals("rmnet_data0", xlat.interfaceNameForFamily(forIpv6 = true))
    }
}
