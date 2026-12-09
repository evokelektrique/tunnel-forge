package io.github.evokelektrique.tunnelforge

import android.app.ForegroundServiceStartNotAllowedException
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.annotation.RequiresApi

internal data class VpnDisconnectTargets(
    val stopVpn: Boolean,
    val stopProxy: Boolean,
)

internal object VpnDisconnectDispatchPolicy {
    fun targetsForConnectionMode(connectionMode: String?): VpnDisconnectTargets =
        when (connectionMode) {
            VpnContract.MODE_PROXY_ONLY -> VpnDisconnectTargets(stopVpn = false, stopProxy = true)
            VpnContract.MODE_VPN_TUNNEL -> VpnDisconnectTargets(stopVpn = true, stopProxy = false)
            else -> VpnDisconnectTargets(stopVpn = true, stopProxy = true)
        }
}

internal object VpnConnectModeSwitchPolicy {
    fun cleanupTargetsForStart(connectionMode: String): VpnDisconnectTargets =
        when (connectionMode) {
            VpnContract.MODE_PROXY_ONLY -> VpnDisconnectTargets(stopVpn = true, stopProxy = false)
            VpnContract.MODE_VPN_TUNNEL -> VpnDisconnectTargets(stopVpn = false, stopProxy = true)
            else -> VpnDisconnectTargets(stopVpn = true, stopProxy = true)
        }
}

/** Shared builder and foreground-service dispatcher for VPN and local-proxy sessions. */
internal object TunnelServiceLauncher {
    fun buildStartIntent(
        context: Context,
        config: TunnelLaunchConfig,
        attemptId: String,
    ): Intent {
        val targetClass =
            if (config.connectionMode == VpnContract.MODE_PROXY_ONLY) {
                ProxyTunnelService::class.java
            } else {
                TunnelVpnService::class.java
            }
        val startAction =
            if (config.connectionMode == VpnContract.MODE_PROXY_ONLY) {
                ProxyTunnelService.ACTION_START
            } else {
                TunnelVpnService.ACTION_START
            }
        return Intent(context, targetClass).apply {
            action = startAction
            config.writeToIntent(this, attemptId)
        }
    }

    fun prepareForStart(connectionMode: String) {
        val cleanupTargets = VpnConnectModeSwitchPolicy.cleanupTargetsForStart(connectionMode)
        if (cleanupTargets.stopVpn) {
            TunnelVpnService.stopActiveSessionForModeSwitch("starting $connectionMode")
        }
        if (cleanupTargets.stopProxy) {
            ProxyTunnelService.stopActiveSessionForModeSwitch("starting $connectionMode")
        }
    }

    fun startForegroundWorkerService(context: Context, intent: Intent) {
        context.startForegroundService(intent)
    }

    fun isForegroundServiceStartNotAllowed(error: Throwable): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && isForegroundServiceStartNotAllowedApi31(error)

    @RequiresApi(Build.VERSION_CODES.S)
    private fun isForegroundServiceStartNotAllowedApi31(error: Throwable): Boolean =
        error is ForegroundServiceStartNotAllowedException

    fun stop(
        context: Context,
        connectionMode: String?,
        attemptId: String = "",
    ) {
        val targets = VpnDisconnectDispatchPolicy.targetsForConnectionMode(connectionMode)
        if (targets.stopVpn) {
            try {
                context.startService(
                    Intent(context, TunnelVpnService::class.java).apply {
                        action = TunnelVpnService.ACTION_STOP
                        if (attemptId.isNotEmpty()) {
                            putExtra(TunnelLaunchConfig.EXTRA_ATTEMPT_ID, attemptId)
                        }
                    },
                )
            } catch (e: IllegalStateException) {
                AppLog.w("TunnelServiceLauncher", "stop vpn skipped (service not running in background): ${e.message}")
            }
        }
        if (targets.stopProxy) {
            try {
                context.startService(
                    Intent(context, ProxyTunnelService::class.java).apply {
                        action = ProxyTunnelService.ACTION_STOP
                        if (attemptId.isNotEmpty()) {
                            putExtra(TunnelLaunchConfig.EXTRA_ATTEMPT_ID, attemptId)
                        }
                    },
                )
            } catch (e: IllegalStateException) {
                AppLog.w("TunnelServiceLauncher", "stop proxy skipped (service not running in background): ${e.message}")
            }
        }
    }
}
