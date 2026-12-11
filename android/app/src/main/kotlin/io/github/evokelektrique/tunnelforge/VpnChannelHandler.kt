package io.github.evokelektrique.tunnelforge

import android.app.Activity
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.net.VpnService
import android.os.Build
import android.os.Handler
import androidx.core.graphics.createBitmap
import androidx.core.graphics.scale
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.ByteArrayOutputStream
import java.util.concurrent.Executor
import java.util.concurrent.RejectedExecutionException

/** MethodChannel handler for VPN connect/disconnect, split-tunnel apps, proxy ports, and cert parsing. */
internal class VpnChannelHandler(
    private val activity: Activity,
    private val mainHandler: Handler,
    private val diagnosticsExecutor: Executor,
    private val ioExecutor: Executor,
    private val batteryController: BatteryOptimizationController,
    private val onRequestVpnPermission: (Intent, MethodChannel.Result) -> Unit,
    private val onStartConnectIntent: (Intent, MethodChannel.Result) -> Unit,
) : MethodChannel.MethodCallHandler {
    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            VpnContract.LIST_VPN_CANDIDATE_APPS -> {
                try {
                    diagnosticsExecutor.execute {
                        try {
                            val apps = installedAppsForVpnPicker()
                            mainHandler.post { result.success(apps) }
                        } catch (e: Exception) {
                            AppLog.e(TAG, "listVpnCandidateApps failed", e)
                            mainHandler.post { result.error("list_apps_failed", e.message, null) }
                        }
                    }
                } catch (_: RejectedExecutionException) {
                    result.error("executor_unavailable", "Diagnostics executor stopped", null)
                }
            }

            VpnContract.GET_APP_ICON -> {
                val pkg = call.arguments as? String
                if (pkg.isNullOrBlank()) {
                    result.error("bad_args", "package name required", null)
                    return
                }
                val sizePx = (40 * activity.resources.displayMetrics.density).toInt().coerceIn(32, 128)
                try {
                    diagnosticsExecutor.execute {
                        val png =
                            try {
                                drawableToPngBytes(activity.packageManager.getApplicationIcon(pkg), sizePx)
                            } catch (e: Exception) {
                                AppLog.w(TAG, "getAppIcon failed for $pkg: ${e.message}")
                                null
                            }
                        mainHandler.post { result.success(png) }
                    }
                } catch (_: RejectedExecutionException) {
                    result.success(null)
                }
            }

            VpnContract.PREPARE_VPN -> {
                val intent = VpnService.prepare(activity)
                if (intent == null) {
                    result.success(true)
                } else {
                    onRequestVpnPermission(intent, result)
                }
            }

            VpnContract.CONNECT -> handleConnect(call, result)

            VpnContract.DISCONNECT -> {
                val args = call.arguments as? Map<*, *>
                val rawMode = args?.get(VpnContract.ARG_CONNECTION_MODE)?.toString()
                val attemptId = args?.get(VpnContract.ARG_ATTEMPT_ID)?.toString().orEmpty()
                TunnelServiceLauncher.stop(activity, rawMode, attemptId)
                result.success(null)
            }

            VpnContract.SET_LOG_LEVEL -> {
                val args = call.arguments as? Map<*, *>
                val rawLevel = args?.get(VpnContract.ARG_LOG_LEVEL) as? String
                EngineLogPolicy.update(EngineLogLevel.fromWireValue(rawLevel))
                result.success(null)
            }

            VpnContract.GET_RUNTIME_STATE -> result.success(currentRuntimeState())
            VpnContract.GET_BATTERY_OPTIMIZATION_STATUS -> result.success(batteryController.status())
            VpnContract.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS ->
                batteryController.requestIgnoreBatteryOptimizations(result)
            VpnContract.OPEN_BATTERY_OPTIMIZATION_SETTINGS ->
                result.success(batteryController.openBatteryOptimizationSettings())
            VpnContract.OPEN_MANUFACTURER_BACKGROUND_SETTINGS ->
                result.success(batteryController.openManufacturerBackgroundSettings())

            VpnContract.CHECK_PROXY_PORT_AVAILABLE -> handleCheckProxyPort(call, result)

            VpnContract.PARSE_PKCS12 -> {
                val args = call.arguments as? Map<*, *>
                val bytes = args?.get(VpnContract.ARG_CERT_BYTES) as? ByteArray
                val password = args?.get(VpnContract.ARG_CERT_PASSWORD) as? String
                dispatchCertParse(bytes, "Missing PKCS#12 bytes.", "Failed to parse PKCS#12 bundle.", result) { raw ->
                    val parsed = IpsecCertificateHelper.parsePkcs12(raw, password)
                    mapOf(
                        VpnContract.ARG_CLIENT_CERT_PEM to parsed.clientCertPem,
                        VpnContract.ARG_CLIENT_KEY_PEM to parsed.clientKeyPem,
                        VpnContract.ARG_CA_CERT_PEM to parsed.caCertPem,
                        VpnContract.ARG_CLIENT_CERT_SUMMARY to parsed.clientSummary,
                        VpnContract.ARG_CA_CERT_SUMMARY to parsed.caSummary,
                    )
                }
            }

            VpnContract.PARSE_X509_CERT -> {
                val args = call.arguments as? Map<*, *>
                val bytes = args?.get(VpnContract.ARG_CERT_BYTES) as? ByteArray
                dispatchCertParse(bytes, "Missing certificate bytes.", "Failed to parse X.509 certificate.", result) { raw ->
                    val parsed = IpsecCertificateHelper.parseX509Certificates(raw)
                    mapOf(
                        VpnContract.ARG_CERT_PEM to parsed.certPem,
                        VpnContract.ARG_CERT_SUMMARY to parsed.summary,
                    )
                }
            }

            VpnContract.PARSE_PRIVATE_KEY -> {
                val args = call.arguments as? Map<*, *>
                val bytes = args?.get(VpnContract.ARG_CERT_BYTES) as? ByteArray
                val password = args?.get(VpnContract.ARG_CERT_PASSWORD) as? String
                val expectedCertPem = args?.get(VpnContract.ARG_CLIENT_CERT_PEM) as? String
                dispatchCertParse(bytes, "Missing private key bytes.", "Failed to parse private key.", result) { raw ->
                    val keyPem = IpsecCertificateHelper.parsePrivateKey(raw, password, expectedCertPem)
                    mapOf(VpnContract.ARG_KEY_PEM to keyPem)
                }
            }

            else -> result.notImplemented()
        }
    }

    private fun handleConnect(call: MethodCall, result: MethodChannel.Result) {
        val args = call.arguments as? Map<*, *>
        if (args == null) {
            result.error("bad_args", "Expected map", null)
            return
        }
        val attemptId = args[VpnContract.ARG_ATTEMPT_ID] as? String ?: ""
        val rawServer = args[VpnContract.ARG_SERVER] as? String
        val config = TunnelLaunchConfig.fromMap(args, requireNonBlankServer = true)
        if (config == null || rawServer == null) {
            result.error("bad_args", "server required", null)
            return
        }
        if (config.proxyHttpPort == config.proxySocksPort) {
            result.error("bad_args", "HTTP and SOCKS5 ports must differ", null)
            return
        }
        if (config.connectionMode == VpnContract.MODE_VPN_TUNNEL && VpnService.prepare(activity) != null) {
            result.error("vpn_permission", "VPN permission not granted", null)
            return
        }
        TunnelServiceLauncher.prepareForStart(config.connectionMode)
        val intent = TunnelServiceLauncher.buildStartIntent(activity, config, attemptId)
        onStartConnectIntent(intent, result)
    }

    private fun handleCheckProxyPort(call: MethodCall, result: MethodChannel.Result) {
        val args = call.arguments as? Map<*, *>
        val port = (args?.get(VpnContract.ARG_PORT) as? Number)?.toInt()
        val allowLan = args?.get(VpnContract.ARG_PROXY_ALLOW_LAN) as? Boolean ?: false
        if (port == null || !ProxyPortAllocator.isAllowedPort(port)) {
            result.success(false)
            return
        }
        try {
            ioExecutor.execute {
                val available =
                    try {
                        val bindHosts =
                            if (!allowLan) {
                                listOf(ProxyExposureInfo.LOOPBACK, ProxyExposureInfo.LOOPBACK_IPV6)
                            } else {
                                LanProxyAddressResolver(activity).resolve(
                                    httpPort = port,
                                    socksPort = port,
                                    lanRequested = true,
                                ).listenerBindAddresses()
                            }
                        ProxyPortAllocator.isAvailableOnAllHosts(port, bindHosts)
                    } catch (t: Throwable) {
                        AppLog.w(TAG, "checkProxyPortAvailable failed port=$port: ${t.message}")
                        null
                    }
                mainHandler.post { result.success(available) }
            }
        } catch (_: RejectedExecutionException) {
            result.success(null)
        }
    }

    private fun dispatchCertParse(
        bytes: ByteArray?,
        missingMessage: String,
        fallbackErrorMessage: String,
        result: MethodChannel.Result,
        parseFn: (ByteArray) -> Map<String, Any?>,
    ) {
        if (bytes == null) {
            result.error(IpsecCertificateHelper.ERROR_INVALID_FORMAT, missingMessage, null)
            return
        }
        try {
            ioExecutor.execute {
                try {
                    val payload = parseFn(bytes)
                    mainHandler.post { result.success(payload) }
                } catch (e: CertificateImportException) {
                    mainHandler.post { result.error(e.code, e.message, null) }
                } catch (_: Throwable) {
                    mainHandler.post {
                        result.error(IpsecCertificateHelper.ERROR_INVALID_FORMAT, fallbackErrorMessage, null)
                    }
                }
            }
        } catch (_: RejectedExecutionException) {
            result.error("busy", "Certificate import is busy; try again.", null)
        }
    }

    private fun currentRuntimeState(): Map<String, Any?> {
        TunnelVpnService.runtimeSnapshot()?.let { return it }
        ProxyTunnelService.runtimeSnapshot()?.let { return it }
        return RuntimeStateSnapshot.tunnel(
            state = VpnContract.TUNNEL_STOPPED,
            detail = "Idle",
            attemptId = "",
            connectionMode = VpnContract.MODE_VPN_TUNNEL,
            lastTerminal = VpnTunnelEvents.consumePendingTerminal(),
        )
    }

    private fun installedAppsForVpnPicker(): List<Map<String, String>> {
        val pm = activity.packageManager
        val selfPkg = activity.packageName
        val installed =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledApplications(
                    PackageManager.ApplicationInfoFlags.of(PackageManager.GET_META_DATA.toLong()),
                )
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledApplications(PackageManager.GET_META_DATA)
            }
        val seen = LinkedHashSet<String>()
        val pairs = mutableListOf<Pair<String, String>>()
        for (info in installed) {
            val pkg = info.packageName ?: continue
            if (pkg == selfPkg) continue
            val isPureSystem =
                (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                    (info.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
            if (isPureSystem || !seen.add(pkg)) continue
            val label = runCatching { info.loadLabel(pm).toString().ifBlank { pkg } }.getOrDefault(pkg)
            pairs.add(pkg to label)
        }
        return pairs.sortedBy { it.second.lowercase() }.map { mapOf("packageName" to it.first, "label" to it.second) }
    }

    private fun drawableToPngBytes(drawable: Drawable, sizePx: Int): ByteArray {
        val bitmap =
            if (drawable is BitmapDrawable && drawable.bitmap != null && !drawable.bitmap.isRecycled) {
                drawable.bitmap.scale(sizePx, sizePx)
            } else {
                createBitmap(sizePx, sizePx).also { bmp ->
                    val canvas = Canvas(bmp)
                    drawable.setBounds(0, 0, sizePx, sizePx)
                    drawable.draw(canvas)
                }
            }
        val stream = ByteArrayOutputStream()
        bitmap.compress(Bitmap.CompressFormat.PNG, 92, stream)
        return stream.toByteArray()
    }

    companion object {
        private const val TAG = "VpnChannelHandler"
    }
}
