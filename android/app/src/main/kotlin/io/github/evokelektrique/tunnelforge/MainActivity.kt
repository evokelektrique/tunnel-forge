package io.github.evokelektrique.tunnelforge

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.app.UiModeManager
import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.OpenableColumns
import android.provider.Settings
import android.util.Log
import android.view.accessibility.AccessibilityManager
import androidx.core.content.IntentCompat
import androidx.core.graphics.createBitmap
import androidx.core.graphics.scale
import androidx.core.net.toUri
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

class MainActivity : FlutterActivity() {

    private var vpnPermissionResult: MethodChannel.Result? = null
    private var notificationPermissionResult: MethodChannel.Result? = null
    private var subscriptionNotificationPermissionResult: MethodChannel.Result? = null
    private var batteryOptimizationPermissionResult: MethodChannel.Result? = null
    private var awaitingBatteryOptimizationReturn = false
    private var pendingConnectIntent: Intent? = null
    private var vpnChannel: MethodChannel? = null
    private var quickSettingsChannel: MethodChannel? = null
    private var profileTransferChannel: MethodChannel? = null
    private var subscriptionChannel: MethodChannel? = null
    private var appUpdateChannel: MethodChannel? = null
    private var profileTransferConsumerReady = false
    private var quickSettingsConnectConsumerReady = false
    private var pendingQuickSettingsConnect = false
    private var freshColdLaunchPending = false
    private val pendingProfileTransfers = mutableListOf<Map<String, Any?>>()
    private val mainHandler = Handler(Looper.getMainLooper())
    private val diagnosticsExecutor =
        Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "tf-diagnostics").apply { isDaemon = true }
        }
    private val appUpdateExecutor =
        Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "tf-app-update").apply { isDaemon = true }
        }
    private val profileTransferExecutor =
        ThreadPoolExecutor(
            0,
            PROFILE_IMPORT_MAX_CONCURRENT_READS,
            30L,
            TimeUnit.SECONDS,
            SynchronousQueue(),
            { runnable ->
                Thread(runnable, "tf-profile-import").apply { isDaemon = true }
            },
        )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val launchedFromHistory =
            ((intent?.flags ?: 0) and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY) != 0
        freshColdLaunchPending =
            AppUpdateInstaller.UPDATER_ENABLED &&
                savedInstanceState == null &&
                !launchedFromHistory
        if (AppUpdateInstaller.UPDATER_ENABLED && savedInstanceState == null) {
            runCatching {
                appUpdateExecutor.execute {
                    AppUpdateInstaller.cleanupCachedUpdates(applicationContext)
                }
            }
        }
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        BatteryOptimizationLogPolicy.shared.resetSession()
        QuickSettingsTileController.init(this)
        val vpnChannel = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, VpnContract.METHOD_CHANNEL)
        this.vpnChannel = vpnChannel
        quickSettingsConnectConsumerReady = false
        quickSettingsChannel =
            MethodChannel(
                flutterEngine.dartExecutor.binaryMessenger,
                QuickSettingsContract.METHOD_CHANNEL,
            ).also { channel ->
                channel.setMethodCallHandler { call, result ->
                    when (call.method) {
                        QuickSettingsContract.SYNC_PROFILE -> {
                            val args = call.arguments as? Map<*, *>
                            val config = args?.let { TunnelLaunchConfig.fromMap(it, requireNonBlankServer = true) }
                            QuickSettingsConfigStore.create(this).save(config)
                            QuickSettingsTileController.requestUpdate(this)
                            result.success(null)
                        }
                        QuickSettingsContract.CONSUME_PENDING_CONNECT -> {
                            quickSettingsConnectConsumerReady = true
                            val pending = pendingQuickSettingsConnect
                            pendingQuickSettingsConnect = false
                            result.success(pending)
                        }
                        else -> result.notImplemented()
                    }
                }
            }
        val appInfoChannel =
            MethodChannel(
                flutterEngine.dartExecutor.binaryMessenger,
                AppInfoContract.METHOD_CHANNEL,
            )
        appUpdateChannel =
            MethodChannel(
                flutterEngine.dartExecutor.binaryMessenger,
                AppUpdateContract.METHOD_CHANNEL,
            ).also { channel ->
                channel.setMethodCallHandler { call, result ->
                    when (call.method) {
                        AppUpdateContract.IS_UPDATER_ENABLED -> {
                            result.success(AppUpdateInstaller.UPDATER_ENABLED)
                        }
                        AppUpdateContract.CONSUME_FRESH_COLD_LAUNCH -> {
                            val pending = freshColdLaunchPending
                            freshColdLaunchPending = false
                            result.success(pending)
                        }
                        AppUpdateContract.GET_SUPPORTED_ABIS -> {
                            result.success(Build.SUPPORTED_ABIS.toList())
                        }
                        AppUpdateContract.START_DOWNLOAD -> {
                            if (!AppUpdateInstaller.UPDATER_ENABLED) {
                                result.error("updater_disabled", "In-app updater is disabled in this build.", null)
                                return@setMethodCallHandler
                            }
                            val args = call.arguments as? Map<*, *>
                            val url = args?.get(AppUpdateContract.ARG_URL)?.toString().orEmpty()
                            val fileName = args?.get(AppUpdateContract.ARG_FILE_NAME)?.toString().orEmpty()
                            val expectedSha256 = args?.get(AppUpdateContract.ARG_EXPECTED_SHA256)?.toString().orEmpty()
                            val expectedSizeBytes = (args?.get(AppUpdateContract.ARG_SIZE_BYTES) as? Number)?.toLong()
                            try {
                                appUpdateExecutor.execute {
                                    AppUpdateInstaller.startDownload(
                                        context = applicationContext,
                                        rawUrl = url,
                                        fileName = fileName,
                                        expectedSha256 = expectedSha256,
                                        expectedSizeBytes = expectedSizeBytes,
                                    ) { event ->
                                        mainHandler.post {
                                            appUpdateChannel?.invokeMethod(AppUpdateContract.ON_DOWNLOAD_EVENT, event)
                                        }
                                    }
                                }
                                result.success(null)
                            } catch (e: RejectedExecutionException) {
                                result.error("update_executor_unavailable", e.message, null)
                            }
                        }
                        AppUpdateContract.CANCEL_DOWNLOAD -> {
                            AppUpdateInstaller.cancelDownload()
                            result.success(null)
                        }
                        AppUpdateContract.INSTALL_APK -> {
                            if (!AppUpdateInstaller.UPDATER_ENABLED) {
                                result.success(false)
                                return@setMethodCallHandler
                            }
                            val fileName = call.arguments as? String
                            if (fileName.isNullOrBlank()) {
                                result.error("bad_args", "APK filename required", null)
                                return@setMethodCallHandler
                            }
                            try {
                                appUpdateExecutor.execute {
                                    try {
                                        val ok = AppUpdateInstaller.installApk(applicationContext, fileName)
                                        mainHandler.post { result.success(ok) }
                                    } catch (e: SecurityException) {
                                        AppLog.w(TAG, "installApk security error: ${e.message}")
                                        mainHandler.post { result.error("install_security", e.message, null) }
                                    } catch (e: Exception) {
                                        AppLog.w(TAG, "installApk failed: ${e.message}")
                                        mainHandler.post { result.error("install_failed", e.message, null) }
                                    }
                                }
                            } catch (e: RejectedExecutionException) {
                                result.error("update_executor_unavailable", e.message, null)
                            }
                        }
                        AppUpdateContract.GET_DEBUG_SELF_APK_INFO -> {
                            if (!AppUpdateInstaller.UPDATER_ENABLED) {
                                result.success(null)
                                return@setMethodCallHandler
                            }
                            try {
                                appUpdateExecutor.execute {
                                    val info = AppUpdateInstaller.getDebugSelfApkInfo(applicationContext)
                                    val payload =
                                        info?.let {
                                            mapOf(
                                                AppUpdateContract.ARG_FILE_NAME to it.fileName,
                                                AppUpdateContract.ARG_SIZE_BYTES to it.sizeBytes,
                                                AppUpdateContract.ARG_SHA256 to it.sha256,
                                            )
                                        }
                                    mainHandler.post { result.success(payload) }
                                }
                            } catch (e: RejectedExecutionException) {
                                result.error("update_executor_unavailable", e.message, null)
                            }
                        }
                        AppUpdateContract.START_DEBUG_SELF_UPDATE_COPY -> {
                            if (!AppUpdateInstaller.UPDATER_ENABLED) {
                                result.error("updater_disabled", "In-app updater is disabled in this build.", null)
                                return@setMethodCallHandler
                            }
                            val args = call.arguments as? Map<*, *>
                            val expectedSha256 = args?.get(AppUpdateContract.ARG_EXPECTED_SHA256)?.toString().orEmpty()
                            try {
                                appUpdateExecutor.execute {
                                    AppUpdateInstaller.startDebugSelfUpdateCopy(
                                        context = applicationContext,
                                        expectedSha256 = expectedSha256,
                                    ) { event ->
                                        mainHandler.post {
                                            appUpdateChannel?.invokeMethod(AppUpdateContract.ON_DOWNLOAD_EVENT, event)
                                        }
                                    }
                                }
                                result.success(null)
                            } catch (e: RejectedExecutionException) {
                                result.error("update_executor_unavailable", e.message, null)
                            }
                        }
                        else -> result.notImplemented()
                    }
                }
            }
        profileTransferConsumerReady = false
        profileTransferChannel =
            MethodChannel(
                flutterEngine.dartExecutor.binaryMessenger,
                ProfileTransferContract.METHOD_CHANNEL,
            ).also { channel ->
                channel.setMethodCallHandler { call, result ->
                    when (call.method) {
                        ProfileTransferContract.CONSUME_PENDING_TRANSFERS -> {
                            profileTransferConsumerReady = true
                            val pending = ArrayList(pendingProfileTransfers)
                            pendingProfileTransfers.clear()
                            result.success(pending)
                        }
                        else -> result.notImplemented()
                    }
                }
            }
        subscriptionChannel =
            MethodChannel(
                flutterEngine.dartExecutor.binaryMessenger,
                SubscriptionContract.METHOD_CHANNEL,
            ).also { channel ->
                channel.setMethodCallHandler(
                    SubscriptionChannelHandler(
                        context = this,
                        onRequestNotificationPermission = { pendingResult ->
                            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU || hasPostNotificationsPermission()) {
                                pendingResult.success(true)
                            } else if (subscriptionNotificationPermissionResult != null) {
                                pendingResult.success(false)
                            } else {
                                subscriptionNotificationPermissionResult = pendingResult
                                requestPermissions(
                                    arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                                    REQUEST_SUBSCRIPTION_POST_NOTIFICATIONS,
                                )
                            }
                        },
                    ),
                )
                SubscriptionLiveBridge.attach(channel)
            }
        appInfoChannel.setMethodCallHandler { call, result ->
            when (call.method) {
                AppInfoContract.SET_THEME_MODE -> {
                    // Android 12+ renders the starting window before Flutter starts.
                    // Persist the app override with Android so that splash matches it.
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                        val mode = when (call.arguments as? String) {
                            "dark" -> UiModeManager.MODE_NIGHT_YES
                            "light" -> UiModeManager.MODE_NIGHT_NO
                            else -> UiModeManager.MODE_NIGHT_AUTO
                        }
                        getSystemService(UiModeManager::class.java)?.setApplicationNightMode(mode)
                    }
                    result.success(null)
                }
                AppInfoContract.SET_APP_LOCALE -> {
                    AppLocaleSupport.applyAppLocale(this, call.arguments as? String)
                    result.success(null)
                }
                AppInfoContract.GET_INSTALLED_VERSION -> {
                    try {
                        result.success(installedVersionInfo())
                    } catch (e: Exception) {
                        AppLog.e(TAG, "getInstalledVersion failed", e)
                        result.error("app_info_failed", e.message, null)
                    }
                }
                AppInfoContract.IS_ROOT_DETECTED -> {
                    diagnosticsExecutor.execute {
                        val detected = RootAccessDetector.isRootDetected()
                        mainHandler.post { result.success(detected) }
                    }
                }
                AppInfoContract.GET_RECOMMENDED_TIMEOUT_MILLIS -> {
                    val args = call.arguments as? Map<*, *>
                    val originalMs = (args?.get(AppInfoContract.ARG_ORIGINAL_TIMEOUT_MS) as? Number)?.toInt() ?: 3000
                    val hasControls = args?.get(AppInfoContract.ARG_HAS_CONTROLS) == true
                    result.success(resolveRecommendedTimeoutMillis(originalMs, hasControls))
                }
                else -> result.notImplemented()
            }
        }
        val diagnosticsChannel =
            MethodChannel(
                flutterEngine.dartExecutor.binaryMessenger,
                DiagnosticsContract.METHOD_CHANNEL,
            )
        diagnosticsChannel.setMethodCallHandler { call, result ->
            when (call.method) {
                DiagnosticsContract.APPEND_LOGS -> {
                    val entries = call.arguments as? List<*>
                    if (entries != null) {
                        for (raw in entries) {
                            val item = raw as? Map<*, *> ?: continue
                            val ts = (item[DiagnosticsContract.ARG_TS] as? Number)?.toLong() ?: System.currentTimeMillis()
                            val priority = priorityFromDartLevel(item[DiagnosticsContract.ARG_LEVEL]?.toString())
                            val source =
                                item[DiagnosticsContract.ARG_SOURCE]?.toString()?.takeIf { it.isNotBlank() }
                                    ?: VpnContract.LOG_SOURCE_DART
                            val tag = item[DiagnosticsContract.ARG_TAG]?.toString() ?: ""
                            val message = item[DiagnosticsContract.ARG_MESSAGE]?.toString() ?: ""
                            DiagnosticLog.write(priority, source, tag, message, ts)
                        }
                    }
                    result.success(null)
                }
                DiagnosticsContract.READ_LOG_TAIL -> {
                    val args = call.arguments as? Map<*, *>
                    val maxLines = (args?.get(DiagnosticsContract.ARG_MAX_LINES) as? Number)?.toInt() ?: 5000
                    diagnosticsExecutor.execute {
                        val tail = DiagnosticLog.readTail(maxLines)
                        mainHandler.post { result.success(tail) }
                    }
                }
                DiagnosticsContract.EXPORT_LOGS -> {
                    val args = call.arguments as? Map<*, *>
                    val includeTombstone = args?.get(DiagnosticsContract.ARG_INCLUDE_TOMBSTONE) == true
                    val targetCacheDir = cacheDir
                    val appContext = applicationContext
                    diagnosticsExecutor.execute {
                        val headerMessage = RuntimeEnvironmentInfo.describe(appContext, mode = "export")
                        val paths =
                            DiagnosticLog.exportPaths(
                                cacheDir = targetCacheDir,
                                includeTombstone = includeTombstone,
                                headerTag = RuntimeEnvironmentInfo.TAG,
                                headerMessage = headerMessage,
                            )
                        mainHandler.post { result.success(paths) }
                    }
                }
                DiagnosticsContract.HAS_TOMBSTONE -> {
                    result.success(DiagnosticLog.hasTombstone())
                }
                DiagnosticsContract.CLEAR_LOGS -> {
                    diagnosticsExecutor.execute {
                        DiagnosticLog.clear()
                        mainHandler.post { result.success(null) }
                    }
                }
                else -> result.notImplemented()
            }
        }
        handleProfileTransferIntent(intent)
        handleQuickSettingsConnectIntent(intent)
        VpnTunnelEvents.attach(vpnChannel)
        vpnChannel.setMethodCallHandler { call, result ->
            when (call.method) {
                VpnContract.LIST_VPN_CANDIDATE_APPS -> {
                    diagnosticsExecutor.execute {
                        try {
                            val apps = installedAppsForVpnPicker()
                            mainHandler.post { result.success(apps) }
                        } catch (e: Exception) {
                            AppLog.e(TAG, "listVpnCandidateApps failed", e)
                            mainHandler.post { result.error("list_apps_failed", e.message, null) }
                        }
                    }
                }
                VpnContract.GET_APP_ICON -> {
                    val pkg = call.arguments as? String
                    if (pkg.isNullOrBlank()) {
                        result.error("bad_args", "package name required", null)
                        return@setMethodCallHandler
                    }
                    val sizePx = (40 * resources.displayMetrics.density).toInt().coerceIn(32, 128)
                    diagnosticsExecutor.execute {
                        val png =
                            try {
                                val drawable = packageManager.getApplicationIcon(pkg)
                                drawableToPngBytes(drawable, sizePx)
                            } catch (e: Exception) {
                                AppLog.w(TAG, "getAppIcon failed for $pkg: ${e.message}")
                                null
                            }
                        mainHandler.post { result.success(png) }
                    }
                }
                VpnContract.PREPARE_VPN -> {
                    AppLog.d(TAG, "vpn_call prepareVpn start")
                    val intent = VpnService.prepare(this)
                    if (intent == null) {
                        AppLog.d(TAG, "vpn_call prepareVpn result granted=true (already)")
                        result.success(true)
                    } else {
                        vpnPermissionResult = result
                        AppLog.d(TAG, "vpn_call prepareVpn result needs_ui=true")
                        startActivityForResult(intent, REQUEST_VPN_PERMISSION)
                    }
                }
                VpnContract.CONNECT -> {
                    val args = call.arguments as? Map<*, *>
                    if (args == null) {
                        AppLog.e(TAG, "vpn_call connect rejected bad_args (non-map)")
                        result.error("bad_args", "Expected map", null)
                        return@setMethodCallHandler
                    }
                    val attemptId = args[VpnContract.ARG_ATTEMPT_ID] as? String ?: ""
                    val rawServer = args[VpnContract.ARG_SERVER] as? String
                    val config = TunnelLaunchConfig.fromMap(args, requireNonBlankServer = true)
                    if (config == null || rawServer == null) {
                        AppLog.e(TAG, "vpn_call connect rejected bad_args (server required) attempt=$attemptId")
                        result.error("bad_args", "server required", null)
                        return@setMethodCallHandler
                    }
                    if (config.proxyHttpPort == config.proxySocksPort) {
                        AppLog.e(TAG, "vpn_call connect rejected bad_args (duplicate proxy ports) attempt=$attemptId")
                        result.error("bad_args", "HTTP and SOCKS5 ports must differ", null)
                        return@setMethodCallHandler
                    }
                    val hasScheme = config.server.contains("://")
                    val hasPort = config.server.count { it == ':' } == 1 && !config.server.contains("::")
                    if (config.server != rawServer) {
                        AppLog.w(TAG, "vpn_call connect server had leading/trailing whitespace attempt=$attemptId")
                    }
                    if (hasScheme) {
                        AppLog.w(TAG, "vpn_call connect server looks like URL; expected host only attempt=$attemptId server=${config.server}")
                    }
                    if (hasPort) {
                        AppLog.w(TAG, "vpn_call connect server includes port; expected host only attempt=$attemptId server=${config.server}")
                    }
                    if (config.connectionMode == VpnContract.MODE_VPN_TUNNEL) {
                        val prep = VpnService.prepare(this)
                        if (prep != null) {
                            AppLog.e(TAG, "vpn_call connect rejected vpn_permission attempt=$attemptId")
                            result.error("vpn_permission", "VPN permission not granted", null)
                            return@setMethodCallHandler
                        }
                    }
                    AppLog.d(
                        TAG,
                        "vpn_call connect start attempt=$attemptId protocol=${config.protocol} ipsecAuth=${config.ipsecAuth} hasClientCert=${config.clientCertPem.isNotEmpty()} hasCustomCa=${config.caCertPem.isNotEmpty()} verifyServerCert=${config.verifyServerCert} server=${config.server} userPresent=${config.user.isNotEmpty()} pskPresent=${config.psk.isNotEmpty()} dnsMode=${if (config.dnsAutomatic) "automatic" else "manual"} dns=${config.dnsServers.joinToString(",") { "${it.host}[${it.protocol.shortLabel}]" }} mtu=${config.mtu?.toString() ?: "auto"} mode=${config.connectionMode} splitTunnelEnabled=${config.splitTunnelEnabled} splitTunnelMode=${config.splitTunnelMode} inclusiveApps=${config.inclusivePackages.size} exclusiveApps=${config.exclusivePackages.size} http=${config.proxyHttpPort} socks=${config.proxySocksPort} lan=${config.proxyAllowLan}",
                    )
                    TunnelServiceLauncher.prepareForStart(config.connectionMode)
                    val intent = TunnelServiceLauncher.buildStartIntent(this, config, attemptId)
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !hasPostNotificationsPermission()) {
                        if (notificationPermissionResult != null) {
                            result.error("notification_permission_pending", "Notification permission request already in progress", null)
                            return@setMethodCallHandler
                        }
                        notificationPermissionResult = result
                        pendingConnectIntent = intent
                        AppLog.d(TAG, "vpn_call connect requesting POST_NOTIFICATIONS attempt=$attemptId")
                        requestPermissions(
                            arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                            REQUEST_POST_NOTIFICATIONS,
                        )
                        return@setMethodCallHandler
                    }
                    dispatchConnectIntent(intent, result, "vpn_call connect")
                }
                VpnContract.SET_LOG_LEVEL -> {
                    val args = call.arguments as? Map<*, *>
                    val rawLevel = args?.get(VpnContract.ARG_LOG_LEVEL) as? String
                    EngineLogPolicy.update(EngineLogLevel.fromWireValue(rawLevel))
                    result.success(null)
                }
                VpnContract.GET_RUNTIME_STATE -> {
                    result.success(currentRuntimeState())
                }
                VpnContract.GET_BATTERY_OPTIMIZATION_STATUS -> {
                    result.success(batteryOptimizationStatus())
                }
                VpnContract.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS -> {
                    requestIgnoreBatteryOptimizations(result)
                }
                VpnContract.OPEN_BATTERY_OPTIMIZATION_SETTINGS -> {
                    result.success(openBatteryOptimizationSettings())
                }
                VpnContract.OPEN_MANUFACTURER_BACKGROUND_SETTINGS -> {
                    result.success(openManufacturerBackgroundSettings())
                }
                VpnContract.CHECK_PROXY_PORT_AVAILABLE -> {
                    val args = call.arguments as? Map<*, *>
                    val port = (args?.get(VpnContract.ARG_PORT) as? Number)?.toInt()
                    val allowLan = args?.get(VpnContract.ARG_PROXY_ALLOW_LAN) as? Boolean ?: false
                    if (port == null || !ProxyPortAllocator.isAllowedPort(port)) {
                        result.success(false)
                        return@setMethodCallHandler
                    }
                    try {
                        profileTransferExecutor.execute {
                            val available =
                                try {
                                    val bindHosts =
                                        if (!allowLan) {
                                            listOf(ProxyExposureInfo.LOOPBACK, ProxyExposureInfo.LOOPBACK_IPV6)
                                        } else {
                                            LanProxyAddressResolver(this).resolve(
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
                VpnContract.PARSE_PKCS12 -> {
                    val args = call.arguments as? Map<*, *>
                    val bytes = args?.get(VpnContract.ARG_CERT_BYTES) as? ByteArray
                    val password = args?.get(VpnContract.ARG_CERT_PASSWORD) as? String
                    if (bytes == null) {
                        result.error(IpsecCertificateHelper.ERROR_INVALID_FORMAT, "Missing PKCS#12 bytes.", null)
                        return@setMethodCallHandler
                    }
                    try {
                        profileTransferExecutor.execute {
                            try {
                                val parsed = IpsecCertificateHelper.parsePkcs12(bytes, password)
                                mainHandler.post {
                                    result.success(
                                        mapOf(
                                            VpnContract.ARG_CLIENT_CERT_PEM to parsed.clientCertPem,
                                            VpnContract.ARG_CLIENT_KEY_PEM to parsed.clientKeyPem,
                                            VpnContract.ARG_CA_CERT_PEM to parsed.caCertPem,
                                            VpnContract.ARG_CLIENT_CERT_SUMMARY to parsed.clientSummary,
                                            VpnContract.ARG_CA_CERT_SUMMARY to parsed.caSummary,
                                        ),
                                    )
                                }
                            } catch (e: CertificateImportException) {
                                mainHandler.post { result.error(e.code, e.message, null) }
                            } catch (_: Throwable) {
                                mainHandler.post {
                                    result.error(
                                        IpsecCertificateHelper.ERROR_INVALID_FORMAT,
                                        "Failed to parse PKCS#12 bundle.",
                                        null,
                                    )
                                }
                            }
                        }
                    } catch (_: RejectedExecutionException) {
                        result.error("busy", "Certificate import is busy; try again.", null)
                    }
                }
                VpnContract.PARSE_X509_CERT -> {
                    val args = call.arguments as? Map<*, *>
                    val bytes = args?.get(VpnContract.ARG_CERT_BYTES) as? ByteArray
                    if (bytes == null) {
                        result.error(IpsecCertificateHelper.ERROR_INVALID_FORMAT, "Missing certificate bytes.", null)
                        return@setMethodCallHandler
                    }
                    try {
                        profileTransferExecutor.execute {
                            try {
                                val parsed = IpsecCertificateHelper.parseX509Certificates(bytes)
                                mainHandler.post {
                                    result.success(
                                        mapOf(
                                            VpnContract.ARG_CERT_PEM to parsed.certPem,
                                            VpnContract.ARG_CERT_SUMMARY to parsed.summary,
                                        ),
                                    )
                                }
                            } catch (e: CertificateImportException) {
                                mainHandler.post { result.error(e.code, e.message, null) }
                            } catch (_: Throwable) {
                                mainHandler.post {
                                    result.error(
                                        IpsecCertificateHelper.ERROR_INVALID_FORMAT,
                                        "Failed to parse X.509 certificate.",
                                        null,
                                    )
                                }
                            }
                        }
                    } catch (_: RejectedExecutionException) {
                        result.error("busy", "Certificate import is busy; try again.", null)
                    }
                }
                VpnContract.PARSE_PRIVATE_KEY -> {
                    val args = call.arguments as? Map<*, *>
                    val bytes = args?.get(VpnContract.ARG_CERT_BYTES) as? ByteArray
                    val password = args?.get(VpnContract.ARG_CERT_PASSWORD) as? String
                    val expectedCertPem = args?.get(VpnContract.ARG_CLIENT_CERT_PEM) as? String
                    if (bytes == null) {
                        result.error(IpsecCertificateHelper.ERROR_INVALID_FORMAT, "Missing private key bytes.", null)
                        return@setMethodCallHandler
                    }
                    try {
                        profileTransferExecutor.execute {
                            try {
                                val keyPem = IpsecCertificateHelper.parsePrivateKey(bytes, password, expectedCertPem)
                                mainHandler.post {
                                    result.success(mapOf(VpnContract.ARG_KEY_PEM to keyPem))
                                }
                            } catch (e: CertificateImportException) {
                                mainHandler.post { result.error(e.code, e.message, null) }
                            } catch (_: Throwable) {
                                mainHandler.post {
                                    result.error(
                                        IpsecCertificateHelper.ERROR_INVALID_FORMAT,
                                        "Failed to parse private key.",
                                        null,
                                    )
                                }
                            }
                        }
                    } catch (_: RejectedExecutionException) {
                        result.error("busy", "Certificate import is busy; try again.", null)
                    }
                }
                VpnContract.DISCONNECT -> {
                    val args = call.arguments as? Map<*, *>
                    val rawMode = args?.get(VpnContract.ARG_CONNECTION_MODE)?.toString()
                    val attemptId = args?.get(VpnContract.ARG_ATTEMPT_ID)?.toString().orEmpty()
                    val targets = VpnDisconnectDispatchPolicy.targetsForConnectionMode(rawMode)
                    AppLog.d(
                        TAG,
                        "vpn_call disconnect dispatched action=ACTION_STOP mode=${rawMode.orEmpty().ifEmpty { "all" }} attempt=$attemptId vpn=${targets.stopVpn} proxy=${targets.stopProxy}",
                    )
                    TunnelServiceLauncher.stop(this, rawMode, attemptId)
                    result.success(null)
                }
                else -> result.notImplemented()
            }
        }
    }

    private fun installedVersionInfo(): Map<String, String> {
        val packageInfo =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getPackageInfo(
                    packageName,
                    PackageManager.PackageInfoFlags.of(0),
                )
            } else {
                @Suppress("DEPRECATION")
                packageManager.getPackageInfo(packageName, 0)
            }
        val versionName = packageInfo.versionName?.trim().orEmpty()
        val buildNumber = packageInfo.longVersionCode.toString()
        return mapOf(
            AppInfoContract.ARG_VERSION_NAME to versionName,
            AppInfoContract.ARG_BUILD_NUMBER to buildNumber,
        )
    }

    private fun resolveRecommendedTimeoutMillis(originalMs: Int, hasControls: Boolean): Int {
        val safeOriginal = originalMs.coerceAtLeast(0)
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return safeOriginal
        val am = getSystemService(AccessibilityManager::class.java) ?: return safeOriginal
        var flags = AccessibilityManager.FLAG_CONTENT_TEXT
        if (hasControls) {
            flags = flags or AccessibilityManager.FLAG_CONTENT_CONTROLS
        }
        return am.getRecommendedTimeoutMillis(safeOriginal, flags).coerceAtLeast(safeOriginal)
    }

    override fun onPause() {
        AppForegroundTracker.setForeground(false)
        mainHandler.removeCallbacksAndMessages(BATTERY_REFRESH_CALLBACK_TOKEN)
        super.onPause()
    }

    override fun onPostResume() {
        super.onPostResume()
        AppForegroundTracker.setForeground(true)
        TunnelDisconnectNotification.cancelAll(this)
        dispatchBatteryOptimizationStatusOnReturn()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) {
            dispatchBatteryOptimizationStatusOnReturn()
        }
    }

    override fun onDestroy() {
        AppForegroundTracker.setForeground(false)
        vpnPermissionResult = null
        notificationPermissionResult = null
        subscriptionNotificationPermissionResult = null
        batteryOptimizationPermissionResult = null
        awaitingBatteryOptimizationReturn = false
        pendingConnectIntent = null
        profileTransferConsumerReady = false
        quickSettingsConnectConsumerReady = false
        pendingQuickSettingsConnect = false
        profileTransferChannel = null
        quickSettingsChannel = null
        appUpdateChannel = null
        AppUpdateInstaller.cancelDownload()
        subscriptionChannel?.let(SubscriptionLiveBridge::detach)
        subscriptionChannel = null
        mainHandler.removeCallbacksAndMessages(PROFILE_IMPORT_CALLBACK_TOKEN)
        mainHandler.removeCallbacksAndMessages(BATTERY_REFRESH_CALLBACK_TOKEN)
        mainHandler.removeCallbacksAndMessages(BATTERY_PERMISSION_RESULT_CALLBACK_TOKEN)
        profileTransferExecutor.shutdownNow()
        diagnosticsExecutor.shutdownNow()
        appUpdateExecutor.shutdownNow()
        vpnChannel?.let { VpnTunnelEvents.detach(it) }
        vpnChannel = null
        super.onDestroy()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleProfileTransferIntent(intent)
        handleQuickSettingsConnectIntent(intent)
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQUEST_BATTERY_OPTIMIZATION) {
            val pending = batteryOptimizationPermissionResult ?: return
            batteryOptimizationPermissionResult = null
            resolveBatteryOptimizationPermissionResult(pending, BATTERY_RESULT_POLL_MAX_ATTEMPTS)
            return
        }
        if (requestCode != REQUEST_VPN_PERMISSION) return
        val pending = vpnPermissionResult ?: return
        vpnPermissionResult = null
        AppLog.d(TAG, "vpn_call prepareVpn result_code=$resultCode")
        if (resultCode == Activity.RESULT_OK) {
            pending.success(true)
        } else {
            pending.success(false)
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQUEST_SUBSCRIPTION_POST_NOTIFICATIONS) {
            val pending = subscriptionNotificationPermissionResult ?: return
            subscriptionNotificationPermissionResult = null
            val granted =
                grantResults.isNotEmpty() &&
                    grantResults[0] == PackageManager.PERMISSION_GRANTED
            pending.success(granted)
            return
        }
        if (requestCode != REQUEST_POST_NOTIFICATIONS) return
        val pending = notificationPermissionResult ?: return
        val connectIntent = pendingConnectIntent
        notificationPermissionResult = null
        pendingConnectIntent = null
        val granted =
            grantResults.isNotEmpty() &&
                grantResults[0] == PackageManager.PERMISSION_GRANTED
        if (!granted) {
            AppLog.w(TAG, "vpn_call connect rejected notification_permission")
            pending.error("notification_permission", "Notification permission is required to show VPN status", null)
            return
        }
        if (connectIntent == null) {
            pending.error("internal", "Missing pending VPN connect intent", null)
            return
        }
        dispatchConnectIntent(connectIntent, pending, "vpn_call connect after notification grant")
    }

    /**
     * All installed apps relevant for per-app VPN, excluding this app and pure system packages
     * (user-installed and updated system apps such as Play-updated Chrome are included).
     * Requires [android.permission.QUERY_ALL_PACKAGES] on Android 11+ for a complete list.
     */
    private fun installedAppsForVpnPicker(): List<Map<String, String>> {
        val pm = packageManager
        val selfPkg = packageName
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
            val flags = info.flags
            val isPureSystem =
                (flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                    (flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
            if (isPureSystem) continue
            if (!seen.add(pkg)) continue
            val label =
                try {
                    info.loadLabel(pm).toString().ifBlank { pkg }
                } catch (_: Exception) {
                    pkg
                }
            pairs.add(pkg to label)
        }
        return pairs
            .sortedBy { it.second.lowercase() }
            .map { mapOf("packageName" to it.first, "label" to it.second) }
    }

    private fun drawableToPngBytes(drawable: Drawable, sizePx: Int): ByteArray {
        val bitmap = drawableToBitmap(drawable, sizePx)
        val stream = ByteArrayOutputStream()
        bitmap.compress(Bitmap.CompressFormat.PNG, 92, stream)
        return stream.toByteArray()
    }

    private fun drawableToBitmap(drawable: Drawable, sizePx: Int): Bitmap {
        if (drawable is BitmapDrawable) {
            val existing = drawable.bitmap
            if (existing != null && !existing.isRecycled) {
                return existing.scale(sizePx, sizePx)
            }
        }
        val bmp = createBitmap(sizePx, sizePx)
        val canvas = Canvas(bmp)
        drawable.setBounds(0, 0, sizePx, sizePx)
        drawable.draw(canvas)
        return bmp
    }

    private fun dispatchConnectIntent(intent: Intent, result: MethodChannel.Result, logPrefix: String) {
        try {
            TunnelServiceLauncher.startForegroundWorkerService(this, intent)
            AppLog.d(TAG, "$logPrefix dispatched")
            result.success(null)
        } catch (e: SecurityException) {
            AppLog.e(TAG, "$logPrefix failed security_exception", e)
            result.error(
                "start_service_failed",
                "Android rejected starting the service.",
                null,
            )
        } catch (e: RuntimeException) {
            if (TunnelServiceLauncher.isForegroundServiceStartNotAllowed(e)) {
                AppLog.e(TAG, "$logPrefix failed foreground_service_start_not_allowed", e)
                result.error(
                    "start_service_failed",
                    "Android blocked starting the foreground service.",
                    null,
                )
            } else {
                AppLog.e(TAG, "$logPrefix failed runtime_exception", e)
                result.error(
                    "start_service_failed",
                    "Could not start the tunnel service.",
                    null,
                )
            }
        }
    }

    private fun currentRuntimeState(): Map<String, Any?> {
        val vpnSnapshot = TunnelVpnService.runtimeSnapshot()
        if (vpnSnapshot != null) {
            return vpnSnapshot
        }
        val proxySnapshot = ProxyTunnelService.runtimeSnapshot()
        if (proxySnapshot != null) {
            return proxySnapshot
        }
        return RuntimeStateSnapshot.tunnel(
            state = VpnContract.TUNNEL_STOPPED,
            detail = "Idle",
            attemptId = "",
            connectionMode = VpnContract.MODE_VPN_TUNNEL,
            lastTerminal = VpnTunnelEvents.consumePendingTerminal(),
        )
    }

    private fun batteryOptimizationStatus(): Map<String, Any?> {
        return mapOf(
            VpnContract.ARG_BATTERY_OPTIMIZATION_STATE to BatteryOptimizationDiagnostics.stateName(this),
            VpnContract.ARG_BATTERY_OPTIMIZATION_POWER_SAVE_MODE to isPowerSaveMode(),
            VpnContract.ARG_BATTERY_OPTIMIZATION_MANUFACTURER to Build.MANUFACTURER.orEmpty(),
            VpnContract.ARG_BATTERY_OPTIMIZATION_ANDROID_SDK_INT to Build.VERSION.SDK_INT,
        )
    }

    // This user-initiated request keeps the VPN available during Doze.
    @SuppressLint("BatteryLife")
    private fun requestIgnoreBatteryOptimizations(result: MethodChannel.Result) {
        if (isIgnoringBatteryOptimizations()) {
            BatteryOptimizationLogPolicy.shared.markUnrestrictedLogged()
            result.success(batteryOptimizationResult(BATTERY_OUTCOME_ALREADY_ALLOWED))
            return
        }
        if (batteryOptimizationPermissionResult != null) {
            result.success(
                batteryOptimizationResult(
                    BATTERY_OUTCOME_FAILED,
                    "Battery optimization request already in progress.",
                ),
            )
            return
        }
        val requestIntent =
            Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                data = "package:$packageName".toUri()
            }
        if (launchSafely(requestIntent, REQUEST_BATTERY_OPTIMIZATION)) {
            batteryOptimizationPermissionResult = result
            awaitingBatteryOptimizationReturn = true
            AppLog.d(TAG, "battery_optimization request dialog opened")
        } else {
            AppLog.w(TAG, "battery_optimization request unavailable; opening app settings fallback")
            result.success(
                openAppDetailsSettings(
                    fallbackOutcome = BATTERY_OUTCOME_SETTINGS_OPENED,
                    failureMessage = "Could not open battery optimization request or app settings.",
                ),
            )
        }
    }

    private fun openBatteryOptimizationSettings(): Map<String, Any?> {
        val settingsIntent = Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
        return if (launchSafely(settingsIntent)) {
            awaitingBatteryOptimizationReturn = true
            batteryOptimizationResult(BATTERY_OUTCOME_SETTINGS_OPENED)
        } else {
            openAppDetailsSettings(
                fallbackOutcome = BATTERY_OUTCOME_SETTINGS_OPENED,
                failureMessage = "Could not open battery optimization settings.",
            )
        }
    }

    private fun openManufacturerBackgroundSettings(): Map<String, Any?> {
        val manufacturer = Build.MANUFACTURER.lowercase()
        val intents =
            manufacturerBackgroundSettingsIntents(manufacturer) +
                Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                    data = "package:$packageName".toUri()
                }
        for (intent in intents) {
            if (launchSafely(intent)) {
                awaitingBatteryOptimizationReturn = true
                return batteryOptimizationResult(BATTERY_OUTCOME_SETTINGS_OPENED)
            }
        }
        return batteryOptimizationResult(
            BATTERY_OUTCOME_FAILED,
            "Could not open manufacturer background settings.",
        )
    }

    private fun manufacturerBackgroundSettingsIntents(manufacturer: String): List<Intent> {
        val components =
            when {
                manufacturer.contains("xiaomi") ->
                    listOf(
                        "com.miui.securitycenter/com.miui.permcenter.autostart.AutoStartManagementActivity",
                        "com.miui.securitycenter/com.miui.powercenter.PowerSettings",
                    )
                manufacturer.contains("huawei") || manufacturer.contains("honor") ->
                    listOf(
                        "com.huawei.systemmanager/com.huawei.systemmanager.startupmgr.ui.StartupNormalAppListActivity",
                        "com.huawei.systemmanager/com.huawei.systemmanager.optimize.process.ProtectActivity",
                    )
                manufacturer.contains("oppo") ->
                    listOf(
                        "com.coloros.safecenter/com.coloros.safecenter.permission.startup.StartupAppListActivity",
                        "com.oppo.safe/com.oppo.safe.permission.startup.StartupAppListActivity",
                    )
                manufacturer.contains("vivo") ->
                    listOf(
                        "com.vivo.permissionmanager/com.vivo.permissionmanager.activity.BgStartUpManagerActivity",
                        "com.iqoo.secure/com.iqoo.secure.ui.phoneoptimize.AddWhiteListActivity",
                    )
                manufacturer.contains("asus") ->
                    listOf("com.asus.mobilemanager/com.asus.mobilemanager.entry.FunctionActivity")
                manufacturer.contains("samsung") ->
                    listOf("com.samsung.android.lool/com.samsung.android.sm.ui.battery.BatteryActivity")
                manufacturer.contains("oneplus") ->
                    listOf("com.oneplus.security/com.oneplus.security.chainlaunch.view.ChainLaunchAppListActivity")
                else -> emptyList()
            }
        return components.mapNotNull { raw ->
            val component = ComponentName.unflattenFromString(raw) ?: return@mapNotNull null
            Intent().apply { this.component = component }
        }
    }

    private fun openAppDetailsSettings(
        fallbackOutcome: String,
        failureMessage: String,
    ): Map<String, Any?> {
        val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = "package:$packageName".toUri()
        }
        return if (launchSafely(intent)) {
            awaitingBatteryOptimizationReturn = true
            batteryOptimizationResult(fallbackOutcome)
        } else {
            batteryOptimizationResult(BATTERY_OUTCOME_FAILED, failureMessage)
        }
    }

    private fun resolveBatteryOptimizationPermissionResult(
        pending: MethodChannel.Result,
        remainingAttempts: Int,
    ) {
        if (isIgnoringBatteryOptimizations()) {
            BatteryOptimizationLogPolicy.shared.markUnrestrictedLogged()
            awaitingBatteryOptimizationReturn = false
            mainHandler.removeCallbacksAndMessages(BATTERY_REFRESH_CALLBACK_TOKEN)
            mainHandler.removeCallbacksAndMessages(BATTERY_PERMISSION_RESULT_CALLBACK_TOKEN)
            pending.success(batteryOptimizationResult(BATTERY_OUTCOME_REQUESTED))
            vpnChannel?.invokeMethod(
                VpnContract.ON_BATTERY_OPTIMIZATION_STATUS_CHANGED,
                batteryOptimizationStatus(),
            )
            return
        }
        if (remainingAttempts > 0) {
            mainHandler.removeCallbacksAndMessages(BATTERY_PERMISSION_RESULT_CALLBACK_TOKEN)
            mainHandler.postAtTime(
                {
                    if (isFinishing || isDestroyed) return@postAtTime
                    resolveBatteryOptimizationPermissionResult(pending, remainingAttempts - 1)
                },
                BATTERY_PERMISSION_RESULT_CALLBACK_TOKEN,
                SystemClock.uptimeMillis() + BATTERY_RESULT_POLL_INTERVAL_MS,
            )
            return
        }
        awaitingBatteryOptimizationReturn = true
        pending.success(batteryOptimizationResult(BATTERY_OUTCOME_REQUESTED))
        scheduleBatteryOptimizationReturnPolling(BATTERY_RETURN_RECHECK_MAX_ATTEMPTS)
    }

    private fun dispatchBatteryOptimizationStatusOnReturn() {
        val channel = vpnChannel ?: return
        channel.invokeMethod(
            VpnContract.ON_BATTERY_OPTIMIZATION_STATUS_CHANGED,
            batteryOptimizationStatus(),
        )
        if (isIgnoringBatteryOptimizations()) {
            BatteryOptimizationLogPolicy.shared.markUnrestrictedLogged()
            awaitingBatteryOptimizationReturn = false
            mainHandler.removeCallbacksAndMessages(BATTERY_REFRESH_CALLBACK_TOKEN)
            return
        }
        if (!awaitingBatteryOptimizationReturn) return
        scheduleBatteryOptimizationReturnPolling(BATTERY_RETURN_RECHECK_MAX_ATTEMPTS)
    }

    private fun scheduleBatteryOptimizationReturnPolling(remainingAttempts: Int) {
        mainHandler.removeCallbacksAndMessages(BATTERY_REFRESH_CALLBACK_TOKEN)
        if (remainingAttempts <= 0) return
        mainHandler.postAtTime(
            {
                if (isFinishing || isDestroyed) return@postAtTime
                if (isIgnoringBatteryOptimizations()) {
                    BatteryOptimizationLogPolicy.shared.markUnrestrictedLogged()
                    awaitingBatteryOptimizationReturn = false
                    vpnChannel?.invokeMethod(
                        VpnContract.ON_BATTERY_OPTIMIZATION_STATUS_CHANGED,
                        batteryOptimizationStatus(),
                    )
                } else if (awaitingBatteryOptimizationReturn && remainingAttempts > 1) {
                    scheduleBatteryOptimizationReturnPolling(remainingAttempts - 1)
                }
            },
            BATTERY_REFRESH_CALLBACK_TOKEN,
            SystemClock.uptimeMillis() + BATTERY_RETURN_RECHECK_INTERVAL_MS,
        )
    }

    private fun isIgnoringBatteryOptimizations(): Boolean =
        BatteryOptimizationDiagnostics.isIgnoringBatteryOptimizations(this)

    private fun isPowerSaveMode(): Boolean =
        BatteryOptimizationDiagnostics.isPowerSaveMode(this)

    private fun launchSafely(intent: Intent, requestCode: Int? = null): Boolean {
        return try {
            if (intent.resolveActivity(packageManager) == null) {
                false
            } else {
                if (requestCode != null) {
                    startActivityForResult(intent, requestCode)
                } else {
                    startActivity(intent)
                }
                true
            }
        } catch (e: ActivityNotFoundException) {
            false
        } catch (e: SecurityException) {
            AppLog.w(TAG, "Could not launch settings intent ${intent.action}: ${e.message}")
            false
        } catch (e: RuntimeException) {
            AppLog.w(TAG, "Could not launch settings intent ${intent.action}: ${e.message}")
            false
        }
    }

    private fun batteryOptimizationResult(outcome: String, message: String? = null): Map<String, Any?> {
        return mapOf(
            VpnContract.ARG_BATTERY_OPTIMIZATION_OUTCOME to outcome,
            VpnContract.ARG_BATTERY_OPTIMIZATION_MESSAGE to message,
        )
    }

    private fun hasPostNotificationsPermission(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return true
        return checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
    }

    private fun handleQuickSettingsConnectIntent(intent: Intent?) {
        if (intent?.action != ACTION_QUICK_SETTINGS_CONNECT) return
        val token = intent.getStringExtra(EXTRA_QS_CONNECT_TOKEN)
        setIntent(Intent(Intent.ACTION_MAIN))
        if (!QuickSettingsTileController.consumeConnectLaunchToken(token)) {
            AppLog.w(TAG, "qs_connect ignored: missing or invalid launch token")
            return
        }
        val channel = quickSettingsChannel
        if (!quickSettingsConnectConsumerReady || channel == null) {
            pendingQuickSettingsConnect = true
            return
        }
        pendingQuickSettingsConnect = false
        channel.invokeMethod(QuickSettingsContract.ON_CONNECT, null)
    }

    private fun handleProfileTransferIntent(intent: Intent?) {
        if (intent == null) return
        when (intent.action) {
            Intent.ACTION_VIEW -> handleViewTransferIntent(intent)
            Intent.ACTION_SEND -> handleSendTransferIntent(intent)
            Intent.ACTION_SEND_MULTIPLE -> handleSendMultipleTransferIntent(intent)
        }
    }

    private fun deliverOrQueueProfileTransfer(transfer: Map<String, Any?>) {
        if (isFinishing || isDestroyed) return
        val channel = profileTransferChannel
        if (!profileTransferConsumerReady || channel == null) {
            pendingProfileTransfers.add(transfer)
            return
        }
        channel.invokeMethod(ProfileTransferContract.ON_INCOMING_TRANSFER, transfer)
    }

    private fun handleViewTransferIntent(intent: Intent) {
        val uri = intent.data ?: return
        val scheme = uri.scheme?.lowercase()
        if (scheme == "tf") {
            deliverOrQueueProfileTransfer(
                transferPayload(
                    type = ProfileTransferContract.TYPE_TF_URI,
                    data = uri.toString(),
                    source = "link",
                ),
            )
            return
        }
        if (!looksLikeProfileFile(intent, uri)) return
        enqueueProfileFileTransfer(uri)
    }

    private fun handleSendTransferIntent(intent: Intent) {
        val uri = IntentCompat.getParcelableExtra(intent, Intent.EXTRA_STREAM, Uri::class.java) ?: return
        if (!looksLikeProfileFile(intent, uri)) return
        enqueueProfileFileTransfer(uri)
    }

    private fun handleSendMultipleTransferIntent(intent: Intent) {
        val streamUris =
            IntentCompat.getParcelableArrayListExtra(intent, Intent.EXTRA_STREAM, Uri::class.java)
                .orEmpty()
        val rawUris = if (streamUris.isNotEmpty()) streamUris else urisFromClipData(intent)
        val uris = ProfileImportBatchPolicy.deduplicateAndCap(rawUris)
        if (uris.isEmpty()) return

        val intentMime = intent.type
        val completed = AtomicBoolean(false)
        val activeStream = AtomicReference<InputStream?>(null)
        val workerThread = AtomicReference<Thread?>(null)
        val results = java.util.Collections.synchronizedList(mutableListOf<Map<String, String?>>())
        val timeoutMs = minOf(
            PROFILE_IMPORT_READ_TIMEOUT_MS * uris.size,
            PROFILE_IMPORT_BATCH_MAX_TIMEOUT_MS,
        )
        val timeoutRunnable = Runnable {
            if (completed.compareAndSet(false, true)) {
                AppLog.e(TAG, "profile_transfer batch read timed out count=${uris.size}")
                workerThread.get()?.interrupt()
                closeStreamQuietlyAsync(activeStream.getAndSet(null))
                val partial = synchronized(results) { results.toList() }
                val timeoutError = transferError("Timed out reading the selected .tfp files", null)
                deliverOrQueueProfileTransfer(
                    if (partial.isEmpty()) timeoutError else transferBatchPayload(partial + timeoutError),
                )
            }
        }
        mainHandler.postAtTime(
            timeoutRunnable,
            PROFILE_IMPORT_CALLBACK_TOKEN,
            SystemClock.uptimeMillis() + timeoutMs,
        )

        try {
            profileTransferExecutor.execute {
                workerThread.set(Thread.currentThread())
                try {
                    for (uri in uris) {
                        if (completed.get()) break
                        val item = readBatchUriTransfer(uri, intentMime, activeStream, completed)
                        if (item != null) {
                            synchronized(results) { results.add(item) }
                        }
                    }
                } finally {
                    closeStreamQuietly(activeStream.getAndSet(null))
                    workerThread.set(null)
                    Thread.interrupted()
                }
                val finalItems = synchronized(results) { results.toList() }
                mainHandler.post {
                    mainHandler.removeCallbacks(timeoutRunnable)
                    if (completed.compareAndSet(false, true)) {
                        when (finalItems.size) {
                            0 -> Unit
                            1 -> deliverOrQueueProfileTransfer(finalItems.single())
                            else -> deliverOrQueueProfileTransfer(transferBatchPayload(finalItems))
                        }
                    }
                }
            }
        } catch (e: RejectedExecutionException) {
            mainHandler.removeCallbacks(timeoutRunnable)
            if (completed.compareAndSet(false, true)) {
                AppLog.e(TAG, "profile_transfer batch executor busy count=${uris.size}", e)
                deliverOrQueueProfileTransfer(
                    transferError("Too many profile imports in progress", null),
                )
            }
        }
    }

    private fun readBatchUriTransfer(
        uri: Uri,
        intentMime: String?,
        activeStream: AtomicReference<InputStream?>,
        completed: AtomicBoolean,
    ): Map<String, String?>? {
        val fallbackSource = uri.lastPathSegment
        val validated =
            try {
                ProfileImportUriValidator.validate(uri, packageName)
            } catch (e: Exception) {
                AppLog.e(TAG, "profile_transfer rejected uri=$uri", e)
                return if (ProfileImportBatchPolicy.matchesProfileFile(
                        intentMime = intentMime,
                        profileMimeType = ProfileTransferMimeType,
                        lastPathSegment = fallbackSource,
                    )
                ) {
                    transferError("Couldn't read the selected .tfp file", fallbackSource)
                } else {
                    null
                }
            }

        val displayName = queryDisplayName(validated.uri)
        if (!ProfileImportBatchPolicy.matchesProfileFile(
                intentMime = intentMime,
                profileMimeType = ProfileTransferMimeType,
                lastPathSegment = fallbackSource,
                displayName = displayName,
            )
        ) {
            return null
        }

        val source = displayName ?: fallbackSource
        return try {
            val data = readUtf8Text(validated, activeStream, completed)
            transferPayload(
                type = ProfileTransferContract.TYPE_TFP_JSON,
                data = data,
                source = source,
            )
        } catch (e: ProfileImportTooLargeException) {
            AppLog.e(TAG, "profile_transfer oversized uri=$uri", e)
            transferError("Selected .tfp file is too large", source)
        } catch (e: Exception) {
            AppLog.e(TAG, "profile_transfer read failed uri=$uri", e)
            transferError("Couldn't read the selected .tfp file", source)
        } finally {
            closeStreamQuietly(activeStream.getAndSet(null))
        }
    }

    private fun urisFromClipData(intent: Intent): List<Uri> {
        val clip = intent.clipData ?: return emptyList()
        return buildList(clip.itemCount) {
            for (i in 0 until clip.itemCount) {
                clip.getItemAt(i)?.uri?.let(::add)
            }
        }
    }

    private fun queryDisplayName(uri: Uri): String? {
        return try {
            contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
                if (!cursor.moveToFirst()) return null
                val index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (index < 0) null else cursor.getString(index)?.takeIf { it.isNotBlank() }
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun looksLikeProfileFile(intent: Intent, uri: Uri): Boolean {
        return ProfileImportBatchPolicy.matchesProfileFile(
            intentMime = intent.type,
            profileMimeType = ProfileTransferMimeType,
            lastPathSegment = uri.lastPathSegment,
        )
    }

    private fun enqueueProfileFileTransfer(uri: Uri) {
        val source = uri.lastPathSegment
        val validated =
            try {
                ProfileImportUriValidator.validate(uri, packageName)
            } catch (e: Exception) {
                AppLog.e(TAG, "profile_transfer rejected uri=$uri", e)
                deliverOrQueueProfileTransfer(
                    transferError("Couldn't read the selected .tfp file", source),
                )
                return
            }

        val completed = AtomicBoolean(false)
        val activeStream = AtomicReference<InputStream?>(null)
        val workerThread = AtomicReference<Thread?>(null)
        val timeoutRunnable = Runnable {
            if (completed.compareAndSet(false, true)) {
                AppLog.e(TAG, "profile_transfer read timed out uri=$uri")
                workerThread.get()?.interrupt()
                closeStreamQuietlyAsync(activeStream.getAndSet(null))
                deliverOrQueueProfileTransfer(
                    transferError("Timed out reading the selected .tfp file", source),
                )
            }
        }
        mainHandler.postAtTime(
            timeoutRunnable,
            PROFILE_IMPORT_CALLBACK_TOKEN,
            SystemClock.uptimeMillis() + PROFILE_IMPORT_READ_TIMEOUT_MS,
        )

        try {
            profileTransferExecutor.execute {
                workerThread.set(Thread.currentThread())
                val transfer =
                    try {
                        if (completed.get()) return@execute
                        val data = readUtf8Text(validated, activeStream, completed)
                        transferPayload(
                            type = ProfileTransferContract.TYPE_TFP_JSON,
                            data = data,
                            source = source,
                        )
                    } catch (e: ProfileImportTooLargeException) {
                        AppLog.e(TAG, "profile_transfer oversized uri=$uri", e)
                        transferError("Selected .tfp file is too large", source)
                    } catch (e: Exception) {
                        AppLog.e(TAG, "profile_transfer read failed uri=$uri", e)
                        transferError("Couldn't read the selected .tfp file", source)
                    } finally {
                        closeStreamQuietly(activeStream.getAndSet(null))
                        workerThread.set(null)
                        Thread.interrupted()
                    }
                mainHandler.post {
                    mainHandler.removeCallbacks(timeoutRunnable)
                    if (completed.compareAndSet(false, true)) {
                        deliverOrQueueProfileTransfer(transfer)
                    }
                }
            }
        } catch (e: RejectedExecutionException) {
            mainHandler.removeCallbacks(timeoutRunnable)
            if (completed.compareAndSet(false, true)) {
                AppLog.e(TAG, "profile_transfer executor busy uri=$uri", e)
                deliverOrQueueProfileTransfer(
                    transferError("Too many profile imports in progress", source),
                )
            }
        }
    }

    private fun readUtf8Text(
        validated: ValidatedProfileImportUri,
        activeStream: AtomicReference<InputStream?>,
        completed: AtomicBoolean,
    ): String {
        val input =
            contentResolver.openInputStream(validated.uri)
                ?: throw IllegalStateException("Input stream unavailable")
        activeStream.set(input)
        if (completed.get()) {
            closeStreamQuietly(activeStream.getAndSet(null))
            throw InterruptedException("Profile import timed out")
        }
        return input.use { stream ->
            ProfileImportStreamReader.readBoundedUtf8Text(
                stream,
                maxBytes = MAX_PROFILE_IMPORT_BYTES,
            )
        }
    }

    private fun closeStreamQuietlyAsync(stream: InputStream?) {
        if (stream == null) return
        Thread({ closeStreamQuietly(stream) }, "tf-profile-import-close").apply {
            isDaemon = true
        }.start()
    }

    private fun priorityFromDartLevel(level: String?): Int =
        when (level?.trim()?.lowercase()) {
            "debug" -> Log.DEBUG
            "warning", "warn" -> Log.WARN
            "error" -> Log.ERROR
            else -> Log.INFO
        }

    private fun closeStreamQuietly(stream: InputStream?) {
        if (stream == null) return
        try {
            stream.close()
        } catch (_: Exception) {
        }
    }

    private fun transferPayload(
        type: String,
        data: String,
        source: String?,
    ): Map<String, String?> {
        return mapOf(
            ProfileTransferContract.ARG_TYPE to type,
            ProfileTransferContract.ARG_DATA to data,
            ProfileTransferContract.ARG_SOURCE to source,
        )
    }

    private fun transferBatchPayload(items: List<Map<String, String?>>): Map<String, Any?> {
        return mapOf(
            ProfileTransferContract.ARG_TYPE to ProfileTransferContract.TYPE_TFP_BATCH,
            ProfileTransferContract.ARG_ITEMS to items,
        )
    }

    private fun transferError(message: String, source: String?): Map<String, String?> {
        return mapOf(
            ProfileTransferContract.ARG_TYPE to ProfileTransferContract.TYPE_ERROR,
            ProfileTransferContract.ARG_MESSAGE to message,
            ProfileTransferContract.ARG_SOURCE to source,
        )
    }

    companion object {
        const val ACTION_QUICK_SETTINGS_CONNECT =
            "io.github.evokelektrique.tunnelforge.action.QUICK_SETTINGS_CONNECT"
        const val EXTRA_QS_CONNECT_TOKEN =
            "io.github.evokelektrique.tunnelforge.extra.QS_CONNECT_TOKEN"
        private const val TAG = "MainActivity"
        private const val REQUEST_VPN_PERMISSION = 0x4E50
        private const val REQUEST_POST_NOTIFICATIONS = 0x4E51
        private const val REQUEST_BATTERY_OPTIMIZATION = 0x4E52
        private const val REQUEST_SUBSCRIPTION_POST_NOTIFICATIONS = 0x4E53
        private const val ProfileTransferMimeType = "application/vnd.tunnelforge.profile+json"
        private const val MAX_PROFILE_IMPORT_BYTES = ProfileImportStreamReader.DEFAULT_MAX_BYTES
        private const val PROFILE_IMPORT_READ_TIMEOUT_MS = 5_000L
        private const val PROFILE_IMPORT_BATCH_MAX_TIMEOUT_MS = 30_000L
        private const val PROFILE_IMPORT_MAX_CONCURRENT_READS = 4
        private val PROFILE_IMPORT_CALLBACK_TOKEN = Any()
        private const val BATTERY_RESULT_POLL_INTERVAL_MS = 150L
        private const val BATTERY_RESULT_POLL_MAX_ATTEMPTS = 10
        private const val BATTERY_RETURN_RECHECK_INTERVAL_MS = 200L
        private const val BATTERY_RETURN_RECHECK_MAX_ATTEMPTS = 50
        private val BATTERY_REFRESH_CALLBACK_TOKEN = Any()
        private val BATTERY_PERMISSION_RESULT_CALLBACK_TOKEN = Any()
        private const val BATTERY_OUTCOME_ALREADY_ALLOWED = "alreadyAllowed"
        private const val BATTERY_OUTCOME_REQUESTED = "requested"
        private const val BATTERY_OUTCOME_SETTINGS_OPENED = "settingsOpened"
        private const val BATTERY_OUTCOME_FAILED = "failed"
    }
}

internal data class VpnDisconnectTargets(
    val stopVpn: Boolean,
    val stopProxy: Boolean,
)

internal typealias VpnCleanupTargets = VpnDisconnectTargets

internal object VpnDisconnectDispatchPolicy {
    fun targetsForConnectionMode(mode: String?): VpnDisconnectTargets =
        when (mode?.trim()) {
            VpnContract.MODE_PROXY_ONLY -> VpnDisconnectTargets(stopVpn = false, stopProxy = true)
            VpnContract.MODE_VPN_TUNNEL -> VpnDisconnectTargets(stopVpn = true, stopProxy = false)
            else -> VpnDisconnectTargets(stopVpn = true, stopProxy = true)
        }
}

internal object VpnConnectModeSwitchPolicy {
    fun cleanupTargetsForStart(mode: String?): VpnCleanupTargets =
        when (mode?.trim()) {
            VpnContract.MODE_PROXY_ONLY -> VpnCleanupTargets(stopVpn = true, stopProxy = false)
            VpnContract.MODE_VPN_TUNNEL -> VpnCleanupTargets(stopVpn = false, stopProxy = true)
            else -> VpnCleanupTargets(stopVpn = true, stopProxy = true)
        }
}
