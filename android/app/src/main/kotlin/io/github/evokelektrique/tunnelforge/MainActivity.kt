package io.github.evokelektrique.tunnelforge

import android.Manifest
import android.app.Activity
import android.app.UiModeManager
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.util.Log
import android.view.accessibility.AccessibilityManager
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

class MainActivity : FlutterActivity() {
    private var vpnPermissionResult: MethodChannel.Result? = null
    private var notificationPermissionResult: MethodChannel.Result? = null
    private var subscriptionNotificationPermissionResult: MethodChannel.Result? = null
    private var pendingConnectIntent: Intent? = null

    private var vpnChannel: MethodChannel? = null
    private var appInfoChannel: MethodChannel? = null
    private var quickSettingsChannel: MethodChannel? = null
    private var profileTransferChannel: MethodChannel? = null
    private var subscriptionChannel: MethodChannel? = null
    private var appUpdateChannel: MethodChannel? = null

    private var quickSettingsConnectConsumerReady = false
    private var pendingQuickSettingsConnect = false
    private var freshColdLaunchPending = false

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
            { runnable -> Thread(runnable, "tf-profile-import").apply { isDaemon = true } },
        )
    private val vpnIoExecutor =
        ThreadPoolExecutor(
            0,
            2,
            30L,
            TimeUnit.SECONDS,
            LinkedBlockingQueue(64),
            { runnable -> Thread(runnable, "tf-vpn-io").apply { isDaemon = true } },
        )

    private val batteryController by lazy {
        BatteryOptimizationController(
            activity = this,
            mainHandler = mainHandler,
            requestCode = REQUEST_BATTERY_OPTIMIZATION,
            onStatusChanged = { status ->
                vpnChannel?.invokeMethod(VpnContract.ON_BATTERY_OPTIMIZATION_STATUS_CHANGED, status)
                appInfoChannel?.invokeMethod(VpnContract.ON_BATTERY_OPTIMIZATION_STATUS_CHANGED, status)
            },
        )
    }

    private val profileTransferCoordinator by lazy {
        ProfileTransferCoordinator(
            ownPackageName = packageName,
            streamPort = AndroidProfileTransferStreamPort(contentResolver),
            executor = profileTransferExecutor,
            scheduler =
                object : ProfileTransferScheduler {
                    override fun scheduleTimeout(delayMs: Long, task: Runnable): () -> Unit {
                        mainHandler.postAtTime(task, PROFILE_IMPORT_CALLBACK_TOKEN, SystemClock.uptimeMillis() + delayMs)
                        return { mainHandler.removeCallbacks(task) }
                    }

                    override fun postToMain(task: Runnable) {
                        mainHandler.post(task)
                    }
                },
            isHostAlive = { !isFinishing && !isDestroyed },
            onDeliver = { payload ->
                profileTransferChannel?.invokeMethod(ProfileTransferContract.ON_INCOMING_TRANSFER, payload)
            },
        )
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val launchedFromHistory =
            ((intent?.flags ?: 0) and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY) != 0
        freshColdLaunchPending =
            AppUpdateInstaller.UPDATER_ENABLED && savedInstanceState == null && !launchedFromHistory
        if (AppUpdateInstaller.UPDATER_ENABLED && savedInstanceState == null) {
            runCatching {
                appUpdateExecutor.execute { AppUpdateInstaller.cleanupCachedUpdates(applicationContext) }
            }
        }
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        BatteryOptimizationLogPolicy.shared.resetSession()
        QuickSettingsTileController.init(this)

        val messenger = flutterEngine.dartExecutor.binaryMessenger
        quickSettingsConnectConsumerReady = false
        profileTransferCoordinator.resetConsumer()

        quickSettingsChannel =
            MethodChannel(messenger, QuickSettingsContract.METHOD_CHANNEL).also { ch ->
                ch.setMethodCallHandler { call, result ->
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

        appUpdateChannel =
            MethodChannel(messenger, AppUpdateContract.METHOD_CHANNEL).also { ch ->
                ch.setMethodCallHandler(
                    AppUpdateChannelHandler(
                        appContext = applicationContext,
                        executor = appUpdateExecutor,
                        mainHandler = mainHandler,
                        channelProvider = { appUpdateChannel },
                        consumeFreshColdLaunch = {
                            val pending = freshColdLaunchPending
                            freshColdLaunchPending = false
                            pending
                        },
                    ),
                )
            }

        profileTransferChannel =
            MethodChannel(messenger, ProfileTransferContract.METHOD_CHANNEL).also { ch ->
                ch.setMethodCallHandler { call, result ->
                    when (call.method) {
                        ProfileTransferContract.CONSUME_PENDING_TRANSFERS ->
                            result.success(profileTransferCoordinator.consumePendingTransfers())
                        else -> result.notImplemented()
                    }
                }
            }

        subscriptionChannel =
            MethodChannel(messenger, SubscriptionContract.METHOD_CHANNEL).also { ch ->
                ch.setMethodCallHandler(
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
                SubscriptionLiveBridge.attach(ch)
            }

        appInfoChannel =
            MethodChannel(messenger, AppInfoContract.METHOD_CHANNEL).also { ch ->
                ch.setMethodCallHandler { call, result ->
                    when (call.method) {
                        AppInfoContract.SET_THEME_MODE -> {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                                val mode =
                                    when (call.arguments as? String) {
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
                                result.error("app_info_failed", e.message, null)
                            }
                        }
                        AppInfoContract.IS_ROOT_DETECTED ->
                            runDiagnosticsTask(result) { RootAccessDetector.isRootDetected() }
                        AppInfoContract.GET_RECOMMENDED_TIMEOUT_MILLIS -> {
                            val args = call.arguments as? Map<*, *>
                            val originalMs = (args?.get(AppInfoContract.ARG_ORIGINAL_TIMEOUT_MS) as? Number)?.toInt() ?: 3000
                            val hasControls = args?.get(AppInfoContract.ARG_HAS_CONTROLS) == true
                            result.success(resolveRecommendedTimeoutMillis(originalMs, hasControls))
                        }
                        VpnContract.GET_BATTERY_OPTIMIZATION_STATUS -> result.success(batteryController.status())
                        VpnContract.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS ->
                            batteryController.requestIgnoreBatteryOptimizations(result)
                        VpnContract.OPEN_BATTERY_OPTIMIZATION_SETTINGS ->
                            result.success(batteryController.openBatteryOptimizationSettings())
                        VpnContract.OPEN_MANUFACTURER_BACKGROUND_SETTINGS ->
                            result.success(batteryController.openManufacturerBackgroundSettings())
                        else -> result.notImplemented()
                    }
                }
            }

        MethodChannel(messenger, DiagnosticsContract.METHOD_CHANNEL).setMethodCallHandler { call, result ->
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
                    runDiagnosticsTask(result) { DiagnosticLog.readTail(maxLines) }
                }
                DiagnosticsContract.EXPORT_LOGS -> {
                    val args = call.arguments as? Map<*, *>
                    val includeTombstone = args?.get(DiagnosticsContract.ARG_INCLUDE_TOMBSTONE) == true
                    val targetCacheDir = cacheDir
                    val appContext = applicationContext
                    runDiagnosticsTask(result) {
                        val headerMessage = RuntimeEnvironmentInfo.describe(appContext, mode = "export")
                        DiagnosticLog.exportPaths(
                            cacheDir = targetCacheDir,
                            includeTombstone = includeTombstone,
                            headerTag = RuntimeEnvironmentInfo.TAG,
                            headerMessage = headerMessage,
                        )
                    }
                }
                DiagnosticsContract.HAS_TOMBSTONE -> result.success(DiagnosticLog.hasTombstone())
                DiagnosticsContract.CLEAR_LOGS ->
                    runDiagnosticsTask(result) {
                        DiagnosticLog.clear()
                        null
                    }
                else -> result.notImplemented()
            }
        }

        val vpnCh = MethodChannel(messenger, VpnContract.METHOD_CHANNEL)
        vpnChannel = vpnCh
        VpnTunnelEvents.attach(vpnCh)
        VpnTunnelEvents.setOnTunnelStopped { batteryController.onTunnelStopped() }
        vpnCh.setMethodCallHandler(
            VpnChannelHandler(
                activity = this,
                mainHandler = mainHandler,
                diagnosticsExecutor = diagnosticsExecutor,
                ioExecutor = vpnIoExecutor,
                batteryController = batteryController,
                onRequestVpnPermission = { intent, result ->
                    if (vpnPermissionResult != null) {
                        result.success(false)
                    } else {
                        vpnPermissionResult = result
                        try {
                            @Suppress("DEPRECATION")
                            startActivityForResult(intent, REQUEST_VPN_PERMISSION)
                        } catch (e: Exception) {
                            vpnPermissionResult = null
                            result.error("vpn_permission_failed", e.message, null)
                        }
                    }
                },
                onStartConnectIntent = { intent, result ->
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !hasPostNotificationsPermission()) {
                        if (notificationPermissionResult != null) {
                            result.error("notification_permission_pending", "Notification permission request already in progress", null)
                        } else {
                            notificationPermissionResult = result
                            pendingConnectIntent = intent
                            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST_POST_NOTIFICATIONS)
                        }
                    } else {
                        dispatchConnectIntent(intent, result, "vpn_call connect")
                    }
                },
            ),
        )

        handleIncomingIntent(intent)
    }

    override fun onPause() {
        AppForegroundTracker.setForeground(false)
        batteryController.onPause()
        super.onPause()
    }

    override fun onPostResume() {
        super.onPostResume()
        AppForegroundTracker.setForeground(true)
        TunnelDisconnectNotification.cancelAll(this)
        batteryController.onResumeOrFocus()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) {
            batteryController.onResumeOrFocus()
        }
    }

    override fun onDestroy() {
        AppForegroundTracker.setForeground(false)
        vpnPermissionResult = null
        notificationPermissionResult = null
        subscriptionNotificationPermissionResult = null
        pendingConnectIntent = null
        quickSettingsConnectConsumerReady = false
        pendingQuickSettingsConnect = false
        profileTransferCoordinator.dispose()
        batteryController.dispose()
        profileTransferChannel = null
        quickSettingsChannel = null
        appInfoChannel = null
        appUpdateChannel = null
        runCatching { AppUpdateInstaller.cancelDownload() }
        subscriptionChannel?.let(SubscriptionLiveBridge::detach)
        subscriptionChannel = null
        mainHandler.removeCallbacksAndMessages(PROFILE_IMPORT_CALLBACK_TOKEN)
        profileTransferExecutor.shutdownNow()
        vpnIoExecutor.shutdownNow()
        diagnosticsExecutor.shutdownNow()
        appUpdateExecutor.shutdownNow()
        vpnChannel?.let { VpnTunnelEvents.detach(it) }
        VpnTunnelEvents.setOnTunnelStopped(null)
        vpnChannel = null
        super.onDestroy()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingIntent(intent)
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQUEST_BATTERY_OPTIMIZATION) {
            batteryController.onActivityResult(resultCode)
            return
        }
        if (requestCode != REQUEST_VPN_PERMISSION) return
        val pending = vpnPermissionResult ?: return
        vpnPermissionResult = null
        pending.success(resultCode == Activity.RESULT_OK)
    }

    @Deprecated("Deprecated in Java")
    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        val granted = grantResults.isNotEmpty() && grantResults[0] == PackageManager.PERMISSION_GRANTED
        if (requestCode == REQUEST_SUBSCRIPTION_POST_NOTIFICATIONS) {
            val pending = subscriptionNotificationPermissionResult ?: return
            subscriptionNotificationPermissionResult = null
            pending.success(granted)
            return
        }
        if (requestCode != REQUEST_POST_NOTIFICATIONS) return
        val pending = notificationPermissionResult ?: return
        val connectIntent = pendingConnectIntent
        notificationPermissionResult = null
        pendingConnectIntent = null
        if (!granted) {
            pending.error("notification_permission", "Notification permission is required to show VPN status", null)
            return
        }
        if (connectIntent == null) {
            pending.error("internal", "Missing pending VPN connect intent", null)
            return
        }
        dispatchConnectIntent(connectIntent, pending, "vpn_call connect after notification grant")
    }

    private fun handleIncomingIntent(intent: Intent?) {
        if (intent == null) return
        if ((intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY) != 0) return
        handleQuickSettingsConnectIntent(intent)
        if (profileTransferCoordinator.handleIntent(intent)) {
            setIntent(Intent(Intent.ACTION_MAIN))
        }
    }

    private fun runDiagnosticsTask(result: MethodChannel.Result, block: () -> Any?) {
        try {
            diagnosticsExecutor.execute {
                val value = block()
                mainHandler.post { result.success(value) }
            }
        } catch (_: RejectedExecutionException) {
            result.error("executor_unavailable", "Diagnostics executor is shut down", null)
        }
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

    private fun dispatchConnectIntent(intent: Intent, result: MethodChannel.Result, logPrefix: String) {
        try {
            TunnelServiceLauncher.startForegroundWorkerService(this, intent)
            result.success(null)
        } catch (e: SecurityException) {
            AppLog.e(TAG, "$logPrefix failed security_exception", e)
            result.error("start_service_failed", "Android rejected starting the service.", null)
        } catch (e: RuntimeException) {
            val message =
                if (TunnelServiceLauncher.isForegroundServiceStartNotAllowed(e)) {
                    "Android blocked starting the foreground service."
                } else {
                    "Could not start the tunnel service."
                }
            AppLog.e(TAG, "$logPrefix failed", e)
            result.error("start_service_failed", message, null)
        }
    }

    private fun installedVersionInfo(): Map<String, String> {
        val packageInfo =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                packageManager.getPackageInfo(packageName, 0)
            }
        return mapOf(
            AppInfoContract.ARG_VERSION_NAME to packageInfo.versionName?.trim().orEmpty(),
            AppInfoContract.ARG_BUILD_NUMBER to packageInfo.longVersionCode.toString(),
        )
    }

    private fun resolveRecommendedTimeoutMillis(originalMs: Int, hasControls: Boolean): Int {
        val safeOriginal = originalMs.coerceAtLeast(0)
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return safeOriginal
        val am = getSystemService(AccessibilityManager::class.java) ?: return safeOriginal
        var flags = AccessibilityManager.FLAG_CONTENT_TEXT
        if (hasControls) flags = flags or AccessibilityManager.FLAG_CONTENT_CONTROLS
        return am.getRecommendedTimeoutMillis(safeOriginal, flags).coerceAtLeast(safeOriginal)
    }

    private fun hasPostNotificationsPermission(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return true
        return checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
    }

    private fun priorityFromDartLevel(level: String?): Int =
        when (level?.trim()?.lowercase()) {
            "debug" -> Log.DEBUG
            "warning", "warn" -> Log.WARN
            "error" -> Log.ERROR
            else -> Log.INFO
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
        private const val PROFILE_IMPORT_MAX_CONCURRENT_READS = 4
        private val PROFILE_IMPORT_CALLBACK_TOKEN = Any()
    }
}
