package io.github.evokelektrique.tunnelforge

import android.annotation.SuppressLint
import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.Intent
import android.os.Build
import android.os.Handler
import android.os.SystemClock
import android.provider.Settings
import androidx.core.net.toUri
import io.flutter.plugin.common.MethodChannel

/**
 * Owns Android battery-optimization status inspection, OEM background-settings launch intents,
 * permission request activity results, and two-stage return polling.
 */
internal class BatteryOptimizationController(
    private val activity: Activity,
    private val mainHandler: Handler,
    private val requestCode: Int,
    private val onStatusChanged: (Map<String, Any?>) -> Unit,
) {
    private var pendingResult: MethodChannel.Result? = null
    private var awaitingReturn = false
    private var postDisconnectPolling = false

    fun status(): Map<String, Any?> =
        mapOf(
            VpnContract.ARG_BATTERY_OPTIMIZATION_STATE to BatteryOptimizationDiagnostics.stateName(activity),
            VpnContract.ARG_BATTERY_OPTIMIZATION_POWER_SAVE_MODE to BatteryOptimizationDiagnostics.isPowerSaveMode(activity),
            VpnContract.ARG_BATTERY_OPTIMIZATION_MANUFACTURER to Build.MANUFACTURER.orEmpty(),
            VpnContract.ARG_BATTERY_OPTIMIZATION_ANDROID_SDK_INT to Build.VERSION.SDK_INT,
        )

    @SuppressLint("BatteryLife")
    fun requestIgnoreBatteryOptimizations(result: MethodChannel.Result) {
        if (BatteryOptimizationDiagnostics.isIgnoringBatteryOptimizations(activity)) {
            BatteryOptimizationLogPolicy.shared.markUnrestrictedLogged()
            result.success(outcomeResult(OUTCOME_ALREADY_ALLOWED))
            return
        }
        if (pendingResult != null) {
            result.success(outcomeResult(OUTCOME_FAILED, "Battery optimization request already in progress."))
            return
        }
        val requestIntent =
            Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                data = "package:${activity.packageName}".toUri()
            }
        if (launchSafely(requestIntent, requestCode)) {
            pendingResult = result
            postDisconnectPolling = false
            awaitingReturn = true
            AppLog.d(TAG, "battery_optimization request dialog opened")
        } else {
            AppLog.w(TAG, "battery_optimization request unavailable; opening app settings fallback")
            result.success(
                openAppDetailsSettings(
                    fallbackOutcome = OUTCOME_SETTINGS_OPENED,
                    failureMessage = "Could not open battery optimization request or app settings.",
                ),
            )
        }
    }

    fun openBatteryOptimizationSettings(): Map<String, Any?> {
        val settingsIntent = Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
        return if (launchSafely(settingsIntent)) {
            postDisconnectPolling = false
            awaitingReturn = true
            outcomeResult(OUTCOME_SETTINGS_OPENED)
        } else {
            openAppDetailsSettings(
                fallbackOutcome = OUTCOME_SETTINGS_OPENED,
                failureMessage = "Could not open battery optimization settings.",
            )
        }
    }

    fun openManufacturerBackgroundSettings(): Map<String, Any?> {
        val manufacturer = Build.MANUFACTURER.lowercase()
        val intents =
            manufacturerBackgroundSettingsIntents(manufacturer) +
                Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                    data = "package:${activity.packageName}".toUri()
                }
        for (intent in intents) {
            if (launchSafely(intent)) {
                postDisconnectPolling = false
                awaitingReturn = true
                return outcomeResult(OUTCOME_SETTINGS_OPENED)
            }
        }
        return outcomeResult(OUTCOME_FAILED, "Could not open manufacturer background settings.")
    }

    fun onActivityResult(resultCode: Int): Boolean {
        val pending = pendingResult ?: return false
        val grantedByResult = resultCode == Activity.RESULT_OK
        AppLog.d(TAG, "battery_optimization activity resultCode=$resultCode")
        resolvePermissionResult(pending, RESULT_POLL_MAX_ATTEMPTS, grantedByResult)
        return true
    }

    fun onTunnelStopped() {
        if (BatteryOptimizationDiagnostics.isIgnoringBatteryOptimizations(activity)) {
            BatteryOptimizationLogPolicy.shared.markUnrestrictedLogged()
            postDisconnectPolling = false
            awaitingReturn = false
            mainHandler.removeCallbacksAndMessages(REFRESH_CALLBACK_TOKEN)
            onStatusChanged(status())
            return
        }
        postDisconnectPolling = true
        awaitingReturn = true
        scheduleReturnPolling(POST_DISCONNECT_RECHECK_MAX_ATTEMPTS)
    }

    fun onPause() {
        mainHandler.removeCallbacksAndMessages(REFRESH_CALLBACK_TOKEN)
    }

    fun onResumeOrFocus() {
        if (BatteryOptimizationDiagnostics.isIgnoringBatteryOptimizations(activity)) {
            BatteryOptimizationLogPolicy.shared.markUnrestrictedLogged()
            postDisconnectPolling = false
            awaitingReturn = false
            mainHandler.removeCallbacksAndMessages(REFRESH_CALLBACK_TOKEN)
            onStatusChanged(status())
            return
        }
        if (!postDisconnectPolling) {
            onStatusChanged(status())
        }
        if (!awaitingReturn) return
        scheduleReturnPolling(
            if (postDisconnectPolling) {
                POST_DISCONNECT_RECHECK_MAX_ATTEMPTS
            } else {
                RETURN_RECHECK_MAX_ATTEMPTS
            },
        )
    }

    fun dispose() {
        pendingResult = null
        awaitingReturn = false
        postDisconnectPolling = false
        mainHandler.removeCallbacksAndMessages(REFRESH_CALLBACK_TOKEN)
        mainHandler.removeCallbacksAndMessages(RESULT_CALLBACK_TOKEN)
    }

    private fun resolvePermissionResult(
        pending: MethodChannel.Result,
        remainingAttempts: Int,
        grantedByResult: Boolean,
    ) {
        if (BatteryOptimizationDiagnostics.isIgnoringBatteryOptimizations(activity)) {
            BatteryOptimizationLogPolicy.shared.markUnrestrictedLogged()
            postDisconnectPolling = false
            awaitingReturn = false
            mainHandler.removeCallbacksAndMessages(REFRESH_CALLBACK_TOKEN)
            mainHandler.removeCallbacksAndMessages(RESULT_CALLBACK_TOKEN)
            if (pendingResult === pending) {
                pendingResult = null
            }
            pending.success(outcomeResult(OUTCOME_GRANTED))
            onStatusChanged(status())
            return
        }
        if (remainingAttempts > 0) {
            mainHandler.removeCallbacksAndMessages(RESULT_CALLBACK_TOKEN)
            mainHandler.postAtTime(
                {
                    if (activity.isFinishing || activity.isDestroyed) {
                        if (pendingResult === pending) {
                            pendingResult = null
                        }
                        return@postAtTime
                    }
                    resolvePermissionResult(pending, remainingAttempts - 1, grantedByResult)
                },
                RESULT_CALLBACK_TOKEN,
                SystemClock.uptimeMillis() + RESULT_POLL_INTERVAL_MS,
            )
            return
        }
        if (pendingResult === pending) {
            pendingResult = null
        }
        awaitingReturn = true
        pending.success(outcomeResult(if (grantedByResult) OUTCOME_GRANTED else OUTCOME_REQUESTED))
        scheduleReturnPolling(RETURN_RECHECK_MAX_ATTEMPTS)
    }

    private fun scheduleReturnPolling(remainingAttempts: Int) {
        mainHandler.removeCallbacksAndMessages(REFRESH_CALLBACK_TOKEN)
        if (remainingAttempts <= 0) {
            val shouldEmitFinal = postDisconnectPolling
            postDisconnectPolling = false
            awaitingReturn = false
            if (shouldEmitFinal) {
                onStatusChanged(status())
            }
            return
        }
        mainHandler.postAtTime(
            {
                if (activity.isFinishing || activity.isDestroyed) return@postAtTime
                if (BatteryOptimizationDiagnostics.isIgnoringBatteryOptimizations(activity)) {
                    BatteryOptimizationLogPolicy.shared.markUnrestrictedLogged()
                    postDisconnectPolling = false
                    awaitingReturn = false
                    onStatusChanged(status())
                } else if (awaitingReturn && remainingAttempts > 1) {
                    scheduleReturnPolling(remainingAttempts - 1)
                } else {
                    val shouldEmitFinal = postDisconnectPolling
                    postDisconnectPolling = false
                    awaitingReturn = false
                    if (shouldEmitFinal) {
                        onStatusChanged(status())
                    }
                }
            },
            REFRESH_CALLBACK_TOKEN,
            SystemClock.uptimeMillis() + RETURN_RECHECK_INTERVAL_MS,
        )
    }

    private fun openAppDetailsSettings(fallbackOutcome: String, failureMessage: String): Map<String, Any?> {
        val intent =
            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                data = "package:${activity.packageName}".toUri()
            }
        return if (launchSafely(intent)) {
            postDisconnectPolling = false
            awaitingReturn = true
            outcomeResult(fallbackOutcome)
        } else {
            outcomeResult(OUTCOME_FAILED, failureMessage)
        }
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

    @Suppress("DEPRECATION")
    private fun launchSafely(intent: Intent, reqCode: Int? = null): Boolean {
        return try {
            if (intent.resolveActivity(activity.packageManager) == null) {
                false
            } else {
                if (reqCode != null) {
                    activity.startActivityForResult(intent, reqCode)
                } else {
                    activity.startActivity(intent)
                }
                true
            }
        } catch (_: ActivityNotFoundException) {
            false
        } catch (e: SecurityException) {
            AppLog.w(TAG, "Could not launch settings intent ${intent.action}: ${e.message}")
            false
        } catch (e: RuntimeException) {
            AppLog.w(TAG, "Could not launch settings intent ${intent.action}: ${e.message}")
            false
        }
    }

    private fun outcomeResult(outcome: String, message: String? = null): Map<String, Any?> =
        mapOf(
            VpnContract.ARG_BATTERY_OPTIMIZATION_OUTCOME to outcome,
            VpnContract.ARG_BATTERY_OPTIMIZATION_MESSAGE to message,
        )

    companion object {
        private const val TAG = "BatteryOptController"
        private const val RESULT_POLL_INTERVAL_MS = 150L
        private const val RESULT_POLL_MAX_ATTEMPTS = 10
        private const val RETURN_RECHECK_INTERVAL_MS = 200L
        private const val RETURN_RECHECK_MAX_ATTEMPTS = 50
        private const val POST_DISCONNECT_RECHECK_MAX_ATTEMPTS = 15
        private val REFRESH_CALLBACK_TOKEN = Any()
        private val RESULT_CALLBACK_TOKEN = Any()
        private const val OUTCOME_ALREADY_ALLOWED = "alreadyAllowed"
        private const val OUTCOME_GRANTED = "granted"
        private const val OUTCOME_REQUESTED = "requested"
        private const val OUTCOME_SETTINGS_OPENED = "settingsOpened"
        private const val OUTCOME_FAILED = "failed"
    }
}
