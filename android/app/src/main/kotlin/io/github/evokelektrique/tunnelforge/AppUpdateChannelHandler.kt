package io.github.evokelektrique.tunnelforge

import android.content.Context
import android.os.Build
import android.os.Handler
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.ExecutorService
import java.util.concurrent.RejectedExecutionException

/** MethodChannel handler for in-app APK updater downloads, verification, and installation. */
internal class AppUpdateChannelHandler(
    private val appContext: Context,
    private val executor: ExecutorService,
    private val mainHandler: Handler,
    private val channelProvider: () -> MethodChannel?,
    private val consumeFreshColdLaunch: () -> Boolean,
) : MethodChannel.MethodCallHandler {
    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            AppUpdateContract.IS_UPDATER_ENABLED -> result.success(AppUpdateInstaller.UPDATER_ENABLED)
            AppUpdateContract.CONSUME_FRESH_COLD_LAUNCH -> result.success(consumeFreshColdLaunch())
            AppUpdateContract.GET_SUPPORTED_ABIS -> result.success(Build.SUPPORTED_ABIS.toList())
            AppUpdateContract.START_DOWNLOAD -> handleStartDownload(call, result)
            AppUpdateContract.CANCEL_DOWNLOAD -> {
                AppUpdateInstaller.cancelDownload()
                result.success(null)
            }
            AppUpdateContract.INSTALL_APK -> handleInstallApk(call, result)
            AppUpdateContract.GET_DEBUG_SELF_APK_INFO -> handleDebugSelfApkInfo(result)
            AppUpdateContract.START_DEBUG_SELF_UPDATE_COPY -> handleDebugSelfUpdateCopy(call, result)
            else -> result.notImplemented()
        }
    }

    private fun handleStartDownload(call: MethodCall, result: MethodChannel.Result) {
        if (!AppUpdateInstaller.UPDATER_ENABLED) {
            result.error("updater_disabled", "In-app updater is disabled in this build.", null)
            return
        }
        val args = call.arguments as? Map<*, *>
        val url = args?.get(AppUpdateContract.ARG_URL)?.toString().orEmpty()
        val fileName = args?.get(AppUpdateContract.ARG_FILE_NAME)?.toString().orEmpty()
        val expectedSha256 = args?.get(AppUpdateContract.ARG_EXPECTED_SHA256)?.toString().orEmpty()
        val expectedSizeBytes = (args?.get(AppUpdateContract.ARG_SIZE_BYTES) as? Number)?.toLong()
        AppUpdateInstaller.cancelDownload()
        try {
            executor.execute {
                AppUpdateInstaller.startDownload(
                    context = appContext,
                    rawUrl = url,
                    fileName = fileName,
                    expectedSha256 = expectedSha256,
                    expectedSizeBytes = expectedSizeBytes,
                ) { event ->
                    mainHandler.post {
                        channelProvider()?.invokeMethod(AppUpdateContract.ON_DOWNLOAD_EVENT, event)
                    }
                }
            }
            result.success(null)
        } catch (e: RejectedExecutionException) {
            result.error("update_executor_unavailable", e.message, null)
        }
    }

    private fun handleInstallApk(call: MethodCall, result: MethodChannel.Result) {
        if (!AppUpdateInstaller.UPDATER_ENABLED) {
            result.success(false)
            return
        }
        val fileName = call.arguments as? String
        if (fileName.isNullOrBlank()) {
            result.error("bad_args", "APK filename required", null)
            return
        }
        try {
            executor.execute {
                try {
                    val ok = AppUpdateInstaller.installApk(appContext, fileName)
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

    private fun handleDebugSelfApkInfo(result: MethodChannel.Result) {
        if (!AppUpdateInstaller.UPDATER_ENABLED) {
            result.success(null)
            return
        }
        try {
            executor.execute {
                try {
                    val info = AppUpdateInstaller.getDebugSelfApkInfo(appContext)
                    val payload =
                        info?.let {
                            mapOf(
                                AppUpdateContract.ARG_FILE_NAME to it.fileName,
                                AppUpdateContract.ARG_SIZE_BYTES to it.sizeBytes,
                                AppUpdateContract.ARG_SHA256 to it.sha256,
                            )
                        }
                    mainHandler.post { result.success(payload) }
                } catch (e: Exception) {
                    AppLog.w(TAG, "getDebugSelfApkInfo failed: ${e.message}")
                    mainHandler.post { result.error("debug_apk_info_failed", e.message, null) }
                }
            }
        } catch (e: RejectedExecutionException) {
            result.error("update_executor_unavailable", e.message, null)
        }
    }

    private fun handleDebugSelfUpdateCopy(call: MethodCall, result: MethodChannel.Result) {
        if (!AppUpdateInstaller.UPDATER_ENABLED) {
            result.error("updater_disabled", "In-app updater is disabled in this build.", null)
            return
        }
        val args = call.arguments as? Map<*, *>
        val expectedSha256 = args?.get(AppUpdateContract.ARG_EXPECTED_SHA256)?.toString().orEmpty()
        try {
            executor.execute {
                AppUpdateInstaller.startDebugSelfUpdateCopy(
                    context = appContext,
                    expectedSha256 = expectedSha256,
                ) { event ->
                    mainHandler.post {
                        channelProvider()?.invokeMethod(AppUpdateContract.ON_DOWNLOAD_EVENT, event)
                    }
                }
            }
            result.success(null)
        } catch (e: RejectedExecutionException) {
            result.error("update_executor_unavailable", e.message, null)
        }
    }

    companion object {
        private const val TAG = "AppUpdateChannel"
    }
}
