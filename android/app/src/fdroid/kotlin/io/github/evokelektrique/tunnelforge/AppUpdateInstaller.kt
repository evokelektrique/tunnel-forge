package io.github.evokelektrique.tunnelforge

import android.content.Context

internal data class DebugSelfApkInfo(
    val fileName: String,
    val sizeBytes: Long,
    val sha256: String,
)

/**
 * F-Droid build stub: strips APK download, self-update installation, and debug self-copy
 * so builds with `-PtunnelForgeDisableUpdater=true` contain no self-updater code.
 */
internal object AppUpdateInstaller {
    const val UPDATER_ENABLED = false

    fun cleanupCachedUpdates(@Suppress("UNUSED_PARAMETER") context: Context) {}

    fun cancelDownload() {}

    fun startDownload(
        @Suppress("UNUSED_PARAMETER") context: Context,
        @Suppress("UNUSED_PARAMETER") rawUrl: String,
        @Suppress("UNUSED_PARAMETER") fileName: String,
        @Suppress("UNUSED_PARAMETER") expectedSha256: String,
        @Suppress("UNUSED_PARAMETER") expectedSizeBytes: Long?,
        onEvent: (Map<String, Any?>) -> Unit,
    ) {
        onEvent(
            mapOf(
                AppUpdateContract.ARG_PHASE to AppUpdateContract.PHASE_FAILED,
                AppUpdateContract.ARG_ERROR_CODE to "updater_disabled",
                AppUpdateContract.ARG_ERROR_MESSAGE to "In-app updater is disabled in this build.",
            ),
        )
    }

    fun installApk(
        @Suppress("UNUSED_PARAMETER") context: Context,
        @Suppress("UNUSED_PARAMETER") fileName: String,
    ): Boolean = false

    fun getDebugSelfApkInfo(@Suppress("UNUSED_PARAMETER") context: Context): DebugSelfApkInfo? = null

    fun startDebugSelfUpdateCopy(
        @Suppress("UNUSED_PARAMETER") context: Context,
        @Suppress("UNUSED_PARAMETER") expectedSha256: String,
        onEvent: (Map<String, Any?>) -> Unit,
    ) {
        onEvent(
            mapOf(
                AppUpdateContract.ARG_PHASE to AppUpdateContract.PHASE_FAILED,
                AppUpdateContract.ARG_ERROR_CODE to "updater_disabled",
                AppUpdateContract.ARG_ERROR_MESSAGE to "In-app updater is disabled in this build.",
            ),
        )
    }
}
