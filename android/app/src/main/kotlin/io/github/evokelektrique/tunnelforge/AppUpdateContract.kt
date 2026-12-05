package io.github.evokelektrique.tunnelforge

object AppUpdateContract {
    const val METHOD_CHANNEL = "io.github.evokelektrique.tunnelforge/appUpdate"

    const val IS_UPDATER_ENABLED = "isUpdaterEnabled"
    const val CONSUME_FRESH_COLD_LAUNCH = "consumeFreshColdLaunch"
    const val GET_SUPPORTED_ABIS = "getSupportedAbis"
    const val START_DOWNLOAD = "startDownload"
    const val CANCEL_DOWNLOAD = "cancelDownload"
    const val INSTALL_APK = "installApk"
    const val GET_DEBUG_SELF_APK_INFO = "getDebugSelfApkInfo"
    const val START_DEBUG_SELF_UPDATE_COPY = "startDebugSelfUpdateCopy"

    const val ON_DOWNLOAD_EVENT = "onDownloadEvent"

    const val ARG_URL = "url"
    const val ARG_FILE_NAME = "fileName"
    const val ARG_EXPECTED_SHA256 = "expectedSha256"
    const val ARG_SIZE_BYTES = "sizeBytes"
    const val ARG_PHASE = "phase"
    const val ARG_BYTES_RECEIVED = "bytesReceived"
    const val ARG_TOTAL_BYTES = "totalBytes"
    const val ARG_ERROR_CODE = "errorCode"
    const val ARG_ERROR_MESSAGE = "errorMessage"
    const val ARG_SHA256 = "sha256"

    const val PHASE_DOWNLOADING = "downloading"
    const val PHASE_VERIFYING = "verifying"
    const val PHASE_VERIFIED = "verified"
    const val PHASE_FAILED = "failed"
    const val PHASE_CANCELLED = "cancelled"
}
