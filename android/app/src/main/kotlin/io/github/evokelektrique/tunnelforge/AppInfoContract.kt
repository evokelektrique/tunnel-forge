package io.github.evokelektrique.tunnelforge

object AppInfoContract {
    const val METHOD_CHANNEL = "io.github.evokelektrique.tunnelforge/appInfo"

    const val GET_INSTALLED_VERSION = "getInstalledVersion"
    const val SET_THEME_MODE = "setThemeMode"
    const val SET_APP_LOCALE = "setAppLocale"
    const val IS_ROOT_DETECTED = "isRootDetected"
    const val GET_RECOMMENDED_TIMEOUT_MILLIS = "getRecommendedTimeoutMillis"

    const val ARG_VERSION_NAME = "versionName"
    const val ARG_BUILD_NUMBER = "buildNumber"
    const val ARG_ORIGINAL_TIMEOUT_MS = "originalTimeoutMs"
    const val ARG_HAS_CONTROLS = "hasControls"
}
