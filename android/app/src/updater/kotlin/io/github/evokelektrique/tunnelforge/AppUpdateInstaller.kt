package io.github.evokelektrique.tunnelforge

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import androidx.core.content.edit
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.HttpsURLConnection

internal data class DebugSelfApkInfo(
    val fileName: String,
    val sizeBytes: Long,
    val sha256: String,
)

internal data class ConfirmIntentTarget(
    val packageName: String,
    val className: String?,
)

internal object AppUpdateInstaller {
    const val UPDATER_ENABLED = true
    const val ACTION_INSTALL_STATUS =
        "io.github.evokelektrique.tunnelforge.action.APP_UPDATE_INSTALL_STATUS"

    private const val TAG = "AppUpdateInstaller"
    private const val UPDATES_DIR_NAME = "updates"
    private const val UPDATE_PREFS_NAME = "tunnel_forge_app_update"
    private const val KEY_PENDING_INSTALL_AT_MS = "pending_install_at_ms"
    private const val PENDING_INSTALL_TTL_MS = 10L * 60L * 1000L
    private const val UPDATE_NOTIFICATION_CHANNEL_ID = "tunnel_forge_updates"
    private const val UPDATE_NOTIFICATION_ID = 7601
    private const val UPDATE_CONFIRM_NOTIFICATION_ID = 7602
    private const val DEBUG_TEST_FILE_NAME = "tunnel-forge-update-test.apk"
    private const val BUFFER_SIZE = 64 * 1024
    private const val CONNECT_TIMEOUT_MS = 15_000
    private const val READ_TIMEOUT_MS = 30_000
    private const val MAX_REDIRECTS = 5
    private const val MAX_APK_BYTES = 200L * 1024L * 1024L
    private const val PROGRESS_EMIT_INTERVAL_MS = 80L
    private const val DEBUG_TEST_TARGET_DURATION_MS = 1_800L
    private const val DEBUG_TEST_PACED_STEPS = 24

    private val SAFE_FILE_NAME_REGEX = Regex("""^[A-Za-z0-9._-]+\.apk$""")
    private val SHA256_HEX_REGEX = Regex("""^[0-9a-fA-F]{64}$""")
    private val ALLOWED_DOWNLOAD_HOSTS =
        setOf(
            "github.com",
            "objects.githubusercontent.com",
            "release-assets.githubusercontent.com",
        )

    private class DownloadHandle {
        val cancelled = AtomicBoolean(false)
        val activeConnection = AtomicReference<HttpURLConnection?>(null)

        fun cancel() {
            cancelled.set(true)
            val conn = activeConnection.getAndSet(null) ?: return
            Thread({ runCatching { conn.disconnect() } }, "tf-update-cancel").apply { isDaemon = true }.start()
        }
    }

    private val activeDownload = AtomicReference<DownloadHandle?>(null)

    fun isAllowedDownloadUrl(rawUrl: String): Boolean = parseAllowedHttpsUri(rawUrl) != null

    fun isSafeApkFileName(fileName: String): Boolean {
        if (fileName.isBlank() || fileName.contains("..")) return false
        return SAFE_FILE_NAME_REGEX.matches(fileName)
    }

    fun isValidSha256Hex(hex: String): Boolean = SHA256_HEX_REGEX.matches(hex.trim())

    fun resolveSafeUpdateFile(updatesDir: File, fileName: String): File? {
        if (!isSafeApkFileName(fileName)) return null
        val canonicalDir = updatesDir.canonicalFile
        val candidate = File(canonicalDir, fileName).canonicalFile
        if (candidate.parentFile != canonicalDir) return null
        return candidate
    }

    fun cleanupCachedUpdates(context: Context) {
        val updatesDir = File(context.cacheDir, UPDATES_DIR_NAME)
        if (!updatesDir.isDirectory) return
        val files = updatesDir.listFiles() ?: return
        for (file in files) {
            if (file.isFile) {
                runCatching { file.delete() }
            }
        }
    }

    fun cancelDownload() {
        activeDownload.getAndSet(null)?.cancel()
    }

    fun startDownload(
        context: Context,
        rawUrl: String,
        fileName: String,
        expectedSha256: String,
        expectedSizeBytes: Long?,
        onEvent: (Map<String, Any?>) -> Unit,
    ) {
        if (parseAllowedHttpsUri(rawUrl) == null) {
            onEvent(failedEvent("invalid_url", "Download URL is not an allowed GitHub HTTPS URL."))
            return
        }
        val normalizedExpected = expectedSha256.trim().lowercase(Locale.ROOT)
        if (!isValidSha256Hex(normalizedExpected)) {
            onEvent(failedEvent("invalid_checksum", "Expected SHA-256 checksum is invalid."))
            return
        }
        val updatesDir = ensureUpdatesDir(context)
        val targetFile = resolveSafeUpdateFile(updatesDir, fileName)
        if (targetFile == null) {
            onEvent(failedEvent("invalid_filename", "APK filename is invalid."))
            return
        }

        cancelDownload()
        cleanupCachedUpdates(context)

        val handle = DownloadHandle()
        activeDownload.set(handle)
        val partFile = File(targetFile.parentFile, "${targetFile.name}.part")

        try {
            val connection = openValidatedConnection(rawUrl, handle)
            val declaredLength = connection.contentLengthLong.takeIf { it > 0L } ?: expectedSizeBytes
            if (declaredLength != null && declaredLength > MAX_APK_BYTES) {
                throw UpdateTransferException("file_too_large", "APK exceeds the maximum allowed size.")
            }

            val digest = MessageDigest.getInstance("SHA-256")
            var received = 0L
            var lastEmitNs = 0L

            onEvent(
                progressEvent(
                    phase = AppUpdateContract.PHASE_DOWNLOADING,
                    bytesReceived = 0L,
                    totalBytes = declaredLength ?: -1L,
                    fileName = targetFile.name,
                ),
            )

            connection.inputStream.use { input ->
                FileOutputStream(partFile).use { output ->
                    val buffer = ByteArray(BUFFER_SIZE)
                    while (true) {
                        if (handle.cancelled.get()) {
                            throw UpdateCancelledException()
                        }
                        val read = input.read(buffer)
                        if (read < 0) break
                        if (read == 0) continue
                        received += read
                        if (received > MAX_APK_BYTES) {
                            throw UpdateTransferException("file_too_large", "APK exceeds the maximum allowed size.")
                        }
                        digest.update(buffer, 0, read)
                        output.write(buffer, 0, read)

                        val nowNs = System.nanoTime()
                        if ((nowNs - lastEmitNs) / 1_000_000L >= PROGRESS_EMIT_INTERVAL_MS) {
                            lastEmitNs = nowNs
                            onEvent(
                                progressEvent(
                                    phase = AppUpdateContract.PHASE_DOWNLOADING,
                                    bytesReceived = received,
                                    totalBytes = declaredLength ?: received,
                                    fileName = targetFile.name,
                                ),
                            )
                        }
                    }
                    output.fd.sync()
                }
            }

            if (handle.cancelled.get()) {
                throw UpdateCancelledException()
            }

            onEvent(
                progressEvent(
                    phase = AppUpdateContract.PHASE_VERIFYING,
                    bytesReceived = received,
                    totalBytes = received,
                    fileName = targetFile.name,
                ),
            )

            val actualBytes = digest.digest()
            val expectedBytes = hexToBytes(normalizedExpected)
            if (!MessageDigest.isEqual(actualBytes, expectedBytes)) {
                runCatching { partFile.delete() }
                AppLog.w(TAG, "update SHA-256 verification failed asset=${targetFile.name}")
                onEvent(failedEvent("sha256_mismatch", "Downloaded APK failed SHA-256 verification."))
                return
            }

            if (targetFile.exists()) {
                runCatching { targetFile.delete() }
            }
            if (!partFile.renameTo(targetFile)) {
                runCatching { partFile.delete() }
                onEvent(failedEvent("io_error", "Could not finalize downloaded APK."))
                return
            }

            AppLog.i(TAG, "update download verified asset=${targetFile.name} bytes=$received")
            onEvent(
                progressEvent(
                    phase = AppUpdateContract.PHASE_VERIFIED,
                    bytesReceived = received,
                    totalBytes = received,
                    fileName = targetFile.name,
                ),
            )
        } catch (_: UpdateCancelledException) {
            runCatching { partFile.delete() }
            onEvent(mapOf(AppUpdateContract.ARG_PHASE to AppUpdateContract.PHASE_CANCELLED))
        } catch (e: UpdateTransferException) {
            runCatching { partFile.delete() }
            onEvent(failedEvent(e.code, e.message ?: "Update download failed."))
        } catch (e: IOException) {
            runCatching { partFile.delete() }
            if (handle.cancelled.get()) {
                onEvent(mapOf(AppUpdateContract.ARG_PHASE to AppUpdateContract.PHASE_CANCELLED))
            } else {
                AppLog.w(TAG, "update download IO failure asset=${targetFile.name}: ${e.message}")
                onEvent(failedEvent("network_error", e.message ?: "Download failed."))
            }
        } catch (e: Exception) {
            runCatching { partFile.delete() }
            AppLog.w(TAG, "update download unexpected failure: ${e.message}")
            onEvent(failedEvent("unknown", e.message ?: "Download failed."))
        } finally {
            handle.activeConnection.getAndSet(null)?.disconnect()
            activeDownload.compareAndSet(handle, null)
        }
    }

    fun installApk(context: Context, fileName: String): Boolean {
        val updatesDir = File(context.cacheDir, UPDATES_DIR_NAME)
        val apkFile = resolveSafeUpdateFile(updatesDir, fileName) ?: return false
        if (!apkFile.isFile) return false
        val appContext = context.applicationContext ?: context
        val installer = appContext.packageManager.packageInstaller
        val params =
            PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
                // Installer rejects any staged APK whose package differs from this app.
                setAppPackageName(appContext.packageName)
                setSize(apkFile.length())
            }
        val sessionId = installer.createSession(params)
        try {
            installer.openSession(sessionId).use { session ->
                FileInputStream(apkFile).use { input ->
                    session.openWrite("base.apk", 0, apkFile.length()).use { output ->
                        input.copyTo(output, BUFFER_SIZE)
                        session.fsync(output)
                    }
                }
                markPendingUpdateInstall(appContext)
                // Mutable so the system can attach EXTRA_STATUS; explicit target keeps it private.
                val statusFlags =
                    PendingIntent.FLAG_UPDATE_CURRENT or
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0
                val statusIntent =
                    PendingIntent.getBroadcast(
                        appContext,
                        sessionId,
                        Intent(appContext, AppUpdateInstallReceiver::class.java).setAction(ACTION_INSTALL_STATUS),
                        statusFlags,
                    )
                session.commit(statusIntent.intentSender)
            }
        } catch (e: Exception) {
            clearPendingUpdateInstall(appContext)
            runCatching { installer.abandonSession(sessionId) }
            throw e
        }
        return true
    }

    internal fun isPendingInstallFresh(requestedAtMs: Long, nowMs: Long): Boolean =
        requestedAtMs > 0L && (nowMs - requestedAtMs) in 0L..PENDING_INSTALL_TTL_MS

    internal fun clearPendingUpdateInstall(context: Context) {
        val appContext = context.applicationContext ?: context
        appContext.getSharedPreferences(UPDATE_PREFS_NAME, Context.MODE_PRIVATE).edit(commit = true) {
            remove(KEY_PENDING_INSTALL_AT_MS)
        }
    }

    internal fun onInstallCompleted(context: Context) {
        val appContext = context.applicationContext ?: context
        if (!consumePendingUpdateInstall(appContext)) return
        cleanupCachedUpdates(appContext)
        postInstallSuccessNotification(appContext)
    }

    private fun markPendingUpdateInstall(context: Context) {
        context.getSharedPreferences(UPDATE_PREFS_NAME, Context.MODE_PRIVATE).edit(commit = true) {
            putLong(KEY_PENDING_INSTALL_AT_MS, System.currentTimeMillis())
        }
    }

    private fun consumePendingUpdateInstall(context: Context): Boolean {
        val prefs = context.getSharedPreferences(UPDATE_PREFS_NAME, Context.MODE_PRIVATE)
        val requestedAtMs = prefs.getLong(KEY_PENDING_INSTALL_AT_MS, 0L)
        if (requestedAtMs == 0L) return false
        prefs.edit(commit = true) { remove(KEY_PENDING_INSTALL_AT_MS) }
        return isPendingInstallFresh(requestedAtMs, System.currentTimeMillis())
    }

    internal fun resolveConfirmIntentTarget(
        intentComponent: Pair<String, String>?,
        resolvedComponent: Pair<String, String>?,
        intentPackage: String?,
    ): ConfirmIntentTarget? {
        val component = intentComponent ?: resolvedComponent
        if (component != null && component.first.isNotBlank() && component.second.isNotBlank()) {
            return ConfirmIntentTarget(
                packageName = component.first,
                className = component.second,
            )
        }
        val targetPackage = intentPackage?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        return ConfirmIntentTarget(packageName = targetPackage, className = null)
    }

    internal fun postPendingInstallNotification(
        context: Context,
        confirmIntent: Intent,
    ) {
        val resolved =
            if (confirmIntent.component == null) {
                runCatching { confirmIntent.resolveActivity(context.packageManager) }.getOrNull()
            } else {
                null
            }
        val target =
            resolveConfirmIntentTarget(
                intentComponent = confirmIntent.component?.let { it.packageName to it.className },
                resolvedComponent = resolved?.let { it.packageName to it.className },
                intentPackage = confirmIntent.`package`,
            ) ?: return
        val explicitConfirmIntent =
            if (target.className != null) {
                Intent(confirmIntent)
                    .setClassName(target.packageName, target.className)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            } else {
                Intent(confirmIntent)
                    .setPackage(target.packageName)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
        val pendingIntent =
            PendingIntent.getActivity(
                context,
                UPDATE_CONFIRM_NOTIFICATION_ID,
                explicitConfirmIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
        val resContext = AppLocaleSupport.localizedContext(context)
        postUpdateNotification(
            resContext = resContext,
            notificationId = UPDATE_CONFIRM_NOTIFICATION_ID,
            title = resContext.getString(R.string.app_update_notification_ready_title),
            body = resContext.getString(R.string.app_update_notification_ready_body),
            pendingIntent = pendingIntent,
        )
    }

    private fun postInstallSuccessNotification(context: Context) {
        val launchIntent = context.packageManager.getLaunchIntentForPackage(context.packageName) ?: return
        val pendingIntent =
            PendingIntent.getActivity(
                context,
                UPDATE_NOTIFICATION_ID,
                launchIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
        val resContext = AppLocaleSupport.localizedContext(context)
        postUpdateNotification(
            resContext = resContext,
            notificationId = UPDATE_NOTIFICATION_ID,
            title = resContext.getString(R.string.app_update_notification_installed_title),
            body = resContext.getString(R.string.app_update_notification_installed_body),
            pendingIntent = pendingIntent,
        )
    }

    private fun postUpdateNotification(
        resContext: Context,
        notificationId: Int,
        title: String,
        body: String,
        pendingIntent: PendingIntent,
    ) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(resContext, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        val nm = resContext.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        nm.createNotificationChannel(
            NotificationChannel(
                UPDATE_NOTIFICATION_CHANNEL_ID,
                resContext.getString(R.string.app_update_notification_channel_name),
                NotificationManager.IMPORTANCE_DEFAULT,
            ),
        )
        val notification =
            NotificationCompat.Builder(resContext, UPDATE_NOTIFICATION_CHANNEL_ID)
                .setContentTitle(title)
                .setContentText(body)
                .setSmallIcon(R.drawable.ic_qs_tunnel)
                .setContentIntent(pendingIntent)
                .setAutoCancel(true)
                .setCategory(NotificationCompat.CATEGORY_STATUS)
                .build()
        try {
            nm.notify(notificationId, notification)
        } catch (_: SecurityException) {
            // Permission may be revoked concurrently on Android 13+.
        }
    }

    fun getDebugSelfApkInfo(context: Context): DebugSelfApkInfo? {
        if (!isDebuggable(context)) return null
        val sourcePath = context.applicationInfo.sourceDir ?: return null
        val sourceFile = File(sourcePath)
        if (!sourceFile.isFile) return null
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(BUFFER_SIZE)
        var size = 0L
        FileInputStream(sourceFile).use { input ->
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                if (read == 0) continue
                size += read
                digest.update(buffer, 0, read)
            }
        }
        return DebugSelfApkInfo(
            fileName = DEBUG_TEST_FILE_NAME,
            sizeBytes = size,
            sha256 = bytesToHex(digest.digest()),
        )
    }

    fun startDebugSelfUpdateCopy(
        context: Context,
        expectedSha256: String,
        onEvent: (Map<String, Any?>) -> Unit,
    ) {
        if (!isDebuggable(context)) {
            onEvent(failedEvent("not_debuggable", "Update test is available only in debug builds."))
            return
        }
        val normalizedExpected = expectedSha256.trim().lowercase(Locale.ROOT)
        if (!isValidSha256Hex(normalizedExpected)) {
            onEvent(failedEvent("invalid_checksum", "Expected SHA-256 checksum is invalid."))
            return
        }
        val sourcePath = context.applicationInfo.sourceDir
        val sourceFile = sourcePath?.let(::File)
        if (sourceFile == null || !sourceFile.isFile) {
            onEvent(failedEvent("source_missing", "Installed APK file is unavailable."))
            return
        }

        val updatesDir = ensureUpdatesDir(context)
        val targetFile = resolveSafeUpdateFile(updatesDir, DEBUG_TEST_FILE_NAME)
        if (targetFile == null) {
            onEvent(failedEvent("invalid_filename", "Test APK filename is invalid."))
            return
        }

        cancelDownload()
        cleanupCachedUpdates(context)

        val handle = DownloadHandle()
        activeDownload.set(handle)
        val partFile = File(targetFile.parentFile, "${targetFile.name}.part")

        try {
            val totalBytes = sourceFile.length().coerceAtLeast(1L)
            val paceChunkThreshold = (totalBytes / DEBUG_TEST_PACED_STEPS).coerceAtLeast(BUFFER_SIZE.toLong())
            val sleepPerStepMs = (DEBUG_TEST_TARGET_DURATION_MS / DEBUG_TEST_PACED_STEPS).coerceAtLeast(25L)
            var sincePace = 0L
            var received = 0L
            val digest = MessageDigest.getInstance("SHA-256")

            onEvent(
                progressEvent(
                    phase = AppUpdateContract.PHASE_DOWNLOADING,
                    bytesReceived = 0L,
                    totalBytes = totalBytes,
                    fileName = targetFile.name,
                ),
            )

            FileInputStream(sourceFile).use { input ->
                FileOutputStream(partFile).use { output ->
                    val buffer = ByteArray(BUFFER_SIZE)
                    while (true) {
                        if (handle.cancelled.get()) {
                            throw UpdateCancelledException()
                        }
                        val read = input.read(buffer)
                        if (read < 0) break
                        if (read == 0) continue
                        received += read
                        sincePace += read
                        digest.update(buffer, 0, read)
                        output.write(buffer, 0, read)

                        if (sincePace >= paceChunkThreshold) {
                            sincePace = 0L
                            onEvent(
                                progressEvent(
                                    phase = AppUpdateContract.PHASE_DOWNLOADING,
                                    bytesReceived = received,
                                    totalBytes = totalBytes,
                                    fileName = targetFile.name,
                                ),
                            )
                            Thread.sleep(sleepPerStepMs)
                        }
                    }
                    output.fd.sync()
                }
            }

            if (handle.cancelled.get()) {
                throw UpdateCancelledException()
            }

            onEvent(
                progressEvent(
                    phase = AppUpdateContract.PHASE_VERIFYING,
                    bytesReceived = received,
                    totalBytes = received,
                    fileName = targetFile.name,
                ),
            )

            val actualBytes = digest.digest()
            val expectedBytes = hexToBytes(normalizedExpected)
            if (!MessageDigest.isEqual(actualBytes, expectedBytes)) {
                runCatching { partFile.delete() }
                onEvent(failedEvent("sha256_mismatch", "Copied APK failed SHA-256 verification."))
                return
            }

            if (targetFile.exists()) {
                runCatching { targetFile.delete() }
            }
            if (!partFile.renameTo(targetFile)) {
                runCatching { partFile.delete() }
                onEvent(failedEvent("io_error", "Could not finalize test APK."))
                return
            }

            onEvent(
                progressEvent(
                    phase = AppUpdateContract.PHASE_VERIFIED,
                    bytesReceived = received,
                    totalBytes = received,
                    fileName = targetFile.name,
                ),
            )
        } catch (_: UpdateCancelledException) {
            runCatching { partFile.delete() }
            onEvent(mapOf(AppUpdateContract.ARG_PHASE to AppUpdateContract.PHASE_CANCELLED))
        } catch (_: InterruptedException) {
            runCatching { partFile.delete() }
            onEvent(mapOf(AppUpdateContract.ARG_PHASE to AppUpdateContract.PHASE_CANCELLED))
        } catch (e: Exception) {
            runCatching { partFile.delete() }
            onEvent(failedEvent("unknown", e.message ?: "Update test failed."))
        } finally {
            activeDownload.compareAndSet(handle, null)
        }
    }

    internal fun verifyFileSha256(file: File, expectedSha256Hex: String): Boolean {
        val normalized = expectedSha256Hex.trim().lowercase(Locale.ROOT)
        if (!isValidSha256Hex(normalized) || !file.isFile) return false
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(BUFFER_SIZE)
        FileInputStream(file).use { input ->
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                if (read > 0) digest.update(buffer, 0, read)
            }
        }
        return MessageDigest.isEqual(digest.digest(), hexToBytes(normalized))
    }

    private fun isDebuggable(context: Context): Boolean =
        (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0

    private fun ensureUpdatesDir(context: Context): File {
        val dir = File(context.cacheDir, UPDATES_DIR_NAME)
        if (!dir.exists()) {
            dir.mkdirs()
        }
        return dir
    }

    private fun openValidatedConnection(rawUrl: String, handle: DownloadHandle): HttpURLConnection {
        var currentUri =
            parseAllowedHttpsUri(rawUrl)
                ?: throw UpdateTransferException("invalid_url", "Download URL is not allowed.")
        for (hop in 0..MAX_REDIRECTS) {
            if (handle.cancelled.get()) throw UpdateCancelledException()
            val conn =
                (URL(currentUri.toString()).openConnection() as? HttpsURLConnection)
                    ?: throw UpdateTransferException("invalid_url", "HTTPS connection required.")
            conn.instanceFollowRedirects = false
            conn.connectTimeout = CONNECT_TIMEOUT_MS
            conn.readTimeout = READ_TIMEOUT_MS
            conn.setRequestProperty("User-Agent", "TunnelForgeApp/1.0")
            handle.activeConnection.set(conn)
            if (handle.cancelled.get()) {
                handle.activeConnection.compareAndSet(conn, null)
                runCatching { conn.disconnect() }
                throw UpdateCancelledException()
            }

            val status = conn.responseCode
            if (status in 200..299) {
                return conn
            }
            val location = conn.getHeaderField("Location")
            conn.disconnect()
            if (status in setOf(301, 302, 303, 307, 308) && !location.isNullOrBlank()) {
                val nextUri =
                    runCatching { currentUri.resolve(location.trim()) }.getOrNull()
                        ?: throw UpdateTransferException("invalid_redirect", "Malformed redirect URL.")
                currentUri =
                    parseAllowedHttpsUri(nextUri.toString())
                        ?: throw UpdateTransferException("invalid_redirect", "Redirect target is not allowed.")
                continue
            }
            throw UpdateTransferException("http_error", "Download returned HTTP $status.")
        }
        throw UpdateTransferException("too_many_redirects", "Too many redirects while downloading update.")
    }

    private fun parseAllowedHttpsUri(rawUrl: String): URI? {
        val uri = runCatching { URI(rawUrl.trim()) }.getOrNull() ?: return null
        if (!uri.scheme.equals("https", ignoreCase = true)) return null
        if (!uri.userInfo.isNullOrEmpty()) return null
        if (uri.port != -1 && uri.port != 443) return null
        val host = uri.host?.lowercase(Locale.ROOT) ?: return null
        if (host !in ALLOWED_DOWNLOAD_HOSTS) return null
        return uri
    }

    private fun hexToBytes(hex: String): ByteArray {
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            val idx = i * 2
            out[i] = hex.substring(idx, idx + 2).toInt(16).toByte()
        }
        return out
    }

    private fun bytesToHex(bytes: ByteArray): String {
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            sb.append(String.format(Locale.ROOT, "%02x", b.toInt() and 0xff))
        }
        return sb.toString()
    }

    private fun progressEvent(
        phase: String,
        bytesReceived: Long,
        totalBytes: Long,
        fileName: String,
    ): Map<String, Any?> =
        mapOf(
            AppUpdateContract.ARG_PHASE to phase,
            AppUpdateContract.ARG_BYTES_RECEIVED to bytesReceived,
            AppUpdateContract.ARG_TOTAL_BYTES to totalBytes,
            AppUpdateContract.ARG_FILE_NAME to fileName,
        )

    private fun failedEvent(errorCode: String, errorMessage: String): Map<String, Any?> =
        mapOf(
            AppUpdateContract.ARG_PHASE to AppUpdateContract.PHASE_FAILED,
            AppUpdateContract.ARG_ERROR_CODE to errorCode,
            AppUpdateContract.ARG_ERROR_MESSAGE to errorMessage,
        )

    private class UpdateCancelledException : RuntimeException()

    private class UpdateTransferException(val code: String, message: String) : RuntimeException(message)
}
