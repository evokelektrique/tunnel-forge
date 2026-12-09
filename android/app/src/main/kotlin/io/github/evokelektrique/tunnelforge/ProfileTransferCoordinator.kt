package io.github.evokelektrique.tunnelforge

import android.content.ContentResolver
import android.content.Intent
import android.net.Uri
import android.provider.OpenableColumns
import androidx.core.content.IntentCompat
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.file.FileSystems
import java.nio.file.InvalidPathException
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executor
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

internal class ProfileImportTooLargeException(maxBytes: Int) :
    IllegalArgumentException("Profile file exceeds maximum size of $maxBytes bytes")

internal data class ProfileImportCandidate(
    val uriString: String,
    val scheme: String?,
    val authority: String?,
    val host: String?,
    val userInfo: String?,
    val path: String?,
    val encodedPath: String?,
    val lastPathSegment: String?,
    val androidUri: Uri? = null,
) {
    companion object {
        fun fromUri(uri: Uri): ProfileImportCandidate =
            ProfileImportCandidate(
                uriString = uri.toString(),
                scheme = uri.scheme,
                authority = uri.authority,
                host = uri.host,
                userInfo = uri.userInfo,
                path = uri.path,
                encodedPath = uri.encodedPath,
                lastPathSegment = uri.lastPathSegment,
                androidUri = uri,
            )
    }
}

internal interface ProfileTransferStreamPort {
    fun queryDisplayName(candidate: ProfileImportCandidate): String?
    fun openInputStream(candidate: ProfileImportCandidate): InputStream?
}

internal class AndroidProfileTransferStreamPort(
    private val contentResolver: ContentResolver,
) : ProfileTransferStreamPort {
    override fun queryDisplayName(candidate: ProfileImportCandidate): String? {
        val uri = candidate.androidUri ?: return null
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

    override fun openInputStream(candidate: ProfileImportCandidate): InputStream? {
        val uri = candidate.androidUri ?: return null
        return contentResolver.openInputStream(uri)
    }
}

internal interface ProfileTransferScheduler {
    fun scheduleTimeout(delayMs: Long, task: Runnable): () -> Unit
    fun postToMain(task: Runnable)
}

/**
 * Deep profile-transfer coordinator absorbing URI security validation, bounded UTF-8 reading,
 * deduplication/batch-size policy, single/multi-file timeout orchestration, and pending delivery queue.
 *
 * Single-file intents execute through the exact same pipeline as 1-item batches.
 */
internal class ProfileTransferCoordinator(
    private val ownPackageName: String,
    private val streamPort: ProfileTransferStreamPort,
    private val executor: Executor,
    private val scheduler: ProfileTransferScheduler,
    private val isHostAlive: () -> Boolean = { true },
    private val onDeliver: (Map<String, Any?>) -> Unit,
    private val maxBytes: Int = DEFAULT_MAX_BYTES,
    private val perFileTimeoutMs: Long = DEFAULT_READ_TIMEOUT_MS,
    private val maxBatchTimeoutMs: Long = DEFAULT_BATCH_MAX_TIMEOUT_MS,
    private val maxBatchFiles: Int = MAX_BATCH_FILES,
) {
    private var consumerReady = false
    private val disposed = AtomicBoolean(false)
    private val pendingTransfers = mutableListOf<Map<String, Any?>>()
    private val activeStreams = Collections.newSetFromMap(ConcurrentHashMap<InputStream, Boolean>())

    fun consumePendingTransfers(): List<Map<String, Any?>> {
        consumerReady = true
        val copy = ArrayList(pendingTransfers)
        pendingTransfers.clear()
        return copy
    }

    fun resetConsumer() {
        consumerReady = false
    }

    fun dispose() {
        disposed.set(true)
        consumerReady = false
        val iterator = activeStreams.iterator()
        while (iterator.hasNext()) {
            val stream = iterator.next()
            iterator.remove()
            closeStreamQuietlyAsync(stream)
        }
    }

    fun handleIntent(intent: Intent?): Boolean {
        if (intent == null) return false
        return when (intent.action) {
            Intent.ACTION_VIEW -> {
                val uri = intent.data ?: return false
                if (uri.scheme?.lowercase() == "tf") {
                    deliverOrQueue(
                        transferPayload(
                            type = ProfileTransferContract.TYPE_TF_URI,
                            data = uri.toString(),
                            source = "link",
                        ),
                    )
                    return true
                }
                val candidate = ProfileImportCandidate.fromUri(uri)
                if (!matchesProfileFile(intent.type, PROFILE_MIME_TYPE, candidate.lastPathSegment)) return false
                enqueueBatch(listOf(candidate), intentMime = intent.type, singleFileMode = true)
            }

            Intent.ACTION_SEND -> {
                val uri =
                    IntentCompat.getParcelableExtra(intent, Intent.EXTRA_STREAM, Uri::class.java)
                        ?: return false
                val candidate = ProfileImportCandidate.fromUri(uri)
                if (!matchesProfileFile(intent.type, PROFILE_MIME_TYPE, candidate.lastPathSegment)) return false
                enqueueBatch(listOf(candidate), intentMime = intent.type, singleFileMode = true)
            }

            Intent.ACTION_SEND_MULTIPLE -> {
                val streamUris =
                    IntentCompat.getParcelableArrayListExtra(intent, Intent.EXTRA_STREAM, Uri::class.java).orEmpty()
                val rawUris = if (streamUris.isNotEmpty()) streamUris else urisFromClipData(intent)
                val candidates = rawUris.map(ProfileImportCandidate::fromUri)
                enqueueBatch(candidates, intentMime = intent.type, singleFileMode = false)
            }

            else -> false
        }
    }

    internal fun enqueueBatch(
        rawCandidates: List<ProfileImportCandidate>,
        intentMime: String?,
        singleFileMode: Boolean,
    ): Boolean {
        if (disposed.get()) return false
        val candidates = deduplicateAndCap(rawCandidates, maxBatchFiles)
        if (candidates.isEmpty()) return false

        val completed = AtomicBoolean(false)
        val activeStream = AtomicReference<InputStream?>(null)
        val workerThread = AtomicReference<Thread?>(null)
        val results = Collections.synchronizedList(mutableListOf<Map<String, String?>>())
        val timeoutMs = minOf(perFileTimeoutMs * candidates.size, maxBatchTimeoutMs)

        val cancelTimeout =
            scheduler.scheduleTimeout(
                timeoutMs,
                Runnable {
                    if (completed.compareAndSet(false, true)) {
                        AppLog.w(TAG, "Profile import timed out after ${timeoutMs}ms (singleFile=$singleFileMode)")
                        workerThread.get()?.interrupt()
                        activeStream.getAndSet(null)?.let { stream ->
                            activeStreams.remove(stream)
                            closeStreamQuietlyAsync(stream)
                        }
                        val partial = synchronized(results) { results.toList() }
                        val timeoutMsg =
                            if (singleFileMode) {
                                "Timed out reading the selected .tfp file"
                            } else {
                                "Timed out reading the selected .tfp files"
                            }
                        val source = if (singleFileMode) candidates.first().lastPathSegment else null
                        val timeoutError = transferError(timeoutMsg, source)
                        deliverOrQueue(
                            if (partial.isEmpty()) timeoutError else transferBatchPayload(partial + timeoutError),
                        )
                    }
                },
            )

        try {
            executor.execute {
                workerThread.set(Thread.currentThread())
                try {
                    for (candidate in candidates) {
                        if (completed.get() || disposed.get()) break
                        val item = readCandidate(candidate, intentMime, singleFileMode, activeStream, completed)
                        if (item != null) {
                            synchronized(results) { results.add(item) }
                        }
                    }
                } finally {
                    closeTrackedStream(activeStream.getAndSet(null))
                    workerThread.set(null)
                    Thread.interrupted()
                }
                val finalItems = synchronized(results) { results.toList() }
                scheduler.postToMain(
                    Runnable {
                        cancelTimeout()
                        if (completed.compareAndSet(false, true)) {
                            when (finalItems.size) {
                                0 -> Unit
                                1 -> deliverOrQueue(finalItems.single())
                                else -> deliverOrQueue(transferBatchPayload(finalItems))
                            }
                        }
                    },
                )
            }
        } catch (e: RejectedExecutionException) {
            AppLog.w(TAG, "Profile import rejected: executor saturated", e)
            cancelTimeout()
            if (completed.compareAndSet(false, true)) {
                val source = if (singleFileMode) candidates.first().lastPathSegment else null
                deliverOrQueue(transferError("Too many profile imports in progress", source))
            }
        }
        return true
    }

    private fun readCandidate(
        candidate: ProfileImportCandidate,
        intentMime: String?,
        singleFileMode: Boolean,
        activeStream: AtomicReference<InputStream?>,
        completed: AtomicBoolean,
    ): Map<String, String?>? {
        val fallbackSource = candidate.lastPathSegment
        try {
            requireSafeUriParts(
                scheme = candidate.scheme,
                authority = candidate.authority,
                host = candidate.host,
                userInfo = candidate.userInfo,
                path = candidate.path,
                encodedPath = candidate.encodedPath,
                ownPackageName = ownPackageName,
            )
        } catch (e: Exception) {
            AppLog.w(TAG, "Rejected unsafe profile import URI: ${e.javaClass.simpleName}")
            return if (singleFileMode ||
                matchesProfileFile(intentMime, PROFILE_MIME_TYPE, fallbackSource)
            ) {
                transferError("Couldn't read the selected .tfp file", fallbackSource)
            } else {
                null
            }
        }

        val displayName =
            if (singleFileMode && isTfpFileName(fallbackSource)) {
                null
            } else {
                streamPort.queryDisplayName(candidate)
            }
        if (!singleFileMode &&
            !matchesProfileFile(intentMime, PROFILE_MIME_TYPE, fallbackSource, displayName)
        ) {
            return null
        }

        val source = displayName ?: fallbackSource
        return try {
            val input =
                streamPort.openInputStream(candidate)
                    ?: throw IllegalStateException("Input stream unavailable")
            activeStream.set(input)
            activeStreams.add(input)
            if (disposed.get()) {
                closeTrackedStream(activeStream.getAndSet(null))
                return null
            }
            if (completed.get()) {
                closeTrackedStream(activeStream.getAndSet(null))
                throw InterruptedException("Profile import timed out")
            }
            val data = input.use { stream -> readBoundedUtf8Text(stream, maxBytes) }
            transferPayload(
                type = ProfileTransferContract.TYPE_TFP_JSON,
                data = data,
                source = source,
            )
        } catch (e: ProfileImportTooLargeException) {
            AppLog.w(TAG, "Profile import rejected: exceeds max size ($maxBytes bytes)")
            transferError("Selected .tfp file is too large", source)
        } catch (e: Exception) {
            AppLog.e(TAG, "Failed to read imported profile", e)
            transferError("Couldn't read the selected .tfp file", source)
        } finally {
            closeTrackedStream(activeStream.getAndSet(null))
        }
    }

    private fun deliverOrQueue(transfer: Map<String, Any?>) {
        if (disposed.get() || !isHostAlive()) return
        if (!consumerReady) {
            pendingTransfers.add(transfer)
            return
        }
        onDeliver(transfer)
    }

    private fun urisFromClipData(intent: Intent): List<Uri> {
        val clip = intent.clipData ?: return emptyList()
        return buildList(clip.itemCount) {
            for (i in 0 until clip.itemCount) {
                clip.getItemAt(i)?.uri?.let(::add)
            }
        }
    }

    private fun closeTrackedStream(stream: InputStream?) {
        if (stream == null) return
        activeStreams.remove(stream)
        closeStreamQuietly(stream)
    }

    private fun closeStreamQuietlyAsync(stream: InputStream?) {
        if (stream == null) return
        Thread({ closeStreamQuietly(stream) }, "tf-profile-import-close").apply { isDaemon = true }.start()
    }

    private fun closeStreamQuietly(stream: InputStream?) {
        if (stream == null) return
        runCatching { stream.close() }
    }

    companion object {
        private const val TAG = "ProfileTransferCoord"
        const val DEFAULT_OWN_PACKAGE = "io.github.evokelektrique.tunnelforge"
        const val PROFILE_MIME_TYPE = "application/vnd.tunnelforge.profile+json"
        const val DEFAULT_MAX_BYTES = 256 * 1024
        const val MAX_BATCH_FILES = 100
        const val DEFAULT_READ_TIMEOUT_MS = 5_000L
        const val DEFAULT_BATCH_MAX_TIMEOUT_MS = 30_000L
        private const val BUFFER_SIZE = 8 * 1024

        fun isTfpFileName(name: String?): Boolean =
            name?.trim()?.lowercase()?.endsWith(".tfp") == true

        fun matchesProfileFile(
            intentMime: String?,
            profileMimeType: String,
            lastPathSegment: String?,
            displayName: String? = null,
        ): Boolean {
            if (intentMime?.trim()?.lowercase() == profileMimeType) return true
            return isTfpFileName(lastPathSegment) || isTfpFileName(displayName)
        }

        fun <T> deduplicateAndCap(items: Iterable<T>, maxFiles: Int = MAX_BATCH_FILES): List<T> {
            if (maxFiles <= 0) return emptyList()
            val seen = LinkedHashSet<T>()
            for (item in items) {
                if (seen.size >= maxFiles) break
                seen.add(item)
            }
            return seen.toList()
        }

        fun readBoundedUtf8Text(input: InputStream, maxBytes: Int = DEFAULT_MAX_BYTES): String {
            require(maxBytes > 0) { "maxBytes must be positive" }
            val buffer = ByteArray(BUFFER_SIZE)
            val out = ByteArrayOutputStream(minOf(maxBytes, BUFFER_SIZE))
            var totalRead = 0
            while (true) {
                val remaining = maxBytes - totalRead
                val toRead = minOf(buffer.size, remaining + 1)
                val count = input.read(buffer, 0, toRead)
                if (count < 0) break
                totalRead += count
                if (totalRead > maxBytes) {
                    throw ProfileImportTooLargeException(maxBytes)
                }
                out.write(buffer, 0, count)
            }
            val decoder =
                Charsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
            return try {
                decoder.decode(ByteBuffer.wrap(out.toByteArray())).toString()
            } catch (e: CharacterCodingException) {
                throw IllegalArgumentException("Profile file is not valid UTF-8", e)
            }
        }

        fun requireSafeUriParts(
            scheme: String?,
            authority: String?,
            host: String? = null,
            userInfo: String? = null,
            path: String? = null,
            encodedPath: String? = null,
            ownPackageName: String = DEFAULT_OWN_PACKAGE,
        ) {
            val normalizedScheme = scheme?.trim()?.lowercase().orEmpty()
            if (normalizedScheme != "content") {
                throw SecurityException("Unsupported URI scheme for profile import")
            }
            if (!userInfo.isNullOrEmpty()) {
                throw SecurityException("Unsupported content URI user info")
            }
            val normalizedAuthority = authority?.trim().orEmpty()
            if (normalizedAuthority.isEmpty()) {
                throw SecurityException("Missing content URI authority")
            }
            if (normalizedAuthority.any { it.isWhitespace() } ||
                normalizedAuthority.contains('/') ||
                normalizedAuthority.contains('\\') ||
                normalizedAuthority.contains('@')
            ) {
                throw SecurityException("Invalid content URI authority")
            }
            val normalizedPackage = ownPackageName.trim().lowercase()
            if (normalizedPackage.isNotEmpty()) {
                val authorityCandidates =
                    listOfNotNull(
                        normalizedAuthority.lowercase(),
                        normalizedAuthority.substringBefore(':').lowercase(),
                        host?.trim()?.lowercase()?.takeIf { it.isNotEmpty() },
                    )
                if (authorityCandidates.any { it == normalizedPackage || it.startsWith("$normalizedPackage.") }) {
                    throw SecurityException("Internal application content URIs are not allowed")
                }
            }
            val rawEncodedPath = encodedPath?.trim().orEmpty()
            if (rawEncodedPath.contains('\u0000') ||
                rawEncodedPath.contains('\\') ||
                rawEncodedPath.lowercase().contains("%2e%2e") ||
                rawEncodedPath.lowercase().contains("%5c")
            ) {
                throw SecurityException("Invalid content URI path")
            }
            val rawPath = path?.trim().orEmpty()
            if (rawPath.isNotEmpty()) {
                if (rawPath.contains('\u0000') || rawPath.contains('\\')) {
                    throw SecurityException("Invalid content URI path")
                }
                if (rawPath.split('/').any { it == ".." || it == "." }) {
                    throw SecurityException("Invalid content URI path traversal")
                }
                val normalized =
                    try {
                        FileSystems.getDefault().getPath(rawPath).normalize()
                    } catch (e: InvalidPathException) {
                        throw SecurityException("Invalid content URI path", e)
                    }
                val normalizedPosix = normalized.toString().replace('\\', '/').lowercase()
                if (normalized.startsWith("/data") ||
                    normalizedPosix == "/data" ||
                    normalizedPosix.startsWith("/data/")
                ) {
                    throw SecurityException("Restricted content URI path")
                }
            }
        }

        private fun transferPayload(type: String, data: String, source: String?): Map<String, String?> =
            mapOf(
                ProfileTransferContract.ARG_TYPE to type,
                ProfileTransferContract.ARG_DATA to data,
                ProfileTransferContract.ARG_SOURCE to source,
            )

        private fun transferBatchPayload(items: List<Map<String, String?>>): Map<String, Any?> =
            mapOf(
                ProfileTransferContract.ARG_TYPE to ProfileTransferContract.TYPE_TFP_BATCH,
                ProfileTransferContract.ARG_ITEMS to items,
            )

        private fun transferError(message: String, source: String?): Map<String, String?> =
            mapOf(
                ProfileTransferContract.ARG_TYPE to ProfileTransferContract.TYPE_ERROR,
                ProfileTransferContract.ARG_MESSAGE to message,
                ProfileTransferContract.ARG_SOURCE to source,
            )
    }
}
