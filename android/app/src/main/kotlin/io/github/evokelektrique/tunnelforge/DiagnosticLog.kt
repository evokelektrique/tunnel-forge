package io.github.evokelektrique.tunnelforge

import android.content.Context
import android.util.Log
import java.io.File
import java.io.FileOutputStream
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

internal object DiagnosticLogFormatter {
    private val timestampFormatter: DateTimeFormatter =
        DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSSZ", Locale.US)

    fun formatTimestamp(timestampMs: Long, zoneId: ZoneId = ZoneId.systemDefault()): String =
        timestampFormatter.format(Instant.ofEpochMilli(timestampMs).atZone(zoneId))

    fun levelLabel(priority: Int): String =
        when {
            priority <= Log.DEBUG -> "DEBUG"
            priority == Log.INFO -> "INFO"
            priority == Log.WARN -> "WARNING"
            else -> "ERROR"
        }

    fun formatEntry(
        priority: Int,
        source: String,
        tag: String,
        sanitizedMessage: String,
        timestampMs: Long,
        zoneId: ZoneId = ZoneId.systemDefault(),
    ): String {
        val ts = formatTimestamp(timestampMs, zoneId)
        val level = levelLabel(priority)
        val normalizedSource =
            when (source.trim().lowercase(Locale.US)) {
                VpnContract.LOG_SOURCE_DART -> VpnContract.LOG_SOURCE_DART
                VpnContract.LOG_SOURCE_NATIVE -> VpnContract.LOG_SOURCE_NATIVE
                else -> VpnContract.LOG_SOURCE_KOTLIN
            }
        val normalizedTag = tag.trim().replace(Regex("""\s+"""), "_")
        val normalizedMessage =
            sanitizedMessage
                .replace("\r\n", "\n")
                .replace('\r', '\n')
                .trimEnd('\n')
                .replace("\n", "\n\t")
        return "$ts $level $normalizedSource/$normalizedTag $normalizedMessage\n"
    }
}

/**
 * Single synchronous writer for rotating diagnostic log files (`tf.log` and `tf.1.log`).
 */
internal class DiagnosticLogStore(
    val logsDir: File,
    private val maxSegmentBytes: Long = DEFAULT_MAX_SEGMENT_BYTES,
    private val clock: () -> Long = System::currentTimeMillis,
    private val zoneId: ZoneId = ZoneId.systemDefault(),
) {
    private val ioLock = Any()
    private val writeQueue = LinkedBlockingQueue<() -> Unit>(DEFAULT_WRITE_QUEUE_CAPACITY)
    private val writerLock = Any()

    @Volatile
    private var writerStarted = false
    private var outputStream: FileOutputStream? = null
    private var currentSize: Long = 0L

    private val primaryFile: File
        get() = File(logsDir, PRIMARY_FILE_NAME)

    private val backupFile: File
        get() = File(logsDir, BACKUP_FILE_NAME)

    private fun ensureWriterThread() {
        if (writerStarted) return
        synchronized(writerLock) {
            if (writerStarted) return
            writerStarted = true
            Thread(
                {
                    while (true) {
                        val task =
                            try {
                                writeQueue.take()
                            } catch (_: InterruptedException) {
                                break
                            }
                        try {
                            task()
                        } catch (t: Throwable) {
                            runCatching { Log.w(TAG, "DiagnosticLog worker task failed: ${t.javaClass.simpleName}") }
                        }
                    }
                },
                "tf-diagnostic-log-writer",
            ).apply { isDaemon = true }.start()
        }
    }

    private fun drainWriter(timeoutMs: Long = DEFAULT_FLUSH_TIMEOUT_MS) {
        if (!writerStarted) return
        val latch = CountDownLatch(1)
        try {
            writeQueue.put { latch.countDown() }
            latch.await(timeoutMs, TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }

    fun write(
        priority: Int,
        source: String,
        tag: String,
        message: String,
        timestampMs: Long = clock(),
        alreadySanitized: Boolean = false,
    ) {
        ensureWriterThread()
        writeQueue.offer {
            writeInternal(priority, source, tag, message, timestampMs, alreadySanitized)
        }
    }

    fun flush(timeoutMs: Long = DEFAULT_FLUSH_TIMEOUT_MS) {
        drainWriter(timeoutMs)
    }

    private fun writeInternal(
        priority: Int,
        source: String,
        tag: String,
        message: String,
        timestampMs: Long,
        alreadySanitized: Boolean,
    ) {
        synchronized(ioLock) {
            val sanitized = if (alreadySanitized) message else sanitizeLogMessage(message)
            val line =
                DiagnosticLogFormatter.formatEntry(
                    priority = priority,
                    source = source,
                    tag = tag,
                    sanitizedMessage = sanitized,
                    timestampMs = timestampMs,
                    zoneId = zoneId,
                )
            val bytes = line.toByteArray(StandardCharsets.UTF_8)
            try {
                logsDir.mkdirs()
                ensureOpen()
                if (currentSize > 0L && currentSize + bytes.size > maxSegmentBytes) {
                    rotate()
                }
                outputStream?.write(bytes)
                currentSize += bytes.size
            } catch (e: Exception) {
                closeStreamQuietly()
                runCatching { Log.w(TAG, "DiagnosticLog write failed: ${e.javaClass.simpleName}") }
            }
        }
    }

    fun readTail(maxLines: Int): String {
        if (maxLines <= 0) return ""
        drainWriter()
        return synchronized(ioLock) {
            try {
                val ring = ArrayDeque<String>(maxLines.coerceAtMost(1024))
                for (file in listOf(backupFile, primaryFile)) {
                    if (!file.isFile) continue
                    file.bufferedReader(StandardCharsets.UTF_8).useLines { lines ->
                        for (line in lines) {
                            if (ring.size == maxLines) {
                                ring.removeFirst()
                            }
                            ring.addLast(line)
                        }
                    }
                }
                ring.joinToString("\n")
            } catch (e: Exception) {
                runCatching { Log.w(TAG, "DiagnosticLog readTail failed: ${e.javaClass.simpleName}") }
                ""
            }
        }
    }

    fun exportTo(
        cacheDir: File,
        headerTag: String? = null,
        headerMessage: String? = null,
    ): File? {
        drainWriter()
        return synchronized(ioLock) {
            exportToLocked(cacheDir, headerTag = headerTag, headerMessage = headerMessage)
        }
    }

    private fun exportToLocked(
        cacheDir: File,
        headerTag: String? = null,
        headerMessage: String? = null,
    ): File? {
        return try {
            val segments = listOf(backupFile, primaryFile).filter { it.isFile && it.length() > 0L }
            if (segments.isEmpty()) return null
            cacheDir.mkdirs()
            cacheDir
                .listFiles { file ->
                    file.isFile &&
                        file.name.startsWith(EXPORT_FILE_PREFIX) &&
                        file.name.endsWith(EXPORT_FILE_SUFFIX)
                }?.forEach { runCatching { it.delete() } }
            val now = clock()
            val outFile = File(cacheDir, "${EXPORT_FILE_PREFIX}${now}${EXPORT_FILE_SUFFIX}")
            FileOutputStream(outFile, false).use { out ->
                val header = headerMessage?.takeIf { it.isNotBlank() }
                if (header != null) {
                    val headerLine =
                        DiagnosticLogFormatter.formatEntry(
                            priority = Log.INFO,
                            source = VpnContract.LOG_SOURCE_KOTLIN,
                            tag = headerTag?.takeIf { it.isNotBlank() } ?: TAG,
                            sanitizedMessage = sanitizeLogMessage(header),
                            timestampMs = now,
                            zoneId = zoneId,
                        )
                    out.write(headerLine.toByteArray(StandardCharsets.UTF_8))
                }
                for (segment in segments) {
                    segment.inputStream().use { input -> input.copyTo(out) }
                }
            }
            outFile
        } catch (e: Exception) {
            runCatching { Log.w(TAG, "DiagnosticLog exportTo failed: ${e.javaClass.simpleName}") }
            null
        }
    }

    fun latestTombstone(): File? =
        synchronized(ioLock) {
            try {
                logsDir
                    .listFiles { file ->
                        file.isFile &&
                            file.name.startsWith(TOMBSTONE_PREFIX) &&
                            file.name.endsWith(TOMBSTONE_SUFFIX)
                    }?.maxByOrNull { it.lastModified() }
            } catch (_: Exception) {
                null
            }
        }

    fun exportPaths(
        cacheDir: File,
        includeTombstone: Boolean,
        headerTag: String? = null,
        headerMessage: String? = null,
    ): List<String> {
        drainWriter()
        return synchronized(ioLock) {
            val paths = mutableListOf<String>()
            exportToLocked(cacheDir, headerTag = headerTag, headerMessage = headerMessage)?.let { paths.add(it.absolutePath) }
            if (includeTombstone) {
                val tombstone = latestTombstone()
                if (tombstone != null) {
                    try {
                        cacheDir.mkdirs()
                        val target = File(cacheDir, tombstone.name)
                        tombstone.inputStream().use { input ->
                            FileOutputStream(target, false).use { out -> input.copyTo(out) }
                        }
                        paths.add(target.absolutePath)
                    } catch (e: Exception) {
                        runCatching { Log.w(TAG, "Tombstone copy failed: ${e.javaClass.simpleName}") }
                    }
                }
            }
            paths
        }
    }

    fun clear() {
        drainWriter()
        synchronized(ioLock) {
            try {
                closeStreamQuietly()
                if (backupFile.exists()) {
                    backupFile.delete()
                }
                if (primaryFile.exists()) {
                    FileOutputStream(primaryFile, false).use { }
                }
                currentSize = 0L
            } catch (e: Exception) {
                runCatching { Log.w(TAG, "DiagnosticLog clear failed: ${e.javaClass.simpleName}") }
            }
        }
    }

    fun close() {
        drainWriter()
        synchronized(ioLock) {
            closeStreamQuietly()
        }
    }

    private fun ensureOpen() {
        if (outputStream != null) return
        val file = primaryFile
        currentSize = if (file.exists()) file.length() else 0L
        outputStream = FileOutputStream(file, true)
    }

    private fun rotate() {
        closeStreamQuietly()
        if (backupFile.exists()) {
            backupFile.delete()
        }
        if (primaryFile.exists() && !primaryFile.renameTo(backupFile)) {
            primaryFile.inputStream().use { input ->
                FileOutputStream(backupFile, false).use { out -> input.copyTo(out) }
            }
            primaryFile.delete()
        }
        currentSize = 0L
        outputStream = FileOutputStream(primaryFile, true)
    }

    private fun closeStreamQuietly() {
        try {
            outputStream?.close()
        } catch (_: Exception) {
        } finally {
            outputStream = null
        }
    }

    companion object {
        const val DEFAULT_MAX_SEGMENT_BYTES = 1_048_576L
        const val DEFAULT_WRITE_QUEUE_CAPACITY = 512
        const val DEFAULT_FLUSH_TIMEOUT_MS = 2_000L
        const val PRIMARY_FILE_NAME = "tf.log"
        const val BACKUP_FILE_NAME = "tf.1.log"
        const val EXPORT_FILE_PREFIX = "tunnel_forge_logs_"
        const val EXPORT_FILE_SUFFIX = ".txt"
        const val TOMBSTONE_PREFIX = "tombstone_"
        const val TOMBSTONE_SUFFIX = ".pb"
        private const val TAG = "DiagnosticLog"
    }
}

object DiagnosticLog {
    @Volatile
    private var store: DiagnosticLogStore? = null

    fun init(context: Context) {
        if (store != null) return
        synchronized(this) {
            if (store == null) {
                val logsDir = File(context.filesDir, "logs")
                logsDir.mkdirs()
                store = DiagnosticLogStore(logsDir)
            }
        }
    }

    fun logsDir(): File? = store?.logsDir

    fun write(
        priority: Int,
        source: String,
        tag: String,
        message: String,
        timestampMs: Long = System.currentTimeMillis(),
        alreadySanitized: Boolean = false,
    ) {
        val current = store
        if (current == null) {
            val sanitized = if (alreadySanitized) message else sanitizeLogMessage(message)
            runCatching { Log.println(priority, tag, sanitized) }
            return
        }
        current.write(priority, source, tag, message, timestampMs, alreadySanitized)
    }

    fun flush() {
        store?.flush()
    }

    fun readTail(maxLines: Int): String = store?.readTail(maxLines) ?: ""

    fun exportTo(
        cacheDir: File,
        headerTag: String? = null,
        headerMessage: String? = null,
    ): File? = store?.exportTo(cacheDir, headerTag = headerTag, headerMessage = headerMessage)

    fun exportPaths(
        cacheDir: File,
        includeTombstone: Boolean,
        headerTag: String? = null,
        headerMessage: String? = null,
    ): List<String> =
        store?.exportPaths(
            cacheDir,
            includeTombstone,
            headerTag = headerTag,
            headerMessage = headerMessage,
        ) ?: emptyList()

    fun hasTombstone(): Boolean = store?.latestTombstone() != null

    fun clear() {
        store?.clear()
    }
}
