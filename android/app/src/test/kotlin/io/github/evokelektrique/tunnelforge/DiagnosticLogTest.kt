package io.github.evokelektrique.tunnelforge

import android.app.ApplicationExitInfo
import android.util.Log
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.time.ZoneOffset

class DiagnosticLogTest {
    @Test
    fun appendFormatsHeaderAndTabIndentsContinuationLines() {
        val dir = Files.createTempDirectory("diag_log_format").toFile()
        try {
            val store =
                DiagnosticLogStore(
                    logsDir = dir,
                    maxSegmentBytes = 4096,
                    clock = { 1_700_000_000_123L },
                    zoneId = ZoneOffset.UTC,
                )
            store.write(
                priority = Log.INFO,
                source = "kotlin",
                tag = "TunnelVpnService",
                message = "line one\nline two\nline three",
            )
            store.close()

            val primary = File(dir, DiagnosticLogStore.PRIMARY_FILE_NAME)
            val content = primary.readText()
            assertEquals(
                "2023-11-14T22:13:20.123+0000 INFO kotlin/TunnelVpnService line one\n\tline two\n\tline three\n",
                content,
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun writeRedactsSecretsBeforeReachingDisk() {
        val dir = Files.createTempDirectory("diag_log_redact").toFile()
        try {
            val store = DiagnosticLogStore(logsDir = dir, zoneId = ZoneOffset.UTC)
            store.write(
                priority = Log.WARN,
                source = "dart",
                tag = "Auth",
                message = "failed password=supersecret server=vpn.example.com",
            )
            store.close()

            val content = File(dir, DiagnosticLogStore.PRIMARY_FILE_NAME).readText()
            assertFalse(content.contains("supersecret"))
            assertFalse(content.contains("vpn.example.com"))
            assertTrue(content.contains("password=[REDACTED]"))
            assertTrue(content.contains("server=[REDACTED_HOST]"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun rotatesAtSegmentLimitAndReadTailSpansSegments() {
        val dir = Files.createTempDirectory("diag_log_rotate").toFile()
        try {
            var now = 1_700_000_000_000L
            val store =
                DiagnosticLogStore(
                    logsDir = dir,
                    maxSegmentBytes = 120,
                    clock = { now++ },
                    zoneId = ZoneOffset.UTC,
                )
            for (i in 1..6) {
                store.write(
                    priority = Log.INFO,
                    source = "kotlin",
                    tag = "Test",
                    message = "entry-$i",
                )
            }
            store.close()

            val backup = File(dir, DiagnosticLogStore.BACKUP_FILE_NAME)
            val primary = File(dir, DiagnosticLogStore.PRIMARY_FILE_NAME)
            assertTrue(backup.isFile)
            assertTrue(primary.isFile)

            val tailAll = store.readTail(100)
            assertTrue(tailAll.contains("entry-6"))
            assertTrue(tailAll.contains("entry-4"))

            val tailTwo = store.readTail(2)
            assertEquals(2, tailTwo.lines().size)
            assertTrue(tailTwo.contains("entry-5"))
            assertTrue(tailTwo.contains("entry-6"))

            val cacheDir = Files.createTempDirectory("diag_export").toFile()
            try {
                val exported = store.exportTo(cacheDir)
                assertNotNull(exported)
                val exportedText = exported!!.readText()
                assertTrue(exportedText.contains("entry-4"))
                assertTrue(exportedText.contains("entry-6"))
            } finally {
                cacheDir.deleteRecursively()
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun exitReasonPriorityClassifiesRoutineExitsAsInfoAndFailuresAsWarn() {
        assertEquals(Log.INFO, ExitReasonFormatter.priorityForReason(ApplicationExitInfo.REASON_USER_REQUESTED))
        assertEquals(Log.INFO, ExitReasonFormatter.priorityForReason(ApplicationExitInfo.REASON_USER_STOPPED))
        assertEquals(Log.INFO, ExitReasonFormatter.priorityForReason(ApplicationExitInfo.REASON_EXIT_SELF))
        assertEquals(Log.INFO, ExitReasonFormatter.priorityForReason(ApplicationExitInfo.REASON_PACKAGE_UPDATED))
        assertEquals(Log.INFO, ExitReasonFormatter.priorityForReason(ApplicationExitInfo.REASON_FREEZER))
        assertEquals(Log.INFO, ExitReasonFormatter.priorityForReason(ApplicationExitInfo.REASON_OTHER))

        assertEquals(Log.WARN, ExitReasonFormatter.priorityForReason(ApplicationExitInfo.REASON_CRASH))
        assertEquals(Log.WARN, ExitReasonFormatter.priorityForReason(ApplicationExitInfo.REASON_CRASH_NATIVE))
        assertEquals(Log.WARN, ExitReasonFormatter.priorityForReason(ApplicationExitInfo.REASON_ANR))
        assertEquals(Log.WARN, ExitReasonFormatter.priorityForReason(ApplicationExitInfo.REASON_LOW_MEMORY))
        assertEquals(Log.WARN, ExitReasonFormatter.priorityForReason(ApplicationExitInfo.REASON_SIGNALED))
    }

    @Test
    fun exportToPrependsSanitizedHeaderBeforeLogSegments() {
        val dir = Files.createTempDirectory("diag_log_export_header").toFile()
        val cacheDir = Files.createTempDirectory("diag_export_header_out").toFile()
        try {
            val store =
                DiagnosticLogStore(
                    logsDir = dir,
                    clock = { 1_700_000_000_123L },
                    zoneId = ZoneOffset.UTC,
                )
            store.write(
                priority = Log.INFO,
                source = "kotlin",
                tag = "Test",
                message = "body-entry",
            )
            store.close()

            val exported =
                store.exportTo(
                    cacheDir = cacheDir,
                    headerTag = RuntimeEnvironmentInfo.TAG,
                    headerMessage = "runtime info mode=export appVersion=1.0.0 token=secretvalue",
                )
            assertNotNull(exported)
            val lines = exported!!.readText().trimEnd('\n').lines()
            assertEquals(2, lines.size)
            assertEquals(
                "2023-11-14T22:13:20.123+0000 INFO kotlin/RuntimeEnvironment runtime info mode=export appVersion=1.0.0 token=[REDACTED]",
                lines[0],
            )
            assertTrue(lines[1].endsWith("INFO kotlin/Test body-entry"))
        } finally {
            dir.deleteRecursively()
            cacheDir.deleteRecursively()
        }
    }

    @Test
    fun exportToReturnsNullWhenEmptyEvenWithHeader() {
        val dir = Files.createTempDirectory("diag_log_export_empty").toFile()
        val cacheDir = Files.createTempDirectory("diag_export_empty_out").toFile()
        try {
            val store = DiagnosticLogStore(logsDir = dir, zoneId = ZoneOffset.UTC)
            val exported =
                store.exportTo(
                    cacheDir = cacheDir,
                    headerTag = RuntimeEnvironmentInfo.TAG,
                    headerMessage = "runtime info mode=export appVersion=1.0.0",
                )
            assertNull(exported)
        } finally {
            dir.deleteRecursively()
            cacheDir.deleteRecursively()
        }
    }

    @Test
    fun exportToPrunesOlderExportsAndRespectsAlreadySanitizedFlag() {
        val dir = Files.createTempDirectory("diag_log_prune").toFile()
        val cacheDir = Files.createTempDirectory("diag_prune_out").toFile()
        try {
            val stale = File(cacheDir, "tunnel_forge_logs_100.txt").apply { writeText("old") }
            val store =
                DiagnosticLogStore(
                    logsDir = dir,
                    clock = { 200L },
                    zoneId = ZoneOffset.UTC,
                )
            store.write(
                priority = Log.INFO,
                source = "kotlin",
                tag = "Test",
                message = "server=[REDACTED_HOST]",
                alreadySanitized = true,
            )
            val exported = store.exportTo(cacheDir)
            assertNotNull(exported)
            assertFalse(stale.exists())
            assertTrue(exported!!.readText().contains("server=[REDACTED_HOST]"))
        } finally {
            dir.deleteRecursively()
            cacheDir.deleteRecursively()
        }
    }
}
