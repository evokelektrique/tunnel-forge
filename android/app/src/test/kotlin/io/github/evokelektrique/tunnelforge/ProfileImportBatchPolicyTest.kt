package io.github.evokelektrique.tunnelforge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ProfileImportBatchPolicyTest {
    @Test
    fun matchesProfileMimeAndTfpExtensionsCaseInsensitively() {
        val mime = "application/vnd.tunnelforge.profile+json"
        assertTrue(
            ProfileImportBatchPolicy.matchesProfileFile(
                intentMime = mime,
                profileMimeType = mime,
                lastPathSegment = "document/42",
                displayName = null,
            ),
        )
        assertTrue(
            ProfileImportBatchPolicy.matchesProfileFile(
                intentMime = "application/octet-stream",
                profileMimeType = mime,
                lastPathSegment = "/storage/emulated/0/Download/Office.TFP",
            ),
        )
        assertTrue(
            ProfileImportBatchPolicy.matchesProfileFile(
                intentMime = "application/octet-stream",
                profileMimeType = mime,
                lastPathSegment = "document/99",
                displayName = "branch.tfp",
            ),
        )
        assertFalse(
            ProfileImportBatchPolicy.matchesProfileFile(
                intentMime = "application/octet-stream",
                profileMimeType = mime,
                lastPathSegment = "document/99",
                displayName = "archive.zip",
            ),
        )
    }

    @Test
    fun deduplicatesPreservingOrderAndCapsBatchSize() {
        val result =
            ProfileImportBatchPolicy.deduplicateAndCap(
                listOf("a", "b", "a", "c", "d", "b"),
                maxFiles = 3,
            )
        assertEquals(listOf("a", "b", "c"), result)
    }
}
