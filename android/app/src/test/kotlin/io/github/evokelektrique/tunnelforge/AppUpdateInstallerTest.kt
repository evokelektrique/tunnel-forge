package io.github.evokelektrique.tunnelforge

import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.security.MessageDigest

class AppUpdateInstallerTest {
    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun `allows only expected GitHub HTTPS release hosts`() {
        assertTrue(
            AppUpdateInstaller.isAllowedDownloadUrl(
                "https://github.com/evokelektrique/tunnel-forge/releases/download/v1.0.0/app.apk",
            ),
        )
        assertTrue(
            AppUpdateInstaller.isAllowedDownloadUrl(
                "https://objects.githubusercontent.com/github-production-release-asset/123/app.apk",
            ),
        )
        assertTrue(
            AppUpdateInstaller.isAllowedDownloadUrl(
                "https://release-assets.githubusercontent.com/github-production-release-asset/123/app.apk",
            ),
        )
        assertFalse(
            AppUpdateInstaller.isAllowedDownloadUrl(
                "http://github.com/evokelektrique/tunnel-forge/releases/download/v1.0.0/app.apk",
            ),
        )
        assertFalse(
            AppUpdateInstaller.isAllowedDownloadUrl(
                "https://evil.example.com/app.apk",
            ),
        )
        assertFalse(
            AppUpdateInstaller.isAllowedDownloadUrl(
                "https://user:pass@github.com/evokelektrique/tunnel-forge/releases/download/v1.0.0/app.apk",
            ),
        )
        assertTrue(
            AppUpdateInstaller.isAllowedDownloadUrl(
                "https://github.com:443/evokelektrique/tunnel-forge/releases/download/v1.0.0/app.apk",
            ),
        )
        assertFalse(
            AppUpdateInstaller.isAllowedDownloadUrl(
                "https://github.com:8443/evokelektrique/tunnel-forge/releases/download/v1.0.0/app.apk",
            ),
        )
    }

    @Test
    fun `rejects path traversal and non-apk file names`() {
        val updatesDir = tempFolder.newFolder("updates")
        assertNotNull(AppUpdateInstaller.resolveSafeUpdateFile(updatesDir, "tunnel-forge-v1.0.0.apk"))
        assertNull(AppUpdateInstaller.resolveSafeUpdateFile(updatesDir, "../escape.apk"))
        assertNull(AppUpdateInstaller.resolveSafeUpdateFile(updatesDir, "sub/app.apk"))
        assertNull(AppUpdateInstaller.resolveSafeUpdateFile(updatesDir, "app.zip"))
        assertNull(AppUpdateInstaller.resolveSafeUpdateFile(updatesDir, ""))
    }

    @Test
    fun `verifies SHA-256 digests accurately`() {
        val file: File = tempFolder.newFile("sample.apk")
        val content = "tunnel-forge-apk-bytes".toByteArray()
        file.writeBytes(content)

        val expectedHex =
            MessageDigest.getInstance("SHA-256")
                .digest(content)
                .joinToString("") { "%02x".format(it) }

        assertTrue(AppUpdateInstaller.verifyFileSha256(file, expectedHex))
        assertTrue(AppUpdateInstaller.verifyFileSha256(file, expectedHex.uppercase()))
        assertFalse(AppUpdateInstaller.verifyFileSha256(file, "0".repeat(64)))
        assertFalse(AppUpdateInstaller.verifyFileSha256(file, "not-hex"))
    }

    @Test
    fun `treats pending install timestamp as fresh only within window`() {
        val now = 1_000_000L
        assertTrue(AppUpdateInstaller.isPendingInstallFresh(now - 5_000L, now))
        assertTrue(AppUpdateInstaller.isPendingInstallFresh(now, now))
        assertFalse(AppUpdateInstaller.isPendingInstallFresh(0L, now))
        assertFalse(AppUpdateInstaller.isPendingInstallFresh(now - 11L * 60L * 1000L, now))
        assertFalse(AppUpdateInstaller.isPendingInstallFresh(now + 1_000L, now))
    }

    @Test
    fun `resolves confirm intent target from component, package manager, or explicit package`() {
        val fromIntentComponent =
            AppUpdateInstaller.resolveConfirmIntentTarget(
                intentComponent = "com.android.packageinstaller" to "com.android.packageinstaller.InstallStaging",
                resolvedComponent = "other.pkg" to "other.Cls",
                intentPackage = "fallback.pkg",
            )
        assertNotNull(fromIntentComponent)
        assertTrue(fromIntentComponent?.packageName == "com.android.packageinstaller")
        assertTrue(fromIntentComponent?.className == "com.android.packageinstaller.InstallStaging")

        val fromResolvedComponent =
            AppUpdateInstaller.resolveConfirmIntentTarget(
                intentComponent = null,
                resolvedComponent = "com.google.android.packageinstaller" to "com.android.packageinstaller.InstallStart",
                intentPackage = "com.google.android.packageinstaller",
            )
        assertNotNull(fromResolvedComponent)
        assertTrue(fromResolvedComponent?.packageName == "com.google.android.packageinstaller")
        assertTrue(fromResolvedComponent?.className == "com.android.packageinstaller.InstallStart")

        val fromExplicitPackage =
            AppUpdateInstaller.resolveConfirmIntentTarget(
                intentComponent = null,
                resolvedComponent = null,
                intentPackage = "com.google.android.packageinstaller",
            )
        assertNotNull(fromExplicitPackage)
        assertTrue(fromExplicitPackage?.packageName == "com.google.android.packageinstaller")
        assertNull(fromExplicitPackage?.className)

        assertNull(
            AppUpdateInstaller.resolveConfirmIntentTarget(
                intentComponent = null,
                resolvedComponent = null,
                intentPackage = "   ",
            ),
        )
    }
}
