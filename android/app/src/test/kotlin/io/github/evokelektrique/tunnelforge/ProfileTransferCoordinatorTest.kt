package io.github.evokelektrique.tunnelforge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.nio.charset.CharacterCodingException
import java.util.concurrent.Executor
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicLong

class ProfileTransferCoordinatorTest {
    private class FakeStreamPort(
        private val streams: Map<String, () -> InputStream?> = emptyMap(),
        private val displayNames: Map<String, String?> = emptyMap(),
    ) : ProfileTransferStreamPort {
        override fun queryDisplayName(candidate: ProfileImportCandidate): String? =
            displayNames[candidate.uriString]

        override fun openInputStream(candidate: ProfileImportCandidate): InputStream? =
            streams[candidate.uriString]?.invoke()
    }

    private class FakeScheduler : ProfileTransferScheduler {
        val scheduledTimeouts = mutableListOf<Pair<Long, Runnable>>()
        val cancelledTimeouts = mutableListOf<Runnable>()
        val mainTasks = mutableListOf<Runnable>()
        var autoRunMain: Boolean = true

        override fun scheduleTimeout(delayMs: Long, task: Runnable): () -> Unit {
            scheduledTimeouts.add(delayMs to task)
            return { cancelledTimeouts.add(task) }
        }

        override fun postToMain(task: Runnable) {
            if (autoRunMain) {
                task.run()
            } else {
                mainTasks.add(task)
            }
        }
    }

    private fun safeCandidate(
        uriString: String = "content://com.example.provider/documents/office.tfp",
        lastPathSegment: String? = "office.tfp",
        path: String? = "/documents/office.tfp",
        encodedPath: String? = path,
        authority: String? = "com.example.provider",
        scheme: String? = "content",
    ): ProfileImportCandidate =
        ProfileImportCandidate(
            uriString = uriString,
            scheme = scheme,
            authority = authority,
            host = authority,
            userInfo = null,
            path = path,
            encodedPath = encodedPath,
            lastPathSegment = lastPathSegment,
        )

    // --- URI security validation ---

    @Test
    fun acceptsSafeContentUris() {
        ProfileTransferCoordinator.requireSafeUriParts(
            scheme = "content",
            authority = "com.example.provider",
        )
        ProfileTransferCoordinator.requireSafeUriParts(
            scheme = "content",
            authority = "com.example.provider",
            path = "/documents/profile.tfp",
            encodedPath = "/documents/profile.tfp",
        )
    }

    @Test
    fun rejectsUnsafeSchemesAuthoritiesAndPaths() {
        val badCases: List<() -> Unit> = listOf(
            { ProfileTransferCoordinator.requireSafeUriParts(scheme = "file", authority = "") },
            { ProfileTransferCoordinator.requireSafeUriParts(scheme = "https", authority = "example.com") },
            { ProfileTransferCoordinator.requireSafeUriParts(scheme = null, authority = null) },
            { ProfileTransferCoordinator.requireSafeUriParts(scheme = "content", authority = "") },
            {
                ProfileTransferCoordinator.requireSafeUriParts(
                    scheme = "content",
                    authority = ProfileTransferCoordinator.DEFAULT_OWN_PACKAGE,
                )
            },
            {
                ProfileTransferCoordinator.requireSafeUriParts(
                    scheme = "content",
                    authority = "${ProfileTransferCoordinator.DEFAULT_OWN_PACKAGE}.flutter.share_provider",
                    path = "/cache/profile.tfp",
                    encodedPath = "/cache/profile.tfp",
                )
            },
            {
                ProfileTransferCoordinator.requireSafeUriParts(
                    scheme = "content",
                    authority = "com.custom.app.fileprovider",
                    ownPackageName = "com.custom.app",
                )
            },
            {
                ProfileTransferCoordinator.requireSafeUriParts(
                    scheme = "content",
                    authority = "attacker@com.example.provider",
                    userInfo = "attacker",
                )
            },
            {
                ProfileTransferCoordinator.requireSafeUriParts(
                    scheme = "content",
                    authority = "com.example.provider",
                    path = "/documents/../secret.tfp",
                    encodedPath = "/documents/../secret.tfp",
                )
            },
            {
                ProfileTransferCoordinator.requireSafeUriParts(
                    scheme = "content",
                    authority = "com.example.provider",
                    path = "/documents/profile.tfp",
                    encodedPath = "/documents/%2e%2e/secret.tfp",
                )
            },
            {
                ProfileTransferCoordinator.requireSafeUriParts(
                    scheme = "content",
                    authority = "com.example.provider",
                    path = "/documents/..\\secret.tfp",
                    encodedPath = "/documents/..%5Csecret.tfp",
                )
            },
            {
                ProfileTransferCoordinator.requireSafeUriParts(
                    scheme = "content",
                    authority = "com.example.provider",
                    path = "/documents/profile.tfp\u0000.txt",
                    encodedPath = "/documents/profile.tfp%00.txt",
                )
            },
            {
                ProfileTransferCoordinator.requireSafeUriParts(
                    scheme = "content",
                    authority = "com.example.provider",
                    path = "/data/user/0/io.github.evokelektrique.tunnelforge/files/db",
                    encodedPath = "/data/user/0/io.github.evokelektrique.tunnelforge/files/db",
                )
            },
            {
                ProfileTransferCoordinator.requireSafeUriParts(
                    scheme = "content",
                    authority = "com.example.provider",
                    path = "/data",
                    encodedPath = "/data",
                )
            },
        )
        for ((index, block) in badCases.withIndex()) {
            assertThrows("Expected SecurityException for case #$index", SecurityException::class.java) {
                block()
            }
        }
    }

    // --- Bounded UTF-8 reading ---

    @Test
    fun readsValidUtf8EmptyAndExactBoundary() {
        val json = """{"name":"Test Профиль 🔐","servers":[]}"""
        assertEquals(
            json,
            ProfileTransferCoordinator.readBoundedUtf8Text(ByteArrayInputStream(json.toByteArray(Charsets.UTF_8))),
        )
        assertEquals(
            "",
            ProfileTransferCoordinator.readBoundedUtf8Text(ByteArrayInputStream(ByteArray(0))),
        )
        val exact = "a".repeat(64)
        assertEquals(
            exact,
            ProfileTransferCoordinator.readBoundedUtf8Text(
                ByteArrayInputStream(exact.toByteArray(Charsets.UTF_8)),
                maxBytes = 64,
            ),
        )
    }

    @Test
    fun abortsOversizeEndlessAndInvalidUtf8Streams() {
        assertThrows(ProfileImportTooLargeException::class.java) {
            ProfileTransferCoordinator.readBoundedUtf8Text(
                ByteArrayInputStream("a".repeat(65).toByteArray(Charsets.UTF_8)),
                maxBytes = 64,
            )
        }

        val totalRead = AtomicLong(0L)
        val endlessStream = object : InputStream() {
            override fun read(): Int {
                totalRead.incrementAndGet()
                return 'x'.code
            }

            override fun read(b: ByteArray, off: Int, len: Int): Int {
                b.fill('x'.code.toByte(), off, off + len)
                totalRead.addAndGet(len.toLong())
                return len
            }
        }
        val maxBytes = 1024
        assertThrows(ProfileImportTooLargeException::class.java) {
            ProfileTransferCoordinator.readBoundedUtf8Text(endlessStream, maxBytes = maxBytes)
        }
        assertEquals(maxBytes + 1L, totalRead.get())

        val invalidUtf8 = byteArrayOf(0xFF.toByte(), 0xFE.toByte(), 0x80.toByte())
        val error =
            assertThrows(IllegalArgumentException::class.java) {
                ProfileTransferCoordinator.readBoundedUtf8Text(ByteArrayInputStream(invalidUtf8), maxBytes = 64)
            }
        assertTrue(error.cause is CharacterCodingException)
    }

    // --- Matching & deduplication ---

    @Test
    fun matchesProfileMimeAndTfpExtensionsCaseInsensitivelyAndCapsBatch() {
        val mime = ProfileTransferCoordinator.PROFILE_MIME_TYPE
        assertTrue(
            ProfileTransferCoordinator.matchesProfileFile(
                intentMime = mime,
                profileMimeType = mime,
                lastPathSegment = "document/42",
                displayName = null,
            ),
        )
        assertTrue(
            ProfileTransferCoordinator.matchesProfileFile(
                intentMime = "application/octet-stream",
                profileMimeType = mime,
                lastPathSegment = "/storage/emulated/0/Download/Office.TFP",
            ),
        )
        assertTrue(
            ProfileTransferCoordinator.matchesProfileFile(
                intentMime = "application/octet-stream",
                profileMimeType = mime,
                lastPathSegment = "document/99",
                displayName = "branch.tfp",
            ),
        )
        assertFalse(
            ProfileTransferCoordinator.matchesProfileFile(
                intentMime = "application/octet-stream",
                profileMimeType = mime,
                lastPathSegment = "document/99",
                displayName = "archive.zip",
            ),
        )
        assertEquals(
            listOf("a", "b", "c"),
            ProfileTransferCoordinator.deduplicateAndCap(listOf("a", "b", "a", "c", "d", "b"), maxFiles = 3),
        )
    }

    // --- End-to-end coordinator pipeline ---

    @Test
    fun queuesTransfersUntilConsumerReadyThenDeliversLive() {
        val delivered = mutableListOf<Map<String, Any?>>()
        val candidate = safeCandidate()
        val coordinator =
            ProfileTransferCoordinator(
                ownPackageName = ProfileTransferCoordinator.DEFAULT_OWN_PACKAGE,
                streamPort = FakeStreamPort(
                    streams = mapOf(candidate.uriString to { ByteArrayInputStream("""{"v":1}""".toByteArray()) }),
                ),
                executor = Executor { it.run() },
                scheduler = FakeScheduler(),
                onDeliver = { delivered.add(it) },
            )

        coordinator.enqueueBatch(listOf(candidate), intentMime = null, singleFileMode = true)
        assertTrue(delivered.isEmpty())

        val queued = coordinator.consumePendingTransfers()
        assertEquals(1, queued.size)
        assertEquals(ProfileTransferContract.TYPE_TFP_JSON, queued[0][ProfileTransferContract.ARG_TYPE])
        assertEquals("""{"v":1}""", queued[0][ProfileTransferContract.ARG_DATA])

        // Subsequent transfers deliver directly once consumer is ready.
        coordinator.enqueueBatch(listOf(candidate), intentMime = null, singleFileMode = true)
        assertEquals(1, delivered.size)
        assertEquals(ProfileTransferContract.TYPE_TFP_JSON, delivered[0][ProfileTransferContract.ARG_TYPE])
    }

    @Test
    fun batchSkipsNonProfileFilesDeduplicatesAndReportsOversizeErrors() {
        val delivered = mutableListOf<Map<String, Any?>>()
        val c1 = safeCandidate(uriString = "content://com.example.provider/1", lastPathSegment = "1")
        val c2 = safeCandidate(uriString = "content://com.example.provider/2", lastPathSegment = "2")
        val c3 = safeCandidate(uriString = "content://com.example.provider/3", lastPathSegment = "3")
        val coordinator =
            ProfileTransferCoordinator(
                ownPackageName = ProfileTransferCoordinator.DEFAULT_OWN_PACKAGE,
                streamPort = FakeStreamPort(
                    displayNames = mapOf(
                        c1.uriString to "one.tfp",
                        c2.uriString to "notes.txt",
                        c3.uriString to "big.tfp",
                    ),
                    streams = mapOf(
                        c1.uriString to { ByteArrayInputStream("""{"n":"one"}""".toByteArray()) },
                        c3.uriString to { ByteArrayInputStream("x".repeat(100).toByteArray()) },
                    ),
                ),
                executor = Executor { it.run() },
                scheduler = FakeScheduler(),
                onDeliver = { delivered.add(it) },
                maxBytes = 32,
            )
        coordinator.consumePendingTransfers()

        coordinator.enqueueBatch(listOf(c1, c1, c2, c3), intentMime = "application/octet-stream", singleFileMode = false)

        assertEquals(1, delivered.size)
        val batch = delivered.single()
        assertEquals(ProfileTransferContract.TYPE_TFP_BATCH, batch[ProfileTransferContract.ARG_TYPE])
        @Suppress("UNCHECKED_CAST")
        val items = batch[ProfileTransferContract.ARG_ITEMS] as List<Map<String, String?>>
        assertEquals(2, items.size)
        assertEquals(ProfileTransferContract.TYPE_TFP_JSON, items[0][ProfileTransferContract.ARG_TYPE])
        assertEquals("one.tfp", items[0][ProfileTransferContract.ARG_SOURCE])
        assertEquals(ProfileTransferContract.TYPE_ERROR, items[1][ProfileTransferContract.ARG_TYPE])
        assertEquals("Selected .tfp file is too large", items[1][ProfileTransferContract.ARG_MESSAGE])
        assertEquals("big.tfp", items[1][ProfileTransferContract.ARG_SOURCE])
    }

    @Test
    fun timeoutDeliversErrorAndPreventsDuplicateCompletion() {
        val delivered = mutableListOf<Map<String, Any?>>()
        val scheduler = FakeScheduler().apply { autoRunMain = false }
        val deferredWorker = mutableListOf<Runnable>()
        val candidate = safeCandidate()
        val coordinator =
            ProfileTransferCoordinator(
                ownPackageName = ProfileTransferCoordinator.DEFAULT_OWN_PACKAGE,
                streamPort = FakeStreamPort(
                    streams = mapOf(candidate.uriString to { ByteArrayInputStream("""{"ok":true}""".toByteArray()) }),
                ),
                executor = Executor { deferredWorker.add(it) },
                scheduler = scheduler,
                onDeliver = { delivered.add(it) },
            )
        coordinator.consumePendingTransfers()

        coordinator.enqueueBatch(listOf(candidate), intentMime = null, singleFileMode = true)
        assertEquals(1, scheduler.scheduledTimeouts.size)
        // Fire timeout before worker finishes.
        scheduler.scheduledTimeouts.single().second.run()
        assertEquals(1, delivered.size)
        assertEquals(ProfileTransferContract.TYPE_ERROR, delivered.single()[ProfileTransferContract.ARG_TYPE])
        assertEquals(
            "Timed out reading the selected .tfp file",
            delivered.single()[ProfileTransferContract.ARG_MESSAGE],
        )

        // Worker finishing afterward must not emit a second payload.
        deferredWorker.single().run()
        scheduler.mainTasks.forEach { it.run() }
        assertEquals(1, delivered.size)
    }

    @Test
    fun rejectedExecutorEmitsBusyErrorAndCancelsTimeout() {
        val delivered = mutableListOf<Map<String, Any?>>()
        val scheduler = FakeScheduler()
        val coordinator =
            ProfileTransferCoordinator(
                ownPackageName = ProfileTransferCoordinator.DEFAULT_OWN_PACKAGE,
                streamPort = FakeStreamPort(),
                executor = Executor { throw RejectedExecutionException("full") },
                scheduler = scheduler,
                onDeliver = { delivered.add(it) },
            )
        coordinator.consumePendingTransfers()

        coordinator.enqueueBatch(listOf(safeCandidate()), intentMime = null, singleFileMode = true)

        assertEquals(1, scheduler.cancelledTimeouts.size)
        assertEquals(1, delivered.size)
        assertEquals("Too many profile imports in progress", delivered.single()[ProfileTransferContract.ARG_MESSAGE])
    }

    @Test
    fun singleFileModeQueriesDisplayNameForOpaqueUri() {
        val delivered = mutableListOf<Map<String, Any?>>()
        val candidate = safeCandidate(uriString = "content://com.example.provider/item/42", lastPathSegment = "42")
        val coordinator =
            ProfileTransferCoordinator(
                ownPackageName = ProfileTransferCoordinator.DEFAULT_OWN_PACKAGE,
                streamPort = FakeStreamPort(
                    displayNames = mapOf(candidate.uriString to "office.tfp"),
                    streams = mapOf(candidate.uriString to { ByteArrayInputStream("""{"n":"ok"}""".toByteArray()) }),
                ),
                executor = Executor { it.run() },
                scheduler = FakeScheduler(),
                onDeliver = { delivered.add(it) },
            )
        coordinator.consumePendingTransfers()

        coordinator.enqueueBatch(listOf(candidate), intentMime = ProfileTransferCoordinator.PROFILE_MIME_TYPE, singleFileMode = true)

        assertEquals(1, delivered.size)
        assertEquals(ProfileTransferContract.TYPE_TFP_JSON, delivered.single()[ProfileTransferContract.ARG_TYPE])
        assertEquals("office.tfp", delivered.single()[ProfileTransferContract.ARG_SOURCE])
    }

    @Test
    fun disposeClosesActiveInputStream() {
        val streamClosed = java.util.concurrent.atomic.AtomicBoolean(false)
        val streamOpened = java.util.concurrent.CountDownLatch(1)
        val allowFinish = java.util.concurrent.CountDownLatch(1)
        val worker = java.util.concurrent.Executors.newSingleThreadExecutor()
        val blockingStream =
            object : InputStream() {
                override fun read(): Int {
                    streamOpened.countDown()
                    allowFinish.await(5, java.util.concurrent.TimeUnit.SECONDS)
                    return -1
                }

                override fun close() {
                    streamClosed.set(true)
                    allowFinish.countDown()
                }
            }
        val candidate = safeCandidate()
        val coordinator =
            ProfileTransferCoordinator(
                ownPackageName = ProfileTransferCoordinator.DEFAULT_OWN_PACKAGE,
                streamPort = FakeStreamPort(streams = mapOf(candidate.uriString to { blockingStream })),
                executor = worker,
                scheduler = FakeScheduler(),
                onDeliver = {},
            )
        try {
            coordinator.enqueueBatch(listOf(candidate), intentMime = null, singleFileMode = true)
            assertTrue(streamOpened.await(2, java.util.concurrent.TimeUnit.SECONDS))
            coordinator.dispose()
            assertTrue(allowFinish.await(2, java.util.concurrent.TimeUnit.SECONDS))
            assertTrue(streamClosed.get())
        } finally {
            worker.shutdownNow()
        }
    }

    @Test
    fun disposeDuringStreamOpenClosesStreamBeforeRead() {
        val streamClosed = java.util.concurrent.atomic.AtomicBoolean(false)
        val readCalled = java.util.concurrent.atomic.AtomicBoolean(false)
        val streamOpening = java.util.concurrent.CountDownLatch(1)
        val disposed = java.util.concurrent.CountDownLatch(1)
        val closedLatch = java.util.concurrent.CountDownLatch(1)
        val worker = java.util.concurrent.Executors.newSingleThreadExecutor()
        val blockingStream =
            object : InputStream() {
                override fun read(): Int {
                    readCalled.set(true)
                    return -1
                }

                override fun close() {
                    streamClosed.set(true)
                    closedLatch.countDown()
                }
            }
        val candidate = safeCandidate()
        val coordinator =
            ProfileTransferCoordinator(
                ownPackageName = ProfileTransferCoordinator.DEFAULT_OWN_PACKAGE,
                streamPort =
                    FakeStreamPort(
                        streams =
                            mapOf(
                                candidate.uriString to {
                                    streamOpening.countDown()
                                    disposed.await(2, java.util.concurrent.TimeUnit.SECONDS)
                                    blockingStream
                                },
                            ),
                    ),
                executor = worker,
                scheduler = FakeScheduler(),
                onDeliver = {},
            )
        try {
            coordinator.enqueueBatch(listOf(candidate), intentMime = null, singleFileMode = true)
            assertTrue(streamOpening.await(2, java.util.concurrent.TimeUnit.SECONDS))
            coordinator.dispose()
            disposed.countDown()
            assertTrue(closedLatch.await(2, java.util.concurrent.TimeUnit.SECONDS))
            assertTrue(streamClosed.get())
            assertFalse(readCalled.get())
        } finally {
            worker.shutdownNow()
        }
    }
}
