package io.github.evokelektrique.tunnelforge

/** Filtering, deduplication, and batch-size policy for multi-file `.tfp` share intents. */
internal object ProfileImportBatchPolicy {
    const val MAX_BATCH_FILES = 100

    fun isTfpFileName(name: String?): Boolean {
        val trimmed = name?.trim()?.lowercase() ?: return false
        return trimmed.endsWith(".tfp")
    }

    fun matchesProfileFile(
        intentMime: String?,
        profileMimeType: String,
        lastPathSegment: String?,
        displayName: String? = null,
    ): Boolean {
        if (intentMime?.trim()?.lowercase() == profileMimeType) return true
        return isTfpFileName(lastPathSegment) || isTfpFileName(displayName)
    }

    fun <T> deduplicateAndCap(
        items: Iterable<T>,
        maxFiles: Int = MAX_BATCH_FILES,
    ): List<T> {
        if (maxFiles <= 0) return emptyList()
        val seen = LinkedHashSet<T>()
        for (item in items) {
            if (seen.size >= maxFiles) break
            seen.add(item)
        }
        return seen.toList()
    }
}
