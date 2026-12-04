package ai.amoryg.guardian.core.detection

import android.content.Context
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.Executors

data class DomainIntelSyncResult(
    val totalCandidates: Int,
    val sourceCounts: Map<String, Int>,
    val errors: List<String>
)

/** Downloads maintained public gambling feeds; imported entries remain warning-only candidates. */
class DomainIntelSync(context: Context) {
    private val appContext = context.applicationContext
    fun sync(callback: (Result<DomainIntelSyncResult>) -> Unit) {
        EXECUTOR.execute {
            try {
                val store = DomainIntelStore(appContext)
                val errors = mutableListOf<String>()
                val feeds = listOf(
                    Feed(
                        id = "hagezi_gambling",
                        url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/gambling.medium-onlydomains.txt"
                    ),
                    Feed(
                        id = "blocklistproject_gambling",
                        url = "https://blocklistproject.github.io/Lists/alt-version/gambling-nl.txt"
                    )
                )

                feeds.forEach { feed ->
                    try {
                        val hosts = downloadAndParse(feed.url)
                        if (hosts.isEmpty()) throw IllegalStateException("Feed returned no valid domains")
                        store.replaceSource(feed.id, "gambling", hosts)
                    } catch (error: Exception) {
                        errors += "${feed.id}: ${error.message ?: "download failed"}"
                    }
                }

                val counts = store.sourceCounts()
                if (counts.isEmpty()) {
                    throw IllegalStateException(errors.joinToString("; ").ifBlank { "No usable feed data" })
                }
                callback(Result.success(DomainIntelSyncResult(
                    totalCandidates = store.countGamblingCandidates(),
                    sourceCounts = counts,
                    errors = errors
                )))
            } catch (error: Exception) {
                callback(Result.failure(error))
            }
        }
    }

    private fun downloadAndParse(address: String): Set<String> {
        val connection = (URL(address).openConnection() as HttpURLConnection).apply {
            connectTimeout = 15_000
            readTimeout = 30_000
            requestMethod = "GET"
            setRequestProperty("User-Agent", "AMORYG-GUARDIAN-Android/0.1")
            setRequestProperty("Accept", "text/plain")
        }
        try {
            if (connection.responseCode !in 200..299) {
                throw IllegalStateException("HTTP ${connection.responseCode}")
            }
            val result = LinkedHashSet<String>()
            var totalBytes = 0L
            BufferedReader(InputStreamReader(connection.inputStream, Charsets.UTF_8)).use { reader ->
                while (true) {
                    val line = reader.readLine() ?: break
                    // Count UTF-8 bytes, not UTF-16 characters; reserve two bytes for CRLF.
                    totalBytes += line.toByteArray(Charsets.UTF_8).size.toLong() + 2L
                    if (totalBytes > MAX_FEED_BYTES) throw IllegalStateException("Feed exceeded size limit")
                    parseDomainLine(line)?.let { result.add(it) }
                    if (result.size > MAX_DOMAINS_PER_FEED) throw IllegalStateException("Feed exceeded domain limit")
                }
            }
            return result
        } finally {
            connection.disconnect()
        }
    }

    private fun parseDomainLine(raw: String): String? {
        var line = raw.trim().removePrefix("\uFEFF")
        if (line.isEmpty() || line.startsWith("#") || line.startsWith("!") ||
            line.startsWith("[") || line.startsWith("@@")) return null

        line = when {
            line.startsWith("||") && line.endsWith("^") -> line.substring(2, line.length - 1)
            line.startsWith("server=/") && line.endsWith("/") -> line.removePrefix("server=/").dropLast(1)
            line.startsWith("address=/") && line.endsWith("/") -> line.removePrefix("address=/").dropLast(1)
            line.startsWith("0.0.0.0 ") || line.startsWith("127.0.0.1 ") ||
                line.startsWith(":: ") || line.startsWith("::1 ") -> line.split(Regex("\\s+")).lastOrNull().orEmpty()
            else -> line
        }
        line = line.removePrefix("*.").removePrefix(".").trim()
        return ai.amoryg.guardian.core.policy.DomainRecord.normalizeHost(line)
    }

    private data class Feed(val id: String, val url: String)

    companion object {
        // One process-wide worker avoids leaking a new executor thread per sync-button tap.
        private val EXECUTOR = Executors.newSingleThreadExecutor()
        private const val MAX_FEED_BYTES = 32L * 1024L * 1024L
        private const val MAX_DOMAINS_PER_FEED = 600_000
    }
}
