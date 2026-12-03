package ai.amoryg.guardian.core.policy

import java.net.IDN
import java.net.URI
import java.util.Locale

enum class DomainStatus {
    CANDIDATE,
    VERIFIED,
    BLOCKED,
    ALLOWED
}

data class DomainRecord(
    val host: String,
    val sourceUrl: String,
    val discoveredAtEpochMillis: Long,
    val status: DomainStatus = DomainStatus.CANDIDATE,
    val confidence: Int = 0,
    val evidence: List<String> = emptyList()
) {
    init {
        require(normalizeHost(host) != null) { "Invalid domain host" }
        require(confidence in 0..100) { "Confidence must be between 0 and 100" }
        require(discoveredAtEpochMillis >= 0) { "Invalid discovery timestamp" }
        require(isAllowedSource(sourceUrl)) { "Only approved source URLs are accepted" }
        require(evidence.size <= 20) { "Too many evidence entries" }
    }

    fun normalizedHost(): String = normalizeHost(host)!!

    companion object {
        fun normalizeHost(value: String): String? {
            val host = value.trim().trimEnd('.').lowercase(Locale.ROOT)
            if (host.isBlank() || host.any { it.isWhitespace() } || '/' in host || '@' in host) return null
            return try {
                IDN.toASCII(host, IDN.USE_STD3_ASCII_RULES)
                    .lowercase(Locale.ROOT)
                    .takeIf { it.contains('.') && it.length <= 253 && it.split('.').all { label -> label.isNotBlank() && label.length <= 63 } }
            } catch (_: IllegalArgumentException) {
                null
            }
        }

        private fun isAllowedSource(value: String): Boolean {
            return try {
                val uri = URI(value)
                val host = uri.host?.lowercase(Locale.ROOT) ?: return false
                val approvedHosts = setOf(
                    "bakht.org", "urlhaus.abuse.ch", "openphish.eu",
                    "www.openphish.eu", "phishtank.org"
                )
                val approvedGitHubPath = host == "github.com" && (
                    uri.path == "/hagezi/dns-blocklists" ||
                        uri.path.startsWith("/hagezi/dns-blocklists/") ||
                        uri.path == "/blocklistproject/Lists" ||
                        uri.path.startsWith("/blocklistproject/Lists/")
                    )
                uri.scheme.equals("https", ignoreCase = true) &&
                    (host in approvedHosts || approvedGitHubPath)
            } catch (_: Exception) {
                false
            }
        }
    }
}

/** Candidates are never blocked automatically. Only an explicit BLOCKED record blocks. */
class DomainPolicy {
    fun shouldBlock(record: DomainRecord?): Boolean = record?.status == DomainStatus.BLOCKED
}
