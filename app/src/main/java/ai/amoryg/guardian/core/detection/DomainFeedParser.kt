package ai.amoryg.guardian.core.detection

import ai.amoryg.guardian.core.policy.DomainRecord

/** Pure parser for domain feeds; every accepted hostname is normalized before storage. */
internal object DomainFeedParser {
    private val hostsFileAddresses = setOf("0.0.0.0", "127.0.0.1", "::", "::1")

    fun parseLine(raw: String): Set<String> {
        val line = raw.trim().removePrefix("\uFEFF")
        if (line.isEmpty() || line.startsWith("#") || line.startsWith("!") ||
            line.startsWith("[") || line.startsWith("@@")) return emptySet()

        // Hosts files can map one IP to several aliases; keep every hostname.
        val uncommented = line.substringBefore("#").trim()
        if (uncommented.isEmpty()) return emptySet()
        val tokens = uncommented.split(Regex("\\s+")).filter { it.isNotBlank() }
        if (tokens.firstOrNull() in hostsFileAddresses) {
            if (tokens.size == 1) return emptySet()
            return tokens.drop(1).mapNotNull { token ->
                DomainRecord.normalizeHost(token.removePrefix("*.").removePrefix("."))
            }.toSet()
        }

        val domain = when {
            uncommented.startsWith("||") && uncommented.endsWith("^") ->
                uncommented.substring(2, uncommented.length - 1)
            uncommented.startsWith("server=/") && uncommented.endsWith("/") ->
                uncommented.removePrefix("server=/").dropLast(1)
            uncommented.startsWith("address=/") && uncommented.endsWith("/") ->
                uncommented.removePrefix("address=/").dropLast(1)
            else -> uncommented
        }.removePrefix("*.").removePrefix(".").trim()
        return setOfNotNull(DomainRecord.normalizeHost(domain))
    }
}
