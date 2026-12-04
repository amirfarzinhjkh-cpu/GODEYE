package ai.amoryg.guardian.core.detection

import java.net.IDN
import java.net.URI
import java.util.Locale

/**
 * Extracts and normalizes a host, then reports transparent hostname-only signals.
 * It does not fetch pages, inspect HTTPS content, or claim to classify every gambling site.
 */
data class DomainAnalysis(
    val host: String,
    val isKnownGamblingDomain: Boolean,
    val isCandidateGamblingDomain: Boolean,
    val gamblingKeywordMatches: Int,
    val bettingOrCasinoIndicators: Boolean,
    val suspectedMirrorDomain: Boolean
)

class DomainAnalyzer(
    knownGamblingDomains: Set<String> = emptySet(),
    private val trustedBrandHosts: Set<String> = emptySet(),
    private val candidateDomainLookup: ((String) -> Boolean)? = null
) {
    private val knownDomains = knownGamblingDomains.mapNotNull(::normalizeDomain).toSet()
    private val trustedHosts = trustedBrandHosts.mapNotNull(::normalizeDomain).toSet()

    private val gamblingTerms = listOf(
        "gambling", "casino", "poker", "betting", "wager", "roulette",
        "blackjack", "slots", "شرط", "قمار", "کازینو", "پوکر"
    )
    private val bettingTerms = setOf("bet", "bets", "betting", "casino", "poker", "wager", "شرط", "قمار", "کازینو", "پوکر")

    fun analyze(input: String): DomainAnalysis? {
        val host = extractHost(input) ?: return null
        val known = knownDomains.any { host == it || host.endsWith(".$it") }
        val labels = host.split('.')
        val matches = gamblingTerms.count { term -> labels.any { it.contains(term) } }
        val mirror = !known && trustedHosts.any { trusted ->
            val brand = trusted.substringBefore('.')
            brand.length >= 4 && host.contains(brand)
        }
        return DomainAnalysis(
            host = host,
            isKnownGamblingDomain = known,
            isCandidateGamblingDomain = candidateDomainLookup?.invoke(host) == true,
            gamblingKeywordMatches = matches.coerceAtMost(3),
            bettingOrCasinoIndicators = labels.any { label -> bettingTerms.any(label::contains) },
            suspectedMirrorDomain = mirror
        )
    }

    private fun extractHost(raw: String): String? {
        val value = raw.trim()
        if (value.isEmpty() || value.any { it.isWhitespace() }) return null
        val candidate = if ("://" in value) value else "https://$value"
        return try {
            val authority = URI(candidate).rawAuthority ?: return null
            val withoutUserInfo = authority.substringAfterLast('@')
            if (withoutUserInfo.startsWith("[")) return null
            val colonCount = withoutUserInfo.count { it == ':' }
            val host = when (colonCount) {
                0 -> withoutUserInfo
                1 -> {
                    val (hostname, portText) = withoutUserInfo.split(':', limit = 2)
                    val port = portText.toIntOrNull() ?: return null
                    if (hostname.isEmpty() || port !in 0..65535) return null
                    hostname
                }
                else -> return null
            }
            normalizeDomain(host)
        } catch (_: Exception) {
            null
        }
    }

    private fun normalizeDomain(value: String): String? {
        val trimmed = value.trim().trimEnd('.').lowercase(Locale.ROOT)
        if (trimmed.isEmpty()) return null
        return try {
            IDN.toASCII(trimmed, IDN.USE_STD3_ASCII_RULES)
                .lowercase(Locale.ROOT)
                .takeIf { host ->
                    host.length <= 253 &&
                        host.split('.').size >= 2 &&
                        host.split('.').all { label ->
                            label.isNotEmpty() && label.length <= 63
                        }
                }
        } catch (_: IllegalArgumentException) {
            null
        }
    }
}
