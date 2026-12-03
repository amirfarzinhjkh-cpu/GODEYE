package ai.amoryg.guardian.core.detection

enum class RiskAction {
    ALLOW,
    QUARANTINE,
    BLOCK
}

data class RiskSignals(
    val confirmedGamblingDomain: Boolean = false,
    val candidateGamblingDomain: Boolean = false,
    val gamblingKeywordMatches: Int = 0,
    val gamblingPaymentFlow: Boolean = false,
    val bettingOrCasinoIndicators: Boolean = false,
    val suspectedMirrorDomain: Boolean = false,
    val newlyObservedDomain: Boolean = false
)

data class RiskVerdict(
    val score: Int,
    val action: RiskAction,
    val reasons: List<String>
)
