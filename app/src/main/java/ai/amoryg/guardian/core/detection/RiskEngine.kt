package ai.amoryg.guardian.core.detection

/**
 * Explainable, deterministic first-pass scoring.
 * This is a decision-support layer, not a complete site classifier.
 */
class RiskEngine(
    private val quarantineThreshold: Int = 40,
    private val blockThreshold: Int = 70
) {
    init {
        require(quarantineThreshold in 0..100)
        require(blockThreshold in 1..100)
        require(quarantineThreshold < blockThreshold)
    }

    fun evaluate(signals: RiskSignals): RiskVerdict {
        if (signals.confirmedGamblingDomain) {
            return RiskVerdict(
                score = 100,
                action = RiskAction.BLOCK,
                reasons = listOf("دامنه در فهرست تأییدشده قمار قرار دارد")
            )
        }

        var score = 0
        val reasons = mutableListOf<String>()
        if (signals.candidateGamblingDomain) {
            score += 55
            reasons += "دامنه در بانک اطلاعاتی قمار به‌عنوان مورد کاندید ثبت شده است"
        }

        val keywordPoints = signals.gamblingKeywordMatches.coerceIn(0, 3) * 15
        if (keywordPoints > 0) {
            score += keywordPoints
            reasons += "وجود نشانه‌های واژگانی مرتبط با قمار"
        }
        if (signals.gamblingPaymentFlow) {
            score += 25
            reasons += "نشانه‌های مرتبط با پرداخت قمار"
        }
        if (signals.bettingOrCasinoIndicators) {
            score += 25
            reasons += "نشانه‌های شرط‌بندی یا کازینو"
        }
        if (signals.suspectedMirrorDomain) {
            score += 15
            reasons += "احتمال دامنه آینه‌ای یا جایگزین"
        }
        if (signals.newlyObservedDomain) {
            score += 5
            reasons += "دامنه تازه مشاهده شده است"
        }

        val finalScore = score.coerceIn(0, 100)
        // Heuristics and imported feeds can warn or quarantine, never hard-block.
        // BLOCK is reserved for an explicitly confirmed domain above.
        val action = when {
            finalScore >= quarantineThreshold -> RiskAction.QUARANTINE
            else -> RiskAction.ALLOW
        }

        return RiskVerdict(finalScore, action, reasons)
    }
}
