package ai.amoryg.guardian.core.detection

import org.junit.Assert.assertEquals
import org.junit.Test

class RiskEngineTest {
    private val engine = RiskEngine()

    @Test
    fun confirmedGamblingDomainIsBlocked() {
        val verdict = engine.evaluate(RiskSignals(confirmedGamblingDomain = true))
        assertEquals(100, verdict.score)
        assertEquals(RiskAction.BLOCK, verdict.action)
    }

    @Test
    fun uncertainSignalsAreQuarantined() {
        val verdict = engine.evaluate(
            RiskSignals(gamblingPaymentFlow = true, suspectedMirrorDomain = true)
        )
        assertEquals(40, verdict.score)
        assertEquals(RiskAction.QUARANTINE, verdict.action)
    }

    @Test
    fun importedCandidateOnlyTriggersWarningAndNeverHardBlocks() {
        val verdict = engine.evaluate(RiskSignals(candidateGamblingDomain = true))
        assertEquals(RiskAction.QUARANTINE, verdict.action)
    }

    @Test
    fun heuristicSignalsNeverHardBlockWithoutConfirmation() {
        val verdict = engine.evaluate(
            RiskSignals(gamblingKeywordMatches = 3, gamblingPaymentFlow = true, bettingOrCasinoIndicators = true)
        )
        assertEquals(RiskAction.QUARANTINE, verdict.action)
    }

    @Test
    fun noSignalsAreAllowed() {
        val verdict = engine.evaluate(RiskSignals())
        assertEquals(0, verdict.score)
        assertEquals(RiskAction.ALLOW, verdict.action)
    }
}
