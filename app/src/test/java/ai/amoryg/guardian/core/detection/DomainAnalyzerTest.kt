package ai.amoryg.guardian.core.detection

import org.junit.Assert.*
import org.junit.Test

class DomainAnalyzerTest {
    @Test fun extractsHostFromUrlAndIgnoresPath() {
        val result = DomainAnalyzer().analyze("https://www.example.com/login?next=casino")
        assertEquals("www.example.com", result?.host)
        assertEquals(0, result?.gamblingKeywordMatches)
    }

    @Test fun detectsGamblingTermsInHostname() {
        val result = DomainAnalyzer().analyze("https://online-casino.example/")
        assertTrue(result!!.bettingOrCasinoIndicators)
        assertTrue(result.gamblingKeywordMatches > 0)
    }

    @Test fun recognizesExactKnownDomain() {
        val result = DomainAnalyzer(setOf("bad-casino.example"))
            .analyze("https://BAD-CASINO.EXAMPLE/path")
        assertTrue(result!!.isKnownGamblingDomain)
    }

    @Test fun recognizesSubdomainsOfKnownDomain() {
        val result = DomainAnalyzer(setOf("blocked.example"))
            .analyze("https://www.blocked.example/login")
        assertTrue(result!!.isKnownGamblingDomain)
    }

    @Test fun recognizesCandidateFromLocalIntelligenceLookup() {
        val result = DomainAnalyzer(candidateDomainLookup = { it == "sub.candidate.example" })
            .analyze("https://sub.candidate.example/path")
        assertTrue(result!!.isCandidateGamblingDomain)
        assertFalse(result.isKnownGamblingDomain)
    }

    @Test fun normalizesInternationalizedDomain() {
        val result = DomainAnalyzer().analyze("https://пример.рф")
        assertEquals("xn--e1afmkfd.xn--p1ai", result?.host)
    }


    @Test fun stripsUserInfoAndValidPortFromAuthority() {
        val result = DomainAnalyzer().analyze("https://user:pass@example.com:8443/path")
        assertEquals("example.com", result?.host)
    }

    @Test fun rejectsMalformedPortsInsteadOfTreatingThemAsHosts() {
        assertNull(DomainAnalyzer().analyze("https://example.com:notaport"))
        assertNull(DomainAnalyzer().analyze("https://example.com:65536"))
    }

    @Test fun rejectsIpv6LiteralUntilIpv6SupportIsImplemented() {
        assertNull(DomainAnalyzer().analyze("https://[2001:db8::1]/"))
    }

    @Test fun rejectsEmptyDnsLabels() {
        assertNull(DomainAnalyzer().analyze("https://bad..example"))
    }

    @Test fun rejectsDnsLabelsLongerThan63Characters() {
        val longLabel = "a".repeat(64)
        assertNull(DomainAnalyzer().analyze("https://$longLabel.example"))
    }

    @Test fun rejectsMalformedInput() {
        assertNull(DomainAnalyzer().analyze("not a domain"))
    }
}
