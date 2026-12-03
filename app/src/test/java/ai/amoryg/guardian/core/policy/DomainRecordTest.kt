package ai.amoryg.guardian.core.policy

import org.junit.Assert.*
import org.junit.Test

class DomainRecordTest {
    private val source = "https://bakht.org/category/gambling-website/iranian-gambling-website/"

    @Test fun candidateIsNotBlockedAutomatically() {
        val record = DomainRecord("Example.com", source, 1L, DomainStatus.CANDIDATE, 80)
        assertFalse(DomainPolicy().shouldBlock(record))
        assertEquals("example.com", record.normalizedHost())
    }

    @Test fun onlyExplicitBlockedStatusBlocks() {
        val record = DomainRecord("example.com", source, 1L, DomainStatus.BLOCKED, 100)
        assertTrue(DomainPolicy().shouldBlock(record))
    }

    @Test fun acceptsApprovedThreatIntelligenceSources() {
        val sources = listOf(
            "https://urlhaus.abuse.ch/api/",
            "https://www.openphish.eu/api-docs",
            "https://phishtank.org/developer_info.php",
            "https://github.com/hagezi/dns-blocklists",
            "https://github.com/blocklistproject/Lists"
        )
        sources.forEach { source ->
            val record = DomainRecord("example.com", source, 1L)
            assertEquals(DomainStatus.CANDIDATE, record.status)
            assertFalse(DomainPolicy().shouldBlock(record))
        }
    }

    @Test fun rejectsUntrustedSource() {
        try {
            DomainRecord("example.com", "https://evil.example/post", 1L)
            fail("Expected source validation to fail")
        } catch (_: IllegalArgumentException) { }
    }

    @Test fun rejectsInvalidConfidence() {
        try {
            DomainRecord("example.com", source, 1L, confidence = 101)
            fail("Expected confidence validation to fail")
        } catch (_: IllegalArgumentException) { }
    }

    @Test fun normalizesInternationalizedDomains() {
        assertEquals("xn--e1afmkfd.xn--p1ai", DomainRecord.normalizeHost("пример.рф"))
    }
}
