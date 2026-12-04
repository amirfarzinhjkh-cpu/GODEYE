package ai.amoryg.guardian.core.detection

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DomainFeedParserTest {
    @Test fun parsesEveryHostnameFromHostsFileLine() {
        assertEquals(
            setOf("first.example", "second.example"),
            DomainFeedParser.parseLine("0.0.0.0 first.example second.example # source comment")
        )
    }

    @Test fun parsesIpv6HostsFileAliases() {
        assertEquals(
            setOf("blocked.example"),
            DomainFeedParser.parseLine("::1 blocked.example")
        )
    }

    @Test fun parsesAdblockAndDnsmasqFormats() {
        assertEquals(setOf("casino.example"), DomainFeedParser.parseLine("||casino.example^"))
        assertEquals(setOf("bet.example"), DomainFeedParser.parseLine("server=/bet.example/"))
        assertEquals(setOf("slots.example"), DomainFeedParser.parseLine("address=/slots.example/"))
    }

    @Test fun ignoresCommentsAndInvalidEntries() {
        assertTrue(DomainFeedParser.parseLine("# comment").isEmpty())
        assertTrue(DomainFeedParser.parseLine("! comment").isEmpty())
        assertTrue(DomainFeedParser.parseLine("0.0.0.0").isEmpty())
        assertTrue(DomainFeedParser.parseLine("not a domain").isEmpty())
    }
}
