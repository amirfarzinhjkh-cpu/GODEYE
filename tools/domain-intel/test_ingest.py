import bz2
import json
import unittest

from ingest import normalize_host, parse_domain_list, parse_openphish, parse_phishtank, parse_urlhaus, records_for


class IngestionTests(unittest.TestCase):
    def test_normalizes_case_and_idn(self):
        self.assertEqual(normalize_host("HTTPS://WWW.Example.COM/path"), "www.example.com")
        self.assertEqual(normalize_host("https://пример.рф"), "xn--e1afmkfd.xn--p1ai")

    def test_rejects_ip_and_invalid_host(self):
        self.assertIsNone(normalize_host("https://127.0.0.1/path"))
        self.assertIsNone(normalize_host("not a hostname"))
        self.assertIsNone(normalize_host("localhost"))

    def test_openphish_parser(self):
        payload = json.dumps([{"url": "https://phish.example/login"}, {"url": "bad"}]).encode()
        self.assertEqual(parse_openphish(payload), ["https://phish.example/login"])

    def test_gambling_domain_list_formats(self):
        payload = b"# comment\nexample.com\n0.0.0.0 casino.example\n||bet.example^\n"
        self.assertEqual(
            parse_domain_list(payload),
            ["example.com", "casino.example", "bet.example"],
        )

    def test_domain_list_normalizes_and_deduplicates(self):
        payload = b"*.Casino.Example\\n.example.org\\ncasino.example\\ninvalid host\\n"
        self.assertEqual(parse_domain_list(payload), ["casino.example", "example.org"])

    def test_domain_list_supports_dnsmasq_and_skips_allow_rules(self):
        payload = b"server=/bet.example/\\naddress=/poker.example/\\n@@||safe.example^\\n"
        self.assertEqual(parse_domain_list(payload), ["bet.example", "poker.example"])

    def test_gambling_records_are_candidates(self):
        records = records_for("hagezi_gambling", ["example-casino.test"], 123)
        self.assertEqual(records[0]["category"], "gambling")
        self.assertEqual(records[0]["status"], "CANDIDATE")

    def test_urlhaus_csv_parser(self):
        payload = b"# comment\nid,url,status\n1,https://malware.example/dropper,online\n"
        self.assertEqual(parse_urlhaus(payload), ["https://malware.example/dropper"])

    def test_phishtank_bz2_parser(self):
        payload = json.dumps({"entries": [
            {"url": "https://fake.example/login", "verified": "yes", "online": "yes"},
            {"url": "https://unverified.example", "verified": "no", "online": "yes"},
        ]}).encode()
        self.assertEqual(parse_phishtank(bz2.compress(payload)), ["https://fake.example/login"])

    def test_every_imported_record_stays_candidate(self):
        records = records_for("openphish", ["https://sample.example"], 123)
        self.assertEqual(records[0]["status"], "CANDIDATE")
        self.assertEqual(records[0]["source"], "openphish")


if __name__ == "__main__":
    unittest.main()
