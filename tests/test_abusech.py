"""abuse.ch lookups (ThreatFox, URLhaus, MalwareBazaar) against the shapes of real responses.

tests/fixtures/abusech.json holds real API responses fetched on 2026-12-26 with a key, trimmed, with
every indicator replaced by documentation values (RFC 5737 / RFC 2606) or fake hashes.
"""

import copy
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

if "THREATSIEVE_VAR" not in os.environ:
    _TMP = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
    os.environ["THREATSIEVE_VAR"] = _TMP.name

from threatsieve import config, db, enrich

assert "threatsieve-test-" in str(config.VAR), "tests must not run against the real var/ folder"
db.init()

FX = json.loads((Path(__file__).parent / "fixtures" / "abusech.json").read_text())
TF, UH, MB = (enrich.BY_ID[k] for k in ("threatfox", "urlhaus", "malwarebazaar"))


class FakeClient:
    """Answers like the abuse.ch APIs did; records what was asked."""

    def __init__(self, answer):
        self.answer, self.sent = answer, []

    def post(self, url, json=None, data=None, headers=None):
        body = json or data or {}
        self.sent.append((url, dict(body)))
        status, payload = self.answer(url, body)

        class R:
            status_code = status
            text = __import__("json").dumps(payload)

            def json(self):
                return copy.deepcopy(payload)

        return R()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def threatfox(url, body):
    """ThreatFox as observed: bare IPs only match a wildcard search; hash IOCs only via search_ioc."""
    if body.get("query") == "search_ioc":
        term, exact = body["search_term"], body.get("exact_match", False)
        for key in ("tf_ip_wildcard", "tf_url", "tf_hash_ioc"):
            rec = FX[key]["data"][0]
            if rec["ioc"] == term or (not exact and rec["ioc"].startswith(term + ":")):
                return 200, FX[key]
    return 200, FX["tf_no_result"]


class ThreatFoxTests(unittest.TestCase):
    def test_bare_ip_finds_the_ip_port_record(self):
        c = FakeClient(threatfox)
        _, data = enrich._call(TF, "ip", "192.0.2.10", "k", c)
        self.assertEqual(data["query_status"], "ok")
        self.assertEqual([x["ioc"] for x in data["data"]], ["192.0.2.10:8787"])
        self.assertIs(c.sent[0][1]["exact_match"], False, "an exact search for a bare IP finds nothing")

    def test_a_longer_address_is_not_a_match(self):
        longer = copy.deepcopy(FX["tf_ip_wildcard"])
        longer["data"][0]["ioc"] = "192.0.2.100:443"
        _, data = enrich._call(TF, "ip", "192.0.2.10", "k", FakeClient(lambda u, b: (200, longer)))
        self.assertEqual(data["query_status"], "no_result")

    def test_domains_and_urls_use_exact_match(self):
        c = FakeClient(threatfox)
        _, data = enrich._call(TF, "url", "https://c2.example.com/gate.php", "k", c)
        self.assertEqual(data["query_status"], "ok")
        self.assertIs(c.sent[0][1]["exact_match"], True, "the default wildcard could match other URLs")

    def test_hash_listed_as_ioc_is_found(self):
        h = FX["tf_hash_ioc"]["data"][0]["ioc"]
        c = FakeClient(threatfox)
        _, data = enrich._call(TF, "sha256", h, "k", c)
        self.assertEqual(data["query_status"], "ok")
        self.assertEqual(c.sent[0][1]["query"], "search_ioc")
        self.assertNotIn("_via", data)

    def test_unlisted_hash_falls_back_to_linked_samples(self):
        def answer(url, body):
            if body["query"] == "search_hash":
                return 200, FX["tf_url"]
            return 200, FX["tf_no_result"]

        c = FakeClient(answer)
        _, data = enrich._call(TF, "md5", "0" * 32, "k", c)
        self.assertEqual([b["query"] for _, b in c.sent], ["search_ioc", "search_hash"])
        self.assertEqual(data["_via"], "sample")
        self.assertEqual(enrich._contribution(TF, data, "ok"), ("malware", 80))
        self.assertIn(
            "IOCs this sample is linked to",
            [k for k, _ in enrich.card(TF, "md5", "0" * 32, {"state": "ok", "data": data})["lists"]],
        )

    def test_sha1_is_looked_up(self):
        self.assertIn(TF, enrich.applicable("sha1"))

    def test_score_follows_the_threat_type(self):
        self.assertEqual(enrich._contribution(TF, FX["tf_ip_wildcard"], "ok"), ("c2", 85))  # botnet_cc
        self.assertEqual(enrich._contribution(TF, FX["tf_url"], "ok"), ("malware", 80))  # payload_delivery
        low = copy.deepcopy(FX["tf_url"])
        low["data"][0]["confidence_level"] = 25
        self.assertEqual(enrich._contribution(TF, low, "ok"), ("malware", 55))

    def test_card_shows_the_listed_ioc_with_its_port(self):
        c = enrich.card(TF, "ip", "192.0.2.10", {"state": "ok", "data": FX["tf_ip_wildcard"]})
        matches = dict(c["lists"])["Matches"]
        self.assertTrue(matches[0].startswith("192.0.2.10:8787 · "))


class URLhausTests(unittest.TestCase):
    def test_offline_url_is_weaker_evidence(self):
        self.assertEqual(FX["uh_url"]["url_status"], "offline")
        self.assertEqual(enrich._contribution(UH, FX["uh_url"], "ok"), ("malware", 55))
        online = dict(FX["uh_url"], url_status="online")
        self.assertEqual(enrich._contribution(UH, online, "ok"), ("malware", 80))
        self.assertEqual(
            enrich.card(UH, "url", "x", {"state": "ok", "data": FX["uh_url"]})["verdict"], ("warn", "offline")
        )

    def test_host_card_counts_urls(self):
        c = enrich.card(UH, "ip", "198.51.100.8", {"state": "ok", "data": FX["uh_host"]})
        self.assertIsInstance(FX["uh_host"]["url_count"], str, "URLhaus sends the count as text")
        self.assertEqual(c["verdict"], ("warn", "12 malware URLs hosted here · 0 of the newest 3 online"))
        self.assertEqual(enrich._contribution(UH, FX["uh_host"], "ok"), ("malware", 55))

    def test_payload(self):
        self.assertEqual(enrich._contribution(UH, FX["uh_payload"], "ok"), ("malware", 80))
        c = enrich.card(UH, "sha256", FX["uh_payload"]["sha256_hash"], {"state": "ok", "data": FX["uh_payload"]})
        self.assertEqual(c["verdict"], ("bad", "html"))  # no signature in this sample: file type instead


class MalwareBazaarTests(unittest.TestCase):
    def test_card_reads_the_real_fields(self):
        x = FX["mb_get_info"]["data"][0]
        c = enrich.card(MB, "sha256", x["sha256_hash"], {"state": "ok", "data": FX["mb_get_info"]})
        fields = dict(c["fields"])
        self.assertEqual(fields["Type"], x["file_type"])
        self.assertEqual(fields["Delivery"], x["delivery_method"])
        self.assertEqual(fields["First seen"], x["first_seen"])


@mock.patch.object(enrich, "key_for", lambda p: "k")
class LookupStateTests(unittest.TestCase):
    """The not-found and bad-key answers each service really gave."""

    def run_lookup(self, p, type_, value, status, payload):
        with mock.patch.object(enrich.httpx, "Client", lambda **kw: FakeClient(lambda u, b: (status, payload))):
            return enrich.lookup(p, type_, value, force=True)["state"]

    def test_not_found(self):
        self.assertEqual(self.run_lookup(TF, "domain", "nf1.example.com", 200, FX["tf_no_result"]), "notfound")
        self.assertEqual(self.run_lookup(UH, "ip", "192.0.2.99", 200, FX["uh_no_results"]), "notfound")
        self.assertEqual(self.run_lookup(MB, "sha256", "1" * 64, 200, FX["mb_not_found"]), "notfound")

    def test_rejected_key(self):
        self.assertEqual(self.run_lookup(TF, "domain", "nf2.example.com", 403, FX["bad_key"]), "error")


if __name__ == "__main__":
    unittest.main()
