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

from threatsieve import collectors, config, db, enrich, health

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
        c2 = copy.deepcopy(FX["tf_ip_wildcard"])  # botnet_cc, at ThreatFox's default confidence of 50
        self.assertEqual(enrich._contribution(TF, c2, "ok"), ("c2", 55))
        c2["data"][0]["confidence_level"] = 75
        self.assertEqual(enrich._contribution(TF, c2, "ok"), ("c2", 85))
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


def h(n):
    return __import__("hashlib").sha256(f"fixture-{n}".encode()).hexdigest()


def tf_record(ioc, ioc_type, threat_type, tags):
    """A record with exactly the fields of ThreatFox's recent.json export (2026-12-27)."""
    return {
        "anonymous": 0,
        "confidence_level": 100,
        "first_seen_utc": "2026-12-27 11:10:34",
        "ioc_type": ioc_type,
        "ioc_value": ioc,
        "is_compromised": True,
        "last_seen_utc": None,
        "malware": "win.example",
        "malware_alias": None,
        "malware_printable": "ExampleStealer",
        "reference": None,
        "reporter": "example-reporter",
        "tags": tags,
        "threat_type": threat_type,
    }


# The header of MalwareBazaar's sha256_recent.txt, as served on 2026-12-27
MB_HEADER = b"""################################################################
# MalwareBazaar recent malware samples (SHA256 hashes)         #
# Last updated: 2026-12-27 11:13:48 UTC                        #
#                                                              #
# Terms Of Use: https://bazaar.abuse.ch/faq/#tos               #
# For questions please contact bazaar [at] abuse.ch            #
################################################################
#
# sha256_hash
"""


class BulkFeedTests(unittest.TestCase):
    def tearDown(self):
        """Leave the shared test database as it was: other modules page through its indicators."""
        with db.session() as con, con:
            ids = [r[0] for r in con.execute("SELECT indicator_id FROM sighting WHERE feed LIKE 'abusech-%'")]
            con.execute("DELETE FROM sighting WHERE feed LIKE 'abusech-%'")
            con.execute("DELETE FROM feed_state WHERE feed LIKE 'abusech-%'")
            con.execute("DELETE FROM meta WHERE key LIKE 'note:%'")
            con.executemany(
                "DELETE FROM indicator WHERE id = ? AND NOT EXISTS (SELECT 1 FROM sighting WHERE indicator_id = ?)",
                [(i, i) for i in ids],
            )

    def sightings(self, feed):
        with db.session() as con:
            return {
                (r["type"], r["value"]): (r["category"], json.loads(r["detail"] or "{}"))
                for r in con.execute(
                    "SELECT i.type, i.value, s.category, s.detail FROM sighting s"
                    " JOIN indicator i ON i.id = s.indicator_id WHERE s.feed = ?",
                    (feed,),
                )
            }

    def test_threatfox_recent_json(self):
        body = {
            "9001": [tf_record("c2.example.net", "domain", "botnet_cc", "vidar")],
            "9002": [tf_record("https://c2.example.com/p.exe", "url", "payload_delivery", "exe,rat")],
            "9003": [tf_record(h("tf-bulk"), "sha256_hash", "payload", None)],
            "9004": [tf_record("192.0.2.10:443", "ip:port", "botnet_cc", None)],  # not a public IP: skipped
        }
        with db.session() as con:
            n, _ = collectors._threatfox(con, json.dumps(body).encode())
        self.assertEqual(n, 3)
        got = self.sightings("abusech-threatfox")
        cat, detail = got[("domain", "c2.example.net")]
        self.assertEqual((cat, detail["tags"], detail["source_time"]), ("c2", "vidar", "2026-12-27 11:10:34"))
        self.assertEqual(got[("url", "https://c2.example.com/p.exe")][0], "malware")
        self.assertEqual(got[("sha256", h("tf-bulk"))][0], "malware")

    def test_malwarebazaar_recent_list(self):
        with db.session() as con:
            n, _ = collectors._lines_feed(
                con, MB_HEADER + f"{h('mb1')}\n{h('mb2')}\n".encode(), "abusech-malwarebazaar", "malware", "sha256"
            )
        self.assertEqual(n, 2)

    def test_urlhaus_keeps_a_limited_number_per_host(self):
        shared = [f"https://cdn.example.com/u{i}/payload.sh" for i in range(5)]
        other = ["http://198.51.100.20/x86", "http://files.example.net/a.exe"]
        with db.session() as con:
            n, _ = collectors._lines_feed(
                con, "\n".join(shared + other).encode(), "abusech-urlhaus", "malware", "url", per_host=3
            )
            note = db.get_meta(con, "note:abusech-urlhaus")
            collectors._record(con, "abusech-urlhaus", ok=True, count=n)
        self.assertEqual(n, 5)  # 3 of the shared host + both others
        got = self.sightings("abusech-urlhaus")
        self.assertTrue(all(("url", u) in got for u in other))
        self.assertEqual(sum(("url", u) in got for u in shared), 3)
        self.assertEqual(note, "Kept 3 URLs per host; left out 2 more on cdn.example.com.")

        with (
            mock.patch.object(health, "bot_status", lambda *a, **k: {}),
            mock.patch.object(config, "api_key", lambda n: "k"),
        ):
            row = next(r for r in health.feeds_overview() if r["feed"].id == "abusech-urlhaus")
        self.assertIn("left out 2 more on cdn.example.com", row["message"])

    def test_no_note_when_nothing_is_left_out(self):
        with db.session() as con:
            collectors._lines_feed(
                con, b"http://files.example.org/b.exe\n", "abusech-urlhaus", "malware", "url", per_host=3
            )
            self.assertEqual(db.get_meta(con, "note:abusech-urlhaus"), "")

    def test_the_urlhaus_feed_uses_the_limit(self):
        body = "\n".join(f"https://cdn.example.org/{i}" for i in range(collectors.URLS_PER_HOST + 5)).encode()
        with db.session() as con:
            n, _ = collectors.PARSERS["abusech-urlhaus"](con, body)
        self.assertEqual(n, collectors.URLS_PER_HOST)


@mock.patch.object(enrich, "key_for", lambda p: "k")
class LookupStateTests(unittest.TestCase):
    """The not-found and bad-key answers each service really gave."""

    def run_lookup(self, p, type_, value, status, payload):
        with mock.patch.object(enrich.httpx, "Client", lambda **kw: FakeClient(lambda u, b: (status, payload))):
            return enrich.lookup(p, type_, value, force=True)["state"]

    def test_not_found(self):
        self.assertEqual(self.run_lookup(TF, "domain", "nf1.example.com", 200, FX["tf_no_result"]), "notfound")
        self.assertEqual(self.run_lookup(UH, "domain", "nf3.example.com", 200, FX["uh_no_results"]), "notfound")
        self.assertEqual(self.run_lookup(MB, "sha256", "1" * 64, 200, FX["mb_not_found"]), "notfound")

    def test_rejected_key(self):
        self.assertEqual(self.run_lookup(TF, "domain", "nf2.example.com", 403, FX["bad_key"]), "error")


if __name__ == "__main__":
    unittest.main()
