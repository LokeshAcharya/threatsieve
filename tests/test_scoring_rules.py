"""Scoring, allowlist and export rules. Offline; only reserved addresses and names."""

import json
import os
import tempfile
import unittest

if "THREATSIEVE_VAR" not in os.environ:  # one temporary data folder shared by all test modules
    _TMP = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
    os.environ["THREATSIEVE_VAR"] = _TMP.name

from threatsieve import collectors, config, db, enrich, intelmq_conf, scoring, store, warninglists

assert "threatsieve-test-" in str(config.VAR), "tests must not run against the real var/ folder"
db.init()
NOW = 1_800_000_000


def network_lists(**lists):
    """Install warninglists that hold only these networks, e.g. shadowserver=["192.0.2.0/28"]."""
    data = {"lists": {k.replace("_", "-"): {"values": v} for k, v in lists.items()}}
    warninglists.LOCAL.write_text(json.dumps(data))
    warninglists.reload()


def no_network_lists():
    warninglists.LOCAL.unlink(missing_ok=True)
    warninglists.reload()


def seen(feed, category="attack", age_days=0.0, **detail):
    return {"feed": feed, "category": category, "last_seen": NOW - int(age_days * 86400), "detail": detail}


class RetiredFeedTests(unittest.TestCase):
    """FireHOL level 1 adds only unallocated space; ET block only repeats DROP, DShield and abuse.ch."""

    def test_stored_sightings_of_retired_feeds_do_not_count(self):
        for feed in ("firehol-level1", "et-block"):
            with self.subTest(feed=feed):
                self.assertEqual(scoring.score("cidr", [seen(feed, "bad-network")], NOW), (0, "unknown", []))
        drop = scoring.score("cidr", [seen("spamhaus-drop", "bad-network")], NOW)
        both = scoring.score("cidr", [seen("spamhaus-drop", "bad-network"), seen("firehol-level1", "bad-network")], NOW)
        self.assertEqual(both, drop)

    def test_retired_feeds_are_not_collected(self):
        runtime = intelmq_conf.build_runtime()
        self.assertNotIn("firehol-level1-collector", runtime)
        self.assertIn("spamhaus-drop-collector", runtime)


class OneVotePerOperatorTests(unittest.TestCase):
    def value(self, type_, *sightings, **kw):
        return scoring.score(type_, list(sightings), NOW, **kw)[0]

    def test_feeds_of_one_operator_give_one_vote(self):
        ssh, telnet = seen("dataplane-sshpwauth", "bruteforce"), seen("dataplane-telnetlogin", "bruteforce")
        self.assertEqual(self.value("ip", ssh, telnet), self.value("ip", ssh))
        self.assertGreater(self.value("ip", ssh, seen("cins-army")), self.value("ip", ssh))

    def test_the_strongest_sighting_is_the_vote(self):
        self.assertEqual(self.value("ip", seen("blocklistde-all"), seen("blocklistde-strong", "bruteforce")), 65)

    def test_ipsum_is_a_floor_and_never_adds(self):
        cins = seen("cins-army")
        self.assertEqual(self.value("ip", cins, seen("ipsum", lists=2)), 55)
        self.assertEqual(self.value("ip", cins, seen("ipsum", lists=6)), 75)
        self.assertEqual(self.value("ip", seen("ipsum", lists=3)), 45)

    def test_ipsum_is_ignored_for_tor_exits(self):
        tor, ipsum = seen("tor-exits", "tor"), seen("ipsum", lists=8)
        self.assertEqual(scoring.score("ip", [tor, ipsum], NOW)[:2], (0, "context"))
        self.assertEqual(self.value("ip", tor, ipsum, seen("cins-army")), 55, "direct reports still count")
        self.assertEqual(self.value("ip", seen("tor-exits", "tor", age_days=60), seen("ipsum", lists=6)), 75)

    def test_a_lookup_does_not_repeat_the_feed(self):
        feed = seen("abusech-threatfox", "malware", confidence=100)
        lookup = seen("enrich:threatfox", "malware", weight=80)
        self.assertEqual(self.value("domain", feed, lookup), self.value("domain", feed))
        # the audit's case: one source on a top site went from 15 to 98 when its page was opened
        self.assertEqual(self.value("domain", feed, lookup, allowlisted=True), 15)
        other = seen("enrich:virustotal", "malware", weight=85)
        self.assertGreater(self.value("domain", feed, other, allowlisted=True), 70)

    def test_a_network_and_its_asn_from_one_operator_give_one_inherited_vote(self):
        net, asn = seen("spamhaus-drop", "bad-network"), seen("spamhaus-asndrop", "bad-asn")
        self.assertEqual(self.value("ip", inherited=[net, asn]), self.value("ip", inherited=[net]))


class ThreatFoxConfidenceTests(unittest.TestCase):
    def test_default_confidence_is_not_enough_to_block(self):
        for confidence, verdict in ((25, "suspicious"), (50, "suspicious"), (75, "malicious"), (100, "malicious")):
            with self.subTest(confidence=confidence):
                sighting = seen("abusech-threatfox", "c2", confidence=confidence)
                self.assertEqual(scoring.score("ip", [sighting], NOW)[1], verdict)

    def test_the_lookup_uses_the_same_rule(self):
        def weight(confidence):
            data = {"data": [{"threat_type": "botnet_cc", "confidence_level": confidence}]}
            return enrich._contribution(enrich.BY_ID["threatfox"], data, "ok")[1]

        self.assertEqual(weight(50), 55)
        self.assertEqual(weight(75), 85)


class ScannerTests(unittest.TestCase):
    def setUp(self):
        network_lists(shadowserver=["192.0.2.0/28", "2001:db8:1::/64"], cloudflare=["198.51.100.0/24"])
        self.addCleanup(no_network_lists)

    def test_matching(self):
        for value, want in (
            ("192.0.2.1", True),
            ("192.0.2.16", False),
            ("2001:db8:1::5", True),
            ("192.0.2.0/29", True),
            ("192.0.2.0/24", False),  # a bigger network is not a scanner because part of it is
            ("198.51.100.7", False),
            ("not an address", False),
        ):
            with self.subTest(value=value):
                self.assertIs(warninglists.scanner(value), want)
        self.assertTrue(warninglists.shared("198.51.100.7"))

    def test_scanner_verdict_without_a_greynoise_lookup(self):
        with db.session() as con:
            attacks = [seen("abuseipdb-blacklist"), seen("cins-army")]
            self.assertTrue(store.benign_scanner(con, "ip", "192.0.2.1", attacks))
            value, verdict, _ = scoring.score("ip", attacks, NOW, benign_scanner=True)
            self.assertEqual((value, verdict), (25, "scanner"))

    def test_strong_c2_listing_beats_the_scanner_list(self):
        with db.session() as con:
            c2 = seen("abusech-threatfox", "c2", confidence=100)
            self.assertFalse(store.benign_scanner(con, "ip", "192.0.2.1", [c2]))
            self.assertTrue(store.benign_scanner(con, "ip", "192.0.2.1", [seen("circl-osint", "malware")]))

    def test_refresh_survives_one_missing_list(self):
        def fetch(url):
            if "shadowserver/" in url or "shodan-scanning/" in url:
                raise OSError("404")
            return json.dumps({"version": 1, "type": "cidr", "list": ["203.0.113.0/28"]}).encode()

        warninglists.build(fetch)
        self.assertTrue(warninglists.scanner("203.0.113.1"))
        self.assertTrue(warninglists.scanner("192.0.2.1"), "the last copy of the missing list is kept")

    def test_first_start_after_the_upgrade_downloads_the_lists(self):
        with db.session() as con:
            t = db.now() - 3600
            con.execute(
                "INSERT OR REPLACE INTO feed_state(feed,last_fetch,last_ok) VALUES('misp-warninglists',?,?)", (t, t)
            )
            self.assertFalse(collectors.due(con, "misp-warninglists"))
            no_network_lists()
            self.assertTrue(collectors.due(con, "misp-warninglists"))
            con.execute("DELETE FROM feed_state WHERE feed='misp-warninglists'")
