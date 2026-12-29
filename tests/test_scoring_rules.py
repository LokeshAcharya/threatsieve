"""Scoring, allowlist and export rules. Offline; only reserved addresses and names."""

import os
import tempfile
import unittest

if "THREATSIEVE_VAR" not in os.environ:  # one temporary data folder shared by all test modules
    _TMP = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
    os.environ["THREATSIEVE_VAR"] = _TMP.name

from threatsieve import config, db, enrich, intelmq_conf, scoring

assert "threatsieve-test-" in str(config.VAR), "tests must not run against the real var/ folder"
db.init()
NOW = 1_800_000_000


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
