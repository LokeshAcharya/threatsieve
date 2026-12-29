"""Scoring, allowlist and export rules. Offline; only reserved addresses and names."""

import os
import tempfile
import unittest

if "THREATSIEVE_VAR" not in os.environ:  # one temporary data folder shared by all test modules
    _TMP = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
    os.environ["THREATSIEVE_VAR"] = _TMP.name

from threatsieve import config, db, intelmq_conf, scoring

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
