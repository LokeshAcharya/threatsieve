"""The "Why this verdict" table must explain the score that is shown next to it."""

import os
import random
import tempfile
import unittest

from fastapi.testclient import TestClient

if "THREATSIEVE_VAR" not in os.environ:
    _TMP = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
    os.environ["THREATSIEVE_VAR"] = _TMP.name

from threatsieve import config, db, scoring, store, web
from threatsieve.feeds import FEEDS, FEEDS_BY_ID

assert "threatsieve-test-" in str(config.VAR), "tests must not run against the real var/ folder"
db.init()
NOW = 1_800_000_000


def seen(feed, age_days=0.0, **detail):
    category = FEEDS_BY_ID[feed].category
    return {"feed": feed, "category": category, "last_seen": NOW - int(age_days * 86400), "detail": detail}


class ExplainTests(unittest.TestCase):
    def test_roles(self):
        got = scoring.roles(
            "ip",
            [
                seen("dataplane-telnetlogin", 20),
                seen("dataplane-sshpwauth"),
                seen("dataplane-vncrfb", 20),
                seen("ipsum", lists=5),
                seen("firehol-level1"),
                seen("cins-army"),
            ],
            NOW,
        )
        self.assertEqual(got, ["same", "vote", "same", "floor", "retired", "vote"])
        self.assertEqual(scoring.roles("ip", [seen("ipsum", lists=5), seen("tor-exits")], NOW), ["tor", "context"])

    def test_the_explanation_adds_up_to_the_score(self):
        rng = random.Random(1)  # noqa: S311 (test data, not a secret)
        feeds = [f.id for f in FEEDS if f.weight or f.id in ("ipsum", "tor-exits")]
        for _ in range(500):
            sightings = [
                seen(f, rng.choice([0, 0, 3, 12, 40]), confidence=rng.choice([50, 75, 100]), lists=rng.randint(2, 9))
                for f in rng.sample(feeds, rng.randint(1, 7))
            ]
            points = [
                scoring.feed_weight(s["feed"], s["detail"]) * scoring.freshness("ip", s["feed"], s["last_seen"], NOW)
                for s in sightings
            ]
            roles = scoring.roles("ip", sightings, NOW)
            votes = [p for p, r in zip(points, roles) if r == "vote"]
            floor = max([p for p, r in zip(points, roles) if r == "floor"], default=0)
            self.assertEqual(max(scoring.combine(votes), round(floor)), scoring.score("ip", sightings, NOW)[0])

    def test_the_page_says_so(self):
        t = db.now()
        with db.session() as con:
            iid = store.upsert_indicator(con, "ip", "192.0.2.44", t)
            self.addCleanup(self._remove, iid)
            for feed, detail in (("ipsum", {"lists": 6}), ("dataplane-sshpwauth", {}), ("dataplane-vncrfb", {})):
                store.upsert_sighting(con, iid, feed, FEEDS_BY_ID[feed].category, t, detail)
        html = TestClient(web.app, base_url="http://127.0.0.1:8800").get("/i/ip/192.0.2.44").text
        self.assertIn("a minimum, not added", html)
        self.assertIn("not added: same operator", html)

    def _remove(self, iid):
        with db.session() as con:
            con.execute("DELETE FROM indicator WHERE id=?", (iid,))


if __name__ == "__main__":
    unittest.main()
