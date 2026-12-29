"""Feeds switched off in the catalog: never downloaded, and the Feeds page says why."""

import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from fastapi.testclient import TestClient

if "THREATSIEVE_VAR" not in os.environ:
    _TMP = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
    os.environ["THREATSIEVE_VAR"] = _TMP.name

from threatsieve import config, db, health, intelmq_conf, intelmq_fetch, web

assert "threatsieve-test-" in str(config.VAR), "tests must not run against the real var/ folder"
db.init()


class RetiredFeedTests(unittest.TestCase):
    def setUp(self):
        done = SimpleNamespace(returncode=0, stdout="", stderr="")
        p = mock.patch.object(intelmq_conf, "ctl", return_value=done)
        self.ctl = p.start()
        self.addCleanup(p.stop)
        self.clean()  # other tests start collectors too
        self.addCleanup(self.clean)

    def clean(self):
        with db.session() as con:
            con.execute("DELETE FROM meta WHERE key LIKE 'imq-start:%'")
            con.execute("DELETE FROM feed_state")

    def test_never_downloaded(self):
        started = intelmq_fetch.start_due()
        self.assertIn("spamhaus-drop", started)
        self.assertFalse({"firehol-level1", "et-block"} & set(started))
        self.ctl.reset_mock()
        health.fetch_now("firehol-level1")  # e.g. from a page that was open during the update
        self.ctl.assert_not_called()

    def test_the_feeds_page_says_why_and_offers_no_switch(self):
        client = TestClient(web.app, base_url="http://127.0.0.1:8800")
        html = client.get("/feeds").text
        self.assertIn("which is not a criminal network", html)
        self.assertNotIn("/feeds/firehol-level1/toggle", html)
        self.assertIn("/feeds/spamhaus-drop/toggle", html)
        self.assertIn("IntelMQ collects 14 of them", html)
        answer = client.post("/feeds/firehol-level1/toggle", follow_redirects=False)
        self.assertNotIn("Enabled", answer.headers["location"])


if __name__ == "__main__":
    unittest.main()
