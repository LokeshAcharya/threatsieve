"""Changing the user's allowlist: every kind of indicator follows at once, and nobody waits for it."""

import os
import tempfile
import threading
import unittest
from unittest import mock

from fastapi.testclient import TestClient

if "THREATSIEVE_VAR" not in os.environ:
    _TMP = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
    os.environ["THREATSIEVE_VAR"] = _TMP.name

from threatsieve import config, db, store, web

assert "threatsieve-test-" in str(config.VAR), "tests must not run against the real var/ folder"
db.init()
HASH = "0" * 63 + "1"


class AllowlistSaveTests(unittest.TestCase):
    def setUp(self):
        self.clean()
        self.addCleanup(self.clean)
        self.client = TestClient(web.app, base_url="http://127.0.0.1:8800")
        t = db.now()
        with db.session() as con:
            for type_, value, feed in (
                ("ip", "198.51.100.7", "abuseipdb-blacklist"),
                ("cidr", "198.51.100.0/28", "spamhaus-drop"),
                ("domain", "a.example.com", "openphish"),
                ("sha256", HASH, "abusech-malwarebazaar"),
                ("ip", "203.0.113.9", "abuseipdb-blacklist"),
            ):
                iid = store.upsert_indicator(con, type_, value, t)
                store.upsert_sighting(con, iid, feed, "malware", t, {})
            store.rescore(con)

    def clean(self):
        config.save_settings({**config.load_settings(), "allowlist_extra": []})
        with db.session() as con:
            con.execute("DELETE FROM indicator")

    def flagged(self):
        with db.session() as con:
            return {r[0] for r in con.execute("SELECT value FROM indicator WHERE verdict != 'allowlisted'")}

    def test_every_type_follows_in_both_directions(self):
        everything = self.flagged()
        self.assertEqual(len(everything), 5)
        lines = f"198.51.100.0/24\nexample.com\n{HASH}"
        self.client.post("/settings", data={"allowlist_extra": lines})
        self.assertEqual(self.flagged(), {"203.0.113.9"})
        self.client.post("/settings", data={"allowlist_extra": ""})
        self.assertEqual(self.flagged(), everything)
        self.client.post("/allowlist/add", data={"value": "198.51.100.0/24"})
        self.assertEqual(self.flagged(), {"a.example.com", HASH, "203.0.113.9"})

    def test_only_what_changed_is_rescored_and_not_on_the_gui_thread(self):
        seen = {}

        def rescore(con, ids, step=None):
            seen.update(ids=len(ids), batches=step is not None, thread=threading.current_thread().name)

        with mock.patch.object(store, "rescore", rescore):
            self.client.post("/settings", data={"allowlist_extra": "203.0.113.9"})
        self.assertEqual((seen["ids"], seen["batches"]), (1, True))
        self.assertIn("worker", seen["thread"].lower())  # a thread of the pool, not the event loop

    def test_saving_other_settings_rescores_nothing(self):
        with mock.patch.object(store, "rescore") as rescore:
            self.client.post("/settings", data={"allowlist_extra": "", "auto_enrich": "1"})
        rescore.assert_not_called()


if __name__ == "__main__":
    unittest.main()
