"""Downloading the scanner lists: scores follow without one long write, and a failure is shown."""

import json
import os
import tempfile
import unittest
from unittest import mock

import httpx
from fastapi.testclient import TestClient

if "THREATSIEVE_VAR" not in os.environ:
    _TMP = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
    os.environ["THREATSIEVE_VAR"] = _TMP.name

from threatsieve import collectors, config, db, health, maintenance, store, warninglists, web

assert "threatsieve-test-" in str(config.VAR), "tests must not run against the real var/ folder"
db.init()
REAL_CLIENT = httpx.Client
FEED = "misp-warninglists"


class ScannerListTests(unittest.TestCase):
    def setUp(self):
        self.clean()
        self.addCleanup(self.clean)
        log = mock.patch.object(warninglists.log, "disabled", True)
        log.start()
        self.addCleanup(log.stop)

    def clean(self):
        warninglists.LOCAL.unlink(missing_ok=True)
        warninglists.reload()
        with db.session() as con:
            for t in ("indicator", "score_history", "feed_state"):
                con.execute(f"DELETE FROM {t}")  # noqa: S608 - fixed names
            con.execute("DELETE FROM meta WHERE key LIKE 'job:%' OR key LIKE 'partial:%'")

    def fetch(self, network_status=200):
        def answer(request):
            network = any(f"/lists/{n}/" in request.url.path for n in warninglists.NETWORK_LISTS)
            if network and network_status != 200:
                return httpx.Response(network_status)
            return httpx.Response(200, json={"version": 1, "list": ["192.0.2.0/28"] if network else []})

        def client(**kw):
            return REAL_CLIENT(transport=httpx.MockTransport(answer), **kw)

        with mock.patch.object(httpx, "Client", client):
            return collectors.run(FEED)

    def row(self):
        return next(r for r in health.feeds_overview() if r["feed"].id == FEED)

    def test_scores_follow_in_the_next_maintenance_run(self):
        with db.session() as con:
            iid = store.upsert_indicator(con, "ip", "192.0.2.1", db.now())
            store.upsert_sighting(con, iid, "abuseipdb-blacklist", "attack", db.now(), {})
            store.rescore(con, [iid])
            db.set_meta(con, "job:rescore", db.now())  # not due for an hour
            db.set_meta(con, "job:prune", db.now())
        self.assertEqual(self.verdict(), "malicious")
        with mock.patch.object(store, "rescore") as direct:
            self.assertEqual(self.fetch()["status"], "ok")
        direct.assert_not_called()  # 200,000 addresses in one transaction would block notes and cases for seconds
        self.assertEqual(maintenance.run_due(), ["rescore"])
        self.assertEqual(self.verdict(), "scanner")

    def verdict(self):
        with db.session() as con:
            return con.execute("SELECT verdict FROM indicator").fetchone()[0]

    def test_no_list_at_all_is_shown_and_retried_sooner(self):
        self.fetch(network_status=404)
        self.assertEqual(self.row()["status"], "partial")
        self.assertIn("not recognised", self.row()["message"])
        with db.session() as con:
            con.execute("UPDATE feed_state SET last_fetch=last_fetch-3600, last_ok=last_ok-3600")
            self.assertTrue(collectors.due(con, FEED))
        self.fetch()
        self.assertEqual(self.row()["status"], "ok")
        self.assertIn("18 of 18 network lists", json.dumps(self.row()["state"]["source_date"]))

    def test_exports_say_when_scanners_are_not_filtered_yet(self):
        client = TestClient(web.app, base_url="http://127.0.0.1:8800")
        self.assertIn("may still contain scanners", client.get("/exports").text)
        self.fetch()
        self.assertNotIn("may still contain scanners", client.get("/exports").text)


if __name__ == "__main__":
    unittest.main()
