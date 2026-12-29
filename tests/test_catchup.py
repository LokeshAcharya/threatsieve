"""After a start the data is incomplete for a few minutes: feeds show "updating", the overview says so."""

import os
import tempfile
import time
import unittest
from unittest import mock

if "THREATSIEVE_VAR" not in os.environ:
    _TMP = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
    os.environ["THREATSIEVE_VAR"] = _TMP.name

from fastapi.testclient import TestClient

from threatsieve import config, db, health, web
from threatsieve.feeds import FEEDS

assert "threatsieve-test-" in str(config.VAR), "tests must not run against the real var/ folder"
db.init()

FEED = next(f for f in FEEDS if f.kind == "native" and not f.needs_key and f.category not in ("allowlist", "reference"))


def set_feeds(last_ok_for):
    """feed_state for every keyless feed: last_ok_for(feed) seconds ago (None = never fetched)."""
    t = db.now()
    with db.session() as con:
        con.execute("DELETE FROM feed_state")
        for f in FEEDS:
            ago = last_ok_for(f)
            if ago is not None:
                last = t - ago
                con.execute(
                    "INSERT INTO feed_state(feed, enabled, last_fetch, last_ok, item_count, last_change) "
                    "VALUES(?,1,?,?,1,?)",
                    (f.id, last, last, last),
                )


def status_of(feed_id):
    return next(r for r in health.feeds_overview() if r["feed"].id == feed_id)["status"]


@mock.patch.object(health, "bot_status", lambda *a, **k: {})
class UpdatingStatusTests(unittest.TestCase):
    def setUp(self):
        health._last_busy = 0.0

    def test_overdue_feed_is_updating_right_after_a_start(self):
        set_feeds(lambda f: 3 * 86400 if f.id == FEED.id else 60)  # this one last delivered 3 days ago
        with mock.patch.object(health, "STARTED", time.time() - 60):
            self.assertEqual(status_of(FEED.id), "updating")

    def test_still_overdue_after_the_window_is_stale(self):
        set_feeds(lambda f: 3 * 86400 if f.id == FEED.id else 60)
        with mock.patch.object(health, "STARTED", time.time() - health.CATCHUP_WINDOW - 60):
            self.assertEqual(status_of(FEED.id), "stale")

    def test_fetched_since_the_start_is_ok(self):
        set_feeds(lambda f: 30)
        with mock.patch.object(health, "STARTED", time.time() - 60):
            self.assertEqual(status_of(FEED.id), "ok")


@mock.patch.object(health, "bot_status", lambda *a, **k: {})
class CatchUpTests(unittest.TestCase):
    def setUp(self):
        health._last_busy = 0.0

    def test_a_dip_between_merge_batches_does_not_end_it(self):
        set_feeds(lambda f: 30)
        t = time.time()
        with mock.patch.object(health, "STARTED", t - 60):
            self.assertIsNotNone(health.catch_up(pending=30000, now=t))  # a burst arrives
            self.assertIsNotNone(health.catch_up(pending=800, now=t + 5))  # dip right after a merge
            self.assertIsNone(health.catch_up(pending=0, now=t + 5 + health.CATCHUP_QUIET))  # quiet: done

    def test_reports_progress_while_feeds_are_overdue(self):
        set_feeds(lambda f: 3 * 86400 if f.id == FEED.id else 30)
        with mock.patch.object(health, "STARTED", time.time() - 60):
            c = health.catch_up(pending=0)
        self.assertIsNotNone(c)
        self.assertEqual(c["total"] - c["done"], 1)

    def test_many_unmerged_events_alone_mean_catching_up(self):
        set_feeds(lambda f: 30)
        with mock.patch.object(health, "STARTED", time.time() - 60):
            self.assertIsNone(health.catch_up(pending=10))
            self.assertIsNotNone(health.catch_up(pending=health.CATCHUP_EVENTS + 1))

    def test_never_after_the_window_or_in_demo_mode(self):
        set_feeds(lambda f: 3 * 86400)
        with mock.patch.object(health, "STARTED", time.time() - health.CATCHUP_WINDOW - 1):
            self.assertIsNone(health.catch_up(pending=10**6))
        with mock.patch.object(health, "STARTED", time.time() - 60), mock.patch.object(config, "DEMO", True):
            self.assertIsNone(health.catch_up(pending=10**6))


@mock.patch.object(health, "bot_status", lambda *a, **k: {})
class BannerTests(unittest.TestCase):
    def setUp(self):
        health._last_busy = 0.0
        self.client = TestClient(web.app, base_url="http://127.0.0.1:8800")

    def test_overview_shows_the_banner_while_catching_up(self):
        set_feeds(lambda f: 3 * 86400 if f.id == FEED.id else 30)
        with mock.patch.object(health, "STARTED", time.time() - 60):
            html = self.client.get("/").text
        self.assertIn("Catching up after the start", html)
        self.assertIn('hx-get="/partials/catchup?shown=1"', html)  # keeps polling
        self.assertNotIn("Nothing new in the last 24 hours", html)

    def test_no_banner_once_complete(self):
        set_feeds(lambda f: 30)
        with mock.patch.object(health, "STARTED", time.time() - 60):
            html = self.client.get("/").text
        self.assertNotIn("Catching up", html)

    def test_poll_says_caught_up_once_then_stops(self):
        set_feeds(lambda f: 30)
        with mock.patch.object(health, "STARTED", time.time() - 60):
            done = self.client.get("/partials/catchup", params={"shown": 1}).text
            quiet = self.client.get("/partials/catchup").text
        self.assertIn("Caught up.", done)
        self.assertNotIn("hx-trigger", done)  # no more polling
        self.assertEqual(quiet.strip(), "")


if __name__ == "__main__":
    unittest.main()
