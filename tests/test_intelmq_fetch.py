"""IntelMQ collectors run when their feed is due, not on every start of the tool."""

import os
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

if "THREATSIEVE_VAR" not in os.environ:
    _TMP = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
    os.environ["THREATSIEVE_VAR"] = _TMP.name

from threatsieve import config, db, health, intelmq_conf, intelmq_fetch
from threatsieve.feeds import FEEDS

assert "threatsieve-test-" in str(config.VAR), "tests must not run against the real var/ folder"
db.init()
intelmq_fetch.log.disabled = True

HOUR = 3600
ALL = [f.id for f in FEEDS if f.kind == "intelmq" and f.enabled]
DROP = "spamhaus-drop"  # every 12 hours


class FetchTests(unittest.TestCase):
    def setUp(self):
        self.t = db.now()
        self.ctl = mock.Mock(return_value=SimpleNamespace(returncode=0, stdout="", stderr=""))
        for p in (mock.patch.object(db, "now", lambda: self.t), mock.patch.object(intelmq_conf, "ctl", self.ctl)):
            p.start()
            self.addCleanup(p.stop)
        self.log = config.INTELMQ_ROOT / "var" / "log" / f"{DROP}-collector.log"
        self.log.parent.mkdir(parents=True, exist_ok=True)
        self.clean()
        self.addCleanup(self.clean)

    def clean(self):
        self.log.unlink(missing_ok=True)
        with db.session() as con:
            con.execute("DELETE FROM feed_state")
            con.execute("DELETE FROM meta WHERE key LIKE 'imq-start:%'")

    def downloaded(self):
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.t))
        with self.log.open("a") as fh:
            fh.write(f"{stamp},123 - {DROP}-collector - INFO - Report downloaded (12B).\n")

    def test_restarts_do_not_download_again(self):
        """13 starts within an hour (as in the logs of 22 December) used to mean 13 downloads."""
        started = []
        for _ in range(13):
            started += intelmq_fetch.start_due()
            self.downloaded()
            self.t += 270
        self.assertEqual(sorted(started), sorted(ALL))

    def test_every_interval_while_it_works(self):
        intelmq_fetch.start_due()
        self.downloaded()
        self.t += 12 * HOUR - 1
        self.assertNotIn(DROP, intelmq_fetch.start_due())
        self.t += 1
        self.assertIn(DROP, intelmq_fetch.start_due())

    def test_a_failed_download_is_tried_again_after_an_hour_not_earlier(self):
        intelmq_fetch.start_due()
        self.t += HOUR - 1
        self.assertNotIn(DROP, intelmq_fetch.start_due())
        self.t += 1
        self.assertIn(DROP, intelmq_fetch.start_due())

    def test_fetch_now_respects_the_hour_too(self):
        self.assertEqual(health.fetch_now(DROP), "download started")
        self.t += 1800
        self.assertIn("possible again in 31 min", health.fetch_now(DROP))
        self.assertEqual(self.ctl.call_count, 1)

    def test_a_collector_that_is_done_at_once_is_not_an_error(self):
        for out, text in (
            ('"disabled"\n', "download started"),
            ('"stopped"\n', "collector did not start; see the log"),
        ):
            self.ctl.return_value = SimpleNamespace(returncode=1, stdout=out, stderr="")
            self.assertEqual(intelmq_fetch.start(DROP), text)
            self.t += HOUR

    def test_upgrade_uses_the_last_events_as_the_last_download(self):
        with db.session() as con:
            con.execute("INSERT INTO feed_state(feed,last_fetch,last_ok) VALUES(?,?,?)", (DROP, self.t - HOUR, 1))
        self.assertNotIn(DROP, intelmq_fetch.start_due())

    def test_disabled_feeds_stay_off(self):
        with db.session() as con:
            con.execute("INSERT INTO feed_state(feed,enabled) VALUES(?,0)", (DROP,))
        self.assertNotIn(DROP, intelmq_fetch.start_due())

    def test_runtime_starts_no_collector_with_the_botnet(self):
        rt = intelmq_conf.build_runtime()
        for bot, conf in rt.items():
            if bot.endswith("-collector"):
                self.assertEqual((conf["enabled"], conf["run_mode"]), (False, "scheduled"), bot)
            elif bot != "global":
                self.assertEqual((conf["enabled"], conf["run_mode"]), (True, "continuous"), bot)

    def test_a_dead_parser_shows_on_its_feeds(self):
        with (
            mock.patch.object(health, "bot_status", return_value={"spamhaus-parser": "stopped"}),
        ):
            rows = {r["feed"].id: r["status"] for r in health.feeds_overview()}
        self.assertEqual(rows[DROP], "error")
        self.assertNotEqual(rows["cins-army"], "error")


if __name__ == "__main__":
    unittest.main()
