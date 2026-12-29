"""Maintenance: overdue jobs run after a restart, and pruning goes by received time, not event time."""

import os
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

if "THREATSIEVE_VAR" not in os.environ:
    _TMP = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
    os.environ["THREATSIEVE_VAR"] = _TMP.name

from threatsieve import app, backup, collectors, config, db, intelmq_conf, maintenance, scoring, store

assert "threatsieve-test-" in str(config.VAR), "tests must not run against the real var/ folder"
db.init()

DAY = 86400
TABLES = ("indicator", "case_file", "note", "watch", "report", "score_history", "feed_state")


class Base(unittest.TestCase):
    def setUp(self):
        self.clean()
        self.addCleanup(self.clean)
        for p in (mock.patch.object(maintenance, "YIELD", 0), mock.patch.object(backup, "create")):
            m = p.start()
            self.addCleanup(p.stop)
        self.backup = m

    def clean(self):
        maintenance._failed.clear()
        with db.session() as con:
            for t in TABLES:
                con.execute(f"DELETE FROM {t}")  # noqa: S608 - fixed names
            con.execute("DELETE FROM meta WHERE key LIKE 'job:%' OR key LIKE 'circl:%'")

    def seen(self, value, feed, age_days, collected_days=None, type_="ip"):
        t = db.now()
        with db.session() as con:
            iid = store.upsert_indicator(con, type_, value, t - age_days * DAY)
            collected = None if collected_days is None else t - collected_days * DAY
            store.upsert_sighting(con, iid, feed, "attack", t - age_days * DAY, {}, collected=collected)
        return iid

    def values(self):
        with db.session() as con:
            return {r[0] for r in con.execute("SELECT value FROM indicator")}

    def finished(self, name, ago):
        with db.session() as con:
            db.set_meta(con, f"job:{name}", db.now() - ago)


class ScheduleTests(Base):
    def test_first_run_is_overdue_even_right_after_boot(self):
        with mock.patch.object(time, "monotonic", return_value=5.0):  # 5 s after boot
            self.assertEqual(maintenance.run_due(), ["prune", "rescore"])
            self.assertEqual(maintenance.run_due(), [])  # and only once

    def test_short_sessions_add_up(self):
        """Ten 5-minute sessions, 30 minutes apart: the old timers never fired in this pattern."""
        t, ran = db.now(), []
        for i in range(10):
            maintenance._failed.clear()  # a new process
            with mock.patch.object(db, "now", return_value=t + i * 1800):
                ran += maintenance.run_due()
        self.assertEqual(ran.count("rescore"), 5)
        self.assertEqual(ran.count("prune"), 1)

    def test_a_clock_that_was_wrong_does_not_block_a_job(self):
        self.finished("rescore", -3650 * DAY)
        self.finished("prune", 0)
        self.assertEqual(maintenance.run_due(), ["rescore"])

    def test_a_failure_is_retried_later_and_does_not_stop_the_others(self):
        boom = maintenance.Job("prune", 3600, mock.Mock(side_effect=RuntimeError("disk")))
        with mock.patch.object(maintenance, "JOBS", (boom, maintenance.JOBS[1])):
            with self.assertLogs("threatsieve.maintenance", "ERROR"):
                self.assertEqual(maintenance.run_due(), ["rescore"])
            maintenance.run_due()
            self.assertEqual(boom.run.call_count, 1)  # not on every 15 s pass
            maintenance._failed["prune"] -= maintenance.RETRY_AFTER
            with self.assertLogs("threatsieve.maintenance", "ERROR"):
                maintenance.run_due()
            self.assertEqual(boom.run.call_count, 2)

    def test_shutdown_stops_between_batches_and_the_job_runs_again(self):
        for i in range(2000):
            self.seen(f"198.51.{i // 250}.{i % 250}", "cins-army", 1)
        stop = threading.Event()
        self.finished("prune", 0)
        self.assertEqual(maintenance.run_due(stop, wait=lambda s: stop.set()), [])
        with db.session() as con:
            scored = con.execute("SELECT count(*) FROM indicator WHERE score>0").fetchone()[0]
        self.assertEqual(scored, 1800)  # two batches of 900 are already saved
        self.assertEqual(maintenance.run_due(), ["rescore"])

    def test_other_writers_get_in_during_a_rescore(self):
        for i in range(1000):
            self.seen(f"198.51.{i // 250}.{i % 250}", "cins-army", 1)
        self.finished("prune", 0)
        written = []

        def gui_write(_):
            with db.session() as con:
                con.execute("PRAGMA busy_timeout=0")
                con.execute("INSERT INTO note(type,value,ts,text) VALUES('ip','192.0.2.9',1,'x')")
            written.append(1)

        maintenance.run_due(wait=gui_write)
        self.assertTrue(written)

    def test_the_scheduler_runs_maintenance(self):
        app._stop.clear()
        self.addCleanup(app._stop.clear)
        done = SimpleNamespace(returncode=0, stdout="", stderr="")
        with (
            mock.patch.object(maintenance, "START_DELAY", -1),
            mock.patch.object(maintenance, "run_due") as run_due,
            mock.patch.object(intelmq_conf, "ctl", return_value=done),  # never start a real bot from a test
            mock.patch.object(collectors, "due", side_effect=lambda *_: app._stop.set()),  # ends the first pass
        ):
            app.scheduler()
        run_due.assert_called_once()


class PruneTests(Base):
    def prune(self):
        return maintenance._prune(lambda: None)

    def test_old_events_received_recently_are_kept(self):
        self.seen("192.0.2.1", "circl-osint", 600, collected_days=2)
        self.seen("192.0.2.2", "blog-reports", 300, collected_days=399)
        self.seen("192.0.2.3", "circl-osint", 700, collected_days=401)
        self.seen("192.0.2.4", "cins-army", 91)
        self.seen("192.0.2.5", "cins-army", 89)
        self.prune()
        self.assertEqual(self.values(), {"192.0.2.1", "192.0.2.2", "192.0.2.5"})

    def test_after_a_long_break_nothing_goes_before_the_feeds_were_asked_again(self):
        self.seen("192.0.2.1", "cins-army", 101)
        self.seen("192.0.2.2", "cins-army", 101)
        with db.session() as con:
            con.execute("INSERT INTO feed_state(feed,last_ok) VALUES('cins-army',?)", (db.now() - 101 * DAY,))
        self.prune()
        self.assertEqual(self.values(), {"192.0.2.1", "192.0.2.2"})
        self.seen("192.0.2.1", "cins-army", 0)  # the first fetch after the break still lists one of them
        with db.session() as con:
            con.execute("UPDATE feed_state SET last_ok=?", (db.now(),))
        self.prune()
        self.assertEqual(self.values(), {"192.0.2.1"})

    def test_a_feed_that_never_comes_back_expires_too(self):
        self.seen("192.0.2.1", "cins-army", 181)
        with db.session() as con:
            con.execute("INSERT INTO feed_state(feed,last_ok) VALUES('cins-army',?)", (db.now() - 181 * DAY,))
        self.prune()
        self.assertEqual(self.values(), set())

    def test_every_archive_collector_records_the_received_time(self):
        """Through the real CIRCL collector: an event from 200 days ago must survive the next prune."""
        ts = db.now() - 200 * DAY
        event = {
            "Event": {"date": "2026-06-01", "Attribute": [{"type": "ip-dst", "to_ids": True, "value": "192.0.2.7"}]}
        }

        def answer(request):
            manifest = {"11111111-1111-4111-8111-111111111111": {"timestamp": str(ts), "info": "test"}}
            return collectors.httpx.Response(
                200, json=manifest if request.url.path.endswith("manifest.json") else event
            )

        client = collectors.httpx.Client(transport=collectors.httpx.MockTransport(answer))
        with (
            mock.patch.object(collectors.httpx, "Client", return_value=client),
            mock.patch.object(store.ioc, "is_public_ip", return_value=True),
        ):
            self.assertEqual(collectors.run("circl-osint")["items"], 1)
        with db.session() as con:
            s = con.execute("SELECT last_seen, collected_at FROM sighting WHERE feed='circl-osint'").fetchone()
        self.assertEqual(s["last_seen"], ts)  # the score still fades from the event date
        self.assertGreater(s["collected_at"], db.now() - 60)
        self.prune()
        self.assertEqual(self.values(), {"192.0.2.7"})

    def test_things_the_user_works_with_are_kept(self):
        for n in range(1, 6):
            self.seen(f"192.0.2.{n}", "cins-army", 500)
        with db.session() as con:
            con.execute("INSERT INTO case_file(id,title,created,updated,uuid) VALUES(1,'c',1,1,'u')")
            con.execute("INSERT INTO case_item(case_id,type,value,added) VALUES(1,'ip','192.0.2.1',1)")
            con.execute("INSERT INTO note(type,value,ts,text) VALUES('ip','192.0.2.2',1,'n')")
            con.execute("INSERT INTO watch(value,type,added) VALUES('192.0.2.3','ip',1)")
            con.execute("INSERT INTO report(id,source,title,link,published,fetched_at) VALUES(1,'s','t','l',1,1)")
            con.execute("INSERT INTO report_ioc VALUES(1,'ip','192.0.2.4')")
        self.prune()
        self.assertEqual(self.values(), {f"192.0.2.{n}" for n in range(1, 5)})

    def test_sightings_expire_when_they_no_longer_count(self):
        t = db.now()
        with db.session() as con:
            ids = {}
            for type_, value in (("ip", "192.0.2.1"), ("cidr", "198.51.100.0/24"), ("md5", "0" * 32)):
                ids[type_] = store.upsert_indicator(con, type_, value, t)
                store.upsert_sighting(con, ids[type_], "firehol-level1", "attack", t, {})
                store.upsert_sighting(con, ids[type_], "cins-army", "attack", t - 200 * DAY, {})
                store.upsert_sighting(con, ids[type_], "enrich:otx", "attack", t - 400 * DAY, {"weight": 60})
            store.rescore(con, list(ids.values()))
            before = dict(con.execute("SELECT type, score FROM indicator").fetchall())
        self.prune()
        with db.session() as con:
            left = {
                k: {r[0] for r in con.execute("SELECT feed FROM sighting WHERE indicator_id=?", (i,))}
                for k, i in ids.items()
            }
            after = dict(con.execute("SELECT type, score FROM indicator").fetchall())
        self.assertEqual(left["ip"], {"firehol-level1"})  # 90 days
        self.assertEqual(left["cidr"], {"firehol-level1", "cins-army"})  # fades slowly: 315 days
        self.assertEqual(left["md5"], {"firehol-level1", "cins-army"})  # 365 days
        self.assertLessEqual(abs(before["ip"] - after["ip"]), 1)  # nobody sees a jump
        self.assertLess(after["md5"], before["md5"])  # rescored: the old lookup kept its full weight

    def test_expiry_costs_less_than_one_point(self):
        for type_, days in maintenance.KEEP_BY_TYPE.items():
            self.assertLess(100 * scoring.freshness(type_, "tor-exits", 0, days * DAY), 1.01, type_)

    def test_no_backup_no_deletion(self):
        self.seen("192.0.2.4", "cins-army", 91)
        self.backup.side_effect = backup.BackupError("disk full")
        with self.assertRaises(backup.BackupError):
            self.prune()
        self.assertEqual(self.values(), {"192.0.2.4"})

    def test_no_backup_is_made_when_nothing_expires(self):
        self.seen("192.0.2.5", "cins-army", 1)
        self.prune()
        self.backup.assert_not_called()


class CompactTests(Base):
    def setUp(self):
        super().setUp()
        self.path = config.VAR / "space.db"
        self.addCleanup(self.path.unlink, missing_ok=True)
        con = db.connect(self.path)
        with con:
            con.execute("CREATE TABLE x(a)")
            con.executemany("INSERT INTO x VALUES(?)", [(b"x" * 1000,)] * 3000)
        with con:
            con.execute("DELETE FROM x WHERE rowid > 100")
        con.close()
        self.size = self.path.stat().st_size

    def test_empty_space_is_returned_once(self):
        with mock.patch.object(maintenance, "COMPACT_MIN", 1000):
            self.assertTrue(maintenance.compact(self.path))
            self.assertLess(self.path.stat().st_size, self.size / 10)
            self.assertFalse(maintenance.compact(self.path))
        with db.session(self.path) as con:
            self.assertEqual(con.execute("SELECT count(*) FROM x").fetchone()[0], 100)

    def test_a_little_empty_space_or_a_busy_file_is_left_alone(self):
        self.assertFalse(maintenance.compact(self.path))  # under COMPACT_MIN
        con = db.connect(self.path)
        self.addCleanup(con.close)
        con.execute("BEGIN IMMEDIATE")
        with mock.patch.object(maintenance, "COMPACT_MIN", 1000), self.assertLogs("threatsieve.maintenance", "WARNING"):
            self.assertFalse(maintenance.compact(self.path))

    def test_a_big_prune_compacts_at_the_next_start(self):
        for i in range(20):
            self.seen(f"192.0.2.{i}", "cins-army", 500)
        with mock.patch.object(maintenance, "BIG_PRUNE", 20):
            maintenance._prune(lambda: None)
        with mock.patch.object(maintenance, "compact", wraps=maintenance.compact) as m:
            maintenance.before_start()
            maintenance.before_start()
        self.assertEqual([c.kwargs["force"] for c in m.call_args_list if c.kwargs], [True, False])

    def test_old_download_files_are_removed(self):
        cache = config.VAR / "cache"
        cache.mkdir(exist_ok=True)
        (cache / "tranco.bin").write_bytes(b"x")
        maintenance.before_start()
        self.assertEqual(list(cache.iterdir()), [])


class MigrationTests(Base):
    def test_older_database_gets_received_times(self):
        self.seen("192.0.2.1", "circl-osint", 300)
        self.seen("192.0.2.2", "cins-army", 10)
        with db.session() as con:
            con.execute("ALTER TABLE sighting DROP COLUMN collected_at")
        db.init()
        db.init()  # running it again changes nothing
        with db.session() as con:
            got = dict(con.execute("SELECT feed, collected_at FROM sighting").fetchall())
        self.assertAlmostEqual(got["circl-osint"], db.now(), delta=5)
        self.assertAlmostEqual(got["cins-army"], db.now() - 10 * DAY, delta=5)


if __name__ == "__main__":
    unittest.main()
