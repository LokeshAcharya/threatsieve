"""Backup and restore, each test in its own data folder."""

import os
import sqlite3
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

if "THREATSIEVE_VAR" not in os.environ:
    _TMP = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
    os.environ["THREATSIEVE_VAR"] = _TMP.name

from threatsieve import backup, config, db

assert "threatsieve-test-" in str(config.VAR), "tests must not run against the real var/ folder"


def mode(p):
    return stat.S_IMODE(p.stat().st_mode)


class BackupTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
        self.addCleanup(tmp.cleanup)
        self.var = Path(tmp.name)
        for name, value in (
            ("VAR", self.var),
            ("DB_PATH", self.var / "threatsieve.db"),
            ("EVENTS_DB", self.var / "intelmq-events.db"),
            ("SETTINGS_FILE", self.var / "settings.json"),
            ("LOG_DIR", self.var / "log"),
            ("CACHE_DIR", self.var / "cache"),
            ("INTELMQ_ROOT", self.var / "intelmq"),
        ):
            p = mock.patch.object(config, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.con = db.connect(config.DB_PATH)
        self.addCleanup(self.con.close)
        self.con.executescript(db.SCHEMA)
        config.save_settings({"keys": {"otx": "not-a-real-key"}})
        self.note("one")

    def note(self, text):
        with self.con:
            self.con.execute("INSERT INTO note(type,value,ts,text) VALUES('ip','192.0.2.1',1,?)", (text,))

    def notes(self, path=None):
        con = sqlite3.connect(path or config.DB_PATH)
        try:
            return [r[0] for r in con.execute("SELECT text FROM note ORDER BY id")]
        finally:
            con.close()

    def test_includes_writes_that_are_still_in_the_wal(self):
        self.assertGreater((self.var / "threatsieve.db-wal").stat().st_size, 0)
        d = backup.create()
        self.assertEqual(self.notes(d / "threatsieve.db"), ["one"])
        self.assertEqual([f.name for f in d.iterdir() if "wal" in f.name or "shm" in f.name], [])

    def test_files_are_private(self):
        d = backup.create()
        self.assertEqual((mode(d), mode(d / "threatsieve.db"), mode(d / "settings.json")), (0o700, 0o600, 0o600))
        self.assertFalse((backup.create(keys=False) / "settings.json").exists())

    def test_restore_brings_back_the_old_data_and_keeps_the_current(self):
        d = backup.create()
        self.note("two")
        config.save_settings({"keys": {"otx": "changed"}})
        old = backup.restore(d)  # self.con still has a -wal open here, as after a crash
        self.assertEqual(self.notes(), ["one"])
        self.assertEqual(config.api_key("otx"), "not-a-real-key")
        self.assertEqual(mode(config.SETTINGS_FILE), 0o600)
        self.con.close()
        self.assertEqual(self.notes(old / "threatsieve.db"), ["one", "two"])

    def test_restore_works_when_the_current_database_is_damaged(self):
        d = backup.create()
        self.con.close()
        config.DB_PATH.write_bytes(b"garbage" * 1000)
        backup.restore(d)
        self.assertEqual(self.notes(), ["one"])

    def test_restore_on_a_fresh_folder(self):
        d = backup.create()
        fresh = self.var / "fresh"
        with mock.patch.multiple(
            config, VAR=fresh, DB_PATH=fresh / "threatsieve.db", SETTINGS_FILE=fresh / "settings.json"
        ):
            self.assertIsNone(backup.restore(d))
            self.assertEqual(self.notes(), ["one"])

    def test_refuses_a_bad_backup_and_changes_nothing(self):
        bad = self.var / "bad"
        bad.mkdir()
        (bad / "threatsieve.db").write_bytes(b"not a database" * 100)
        with self.assertRaises(backup.BackupError):
            backup.restore(bad)
        self.assertEqual(self.notes(), ["one"])

    def test_refuses_while_the_tool_runs(self):
        d = backup.create()
        (self.var / "threatsieve.pid").write_text(str(os.getpid()))
        with self.assertRaisesRegex(backup.BackupError, "running"):
            backup.restore(d)

    def test_a_failed_copy_leaves_no_backup_behind(self):
        with mock.patch.object(backup, "check", side_effect=backup.BackupError("damaged")):
            self.assertRaises(backup.BackupError, backup.create)
        self.assertEqual(list(backup.folder().iterdir()), [])

    def test_rotation_only_touches_automatic_backups(self):
        manual = backup.create()
        autos = [backup.create("auto") for _ in range(3)]
        backup.keep_newest("auto", 2)
        self.assertEqual(backup.listing("auto"), autos[1:])
        self.assertTrue(manual.exists())


if __name__ == "__main__":
    unittest.main()
