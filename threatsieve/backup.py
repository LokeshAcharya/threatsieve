"""Back up and restore var/threatsieve.db and var/settings.json.

A backup is a folder var/backups/<kind>-<time>/ (mode 700, files 600: settings.json holds the API keys).
The database is copied with SQLite's online backup, so it is safe while the tool runs; copying the file
by hand is not, because recent writes may still be in the -wal file.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import sqlite3
import time
from pathlib import Path

from . import config

log = logging.getLogger("threatsieve.backup")
DB_FILES = ("threatsieve.db", "threatsieve.db-wal", "threatsieve.db-shm")
NEEDED = {"indicator", "sighting", "meta", "case_file", "note", "watch"}


class BackupError(Exception):
    pass


def folder() -> Path:
    return config.VAR / "backups"


def _private_file(path: Path) -> None:
    os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))


def _write_private(path: Path, data: bytes) -> None:
    _private_file(path)
    path.write_bytes(data)


def _new_dir(kind: str) -> Path:
    base = f"{kind}-{time.strftime('%Y%m%d-%H%M%S')}"
    folder().mkdir(mode=0o700, parents=True, exist_ok=True)
    for n in range(1, 100):
        d = folder() / (base if n == 1 else f"{base}-{n}")
        if not d.exists():
            return d
    raise BackupError("could not find a free backup name")


def check(db_file: Path) -> dict:
    """Raise BackupError unless this is an intact Threatsieve database. Returns row counts."""
    if not db_file.is_file():
        raise BackupError(f"{db_file} not found")
    try:
        con = sqlite3.connect(f"{db_file.resolve().as_uri()}?mode=ro", uri=True)
        try:
            result = con.execute("PRAGMA integrity_check").fetchone()[0]
            if result != "ok":
                raise BackupError(f"{db_file} is damaged: {result[:200]}")
            missing = NEEDED - {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if missing:
                raise BackupError(f"{db_file} is not a Threatsieve database (no {', '.join(sorted(missing))})")
            return {t: con.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in sorted(NEEDED)}  # noqa: S608 - fixed names
        finally:
            con.close()
    except sqlite3.Error as exc:
        raise BackupError(f"{db_file} cannot be read: {exc}") from exc


def create(kind: str = "manual", keys: bool = True) -> Path:
    """Copy the database (and settings) to a new backup folder. The folder gets its final name only when
    the copy is complete and checked, so a backup that is listed is a good one."""
    if not config.DB_PATH.exists():
        raise BackupError("there is no database to back up yet")
    need = config.DB_PATH.stat().st_size
    config.ensure_dirs()
    if shutil.disk_usage(config.VAR).free < need * 1.2:
        raise BackupError(f"not enough free disk space (needs about {need * 1.2 / 1e6:.0f} MB)")
    final = _new_dir(kind)
    tmp = final.with_name("." + final.name + ".partial")
    tmp.mkdir(mode=0o700)
    try:
        _private_file(tmp / "threatsieve.db")
        src, dst = sqlite3.connect(config.DB_PATH, timeout=30), sqlite3.connect(tmp / "threatsieve.db")
        try:
            src.backup(dst)  # all pages in one step: a consistent snapshot; in WAL mode writers continue
            dst.execute("PRAGMA journal_mode=DELETE")  # one self-contained file; db.connect() turns WAL on again
        finally:
            dst.close()
            src.close()
        check(tmp / "threatsieve.db")
        if keys and config.SETTINGS_FILE.exists():
            _write_private(tmp / "settings.json", config.SETTINGS_FILE.read_bytes())
        tmp.rename(final)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    log.info("backup written to %s", final)
    return final


def listing(kind: str = "") -> list[Path]:
    """Finished backups, oldest first."""
    found = [d for d in folder().glob(f"{kind}*-*") if (d / "threatsieve.db").is_file()]
    return sorted(found, key=lambda d: (d.stat().st_mtime, d.name))


def keep_newest(kind: str, n: int) -> None:
    """Only ever called for automatic backups; manual ones are the user's to delete."""
    for old in listing(kind)[:-n]:
        shutil.rmtree(old)


def tool_running() -> bool:
    for name in ("threatsieve.pid", "threatsieve-supervisor.pid"):
        try:
            os.kill(int((config.VAR / name).read_text()), 0)
            return True
        except PermissionError:
            return True
        except (OSError, ValueError):
            continue
    return False


def restore(source: Path) -> Path | None:
    """Replace the database (and settings, if the backup has them) with a backup.
    The current files are moved to a before-restore-… folder first. Returns that folder."""
    if tool_running():
        raise BackupError("Threatsieve is running. Stop it first: ./threatsieve.sh stop")
    source = Path(source)
    src_db = source / "threatsieve.db" if source.is_dir() else source
    check(src_db)
    settings = src_db.parent / "settings.json" if source.is_dir() else None
    if settings and settings.is_file():
        try:
            json.loads(settings.read_bytes())
        except ValueError as exc:
            raise BackupError(f"{settings} is not valid JSON") from exc
    config.ensure_dirs()
    new = config.VAR / "threatsieve.db.restoring"
    new.unlink(missing_ok=True)
    _private_file(new)
    try:
        a, b = sqlite3.connect(f"{src_db.resolve().as_uri()}?mode=ro", uri=True), sqlite3.connect(new)
        try:
            a.backup(b)
            b.execute("PRAGMA journal_mode=DELETE")
        finally:
            b.close()
            a.close()
        check(new)
    except BaseException:
        new.unlink(missing_ok=True)
        raise
    # Move database, -wal and -shm together: a -wal left next to another database corrupts it.
    # A move also works when the current database is damaged, which is when a restore is needed most.
    old = None
    if config.DB_PATH.exists():
        old = _new_dir("before-restore")
        old.mkdir(mode=0o700)
        for name in DB_FILES:
            if (config.VAR / name).exists():
                (config.VAR / name).rename(old / name)
        if config.SETTINGS_FILE.exists():
            _write_private(old / "settings.json", config.SETTINGS_FILE.read_bytes())
    new.replace(config.DB_PATH)
    if settings and settings.is_file():
        tmp = config.SETTINGS_FILE.with_suffix(".tmp")
        tmp.unlink(missing_ok=True)
        _write_private(tmp, settings.read_bytes())
        tmp.replace(config.SETTINGS_FILE)
    log.info("restored %s", src_db)
    return old
