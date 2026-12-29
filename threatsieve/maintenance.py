"""Regular upkeep: rescoring (time decay) and pruning.

The tool is often open for a few minutes only, so "every hour of uptime" may never come. The time each
job last finished is stored in the database (wall clock), and an overdue job runs soon after the start.
Several missed runs count as one.
"""

from __future__ import annotations

import logging
import shutil
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass

from . import backup, config, db, store
from .feeds import ARCHIVE_FEEDS
from .scoring import HALF_LIFE_DAYS

log = logging.getLogger("threatsieve.maintenance")
HOUR, DAY = 3600, 86400

START_DELAY = 20  # seconds: let the GUI load its first pages before background work starts
RETRY_AFTER = 15 * 60  # after a failure, so a broken job does not run on every scheduler pass
YIELD = 0.01  # pause between batches: lets the GUI thread run and other writers in

# A sighting is dropped when it no longer matters: after 7 half-lives it adds less than 1 point of 100.
KEEP_DAYS = 90  # never less than this
KEEP_DAYS_NO_DECAY = 365  # hashes keep their full weight, so they need a limit of their own
KEEP_BY_TYPE = {t: max(KEEP_DAYS, 7 * half) for t, half in HALF_LIFE_DAYS.items()}
# These sources deliver an item once and never list it again, and date it by the event, not by today. Their
# items are kept this long after we received them (CIRCL's window is 365 days of events).
KEEP_ARCHIVE_DAYS = 400
BACKUP_MAX_AGE = 7 * DAY  # a prune that deletes indicators needs a backup at most this old
AUTO_BACKUPS = 2
DELETE_BATCH = 2000
COMPACT_SHARE = 0.25  # rewrite a database file at start when at least this much of it is empty
COMPACT_MIN = 8_000_000  # bytes
BIG_PRUNE = 10_000  # rows; after deleting this many, compact at the next start


class Stopped(Exception):
    """The tool is shutting down: the job is not marked as done and runs again after the next start."""


@dataclass(frozen=True)
class Job:
    name: str
    every: int
    run: Callable[[Callable[[], None]], str]  # gets a "between batches" function, returns a log line


def _rescore(step) -> str:
    with db.session() as con:
        n = store.rescore(con, step=step)
    return f"{n} indicators changed"


# Retention goes by received time, not event time: CIRCL sightings are dated up to a year back on the day
# they arrive. Age is measured from the feed's last good fetch, not from today: after a long break (or while a
# feed is down) nothing was listed because nobody asked. A feed that never comes back gets KEEP_DAYS extra.
# The SQL is built from constants in feeds.py and scoring.py, never from input.
_ARCHIVE = ",".join(f"'{f}'" for f in sorted(ARCHIVE_FEEDS))
_KEEP = f"""CASE WHEN s.feed IN ({_ARCHIVE}) THEN {KEEP_ARCHIVE_DAYS} ELSE CASE i.type
    {" ".join(f"WHEN '{t}' THEN {d}" for t, d in KEEP_BY_TYPE.items())} ELSE {KEEP_DAYS_NO_DECAY} END END"""
_CLOCK = f"""max(:now - {DAY} * {KEEP_DAYS},
    min(:now, coalesce((SELECT last_ok FROM feed_state WHERE feed = s.feed), :now)))"""  # noqa: S608 - fixed text
_ALIVE = f"max(s.last_seen, coalesce(s.collected_at, :now)) >= {_CLOCK} - {DAY} * {_KEEP}"
_UNUSED = """NOT EXISTS (SELECT 1 FROM case_item x WHERE x.type = i.type AND x.value = i.value)
    AND NOT EXISTS (SELECT 1 FROM note x WHERE x.type = i.type AND x.value = i.value)
    AND NOT EXISTS (SELECT 1 FROM watch x WHERE x.value = i.value)
    AND NOT EXISTS (SELECT 1 FROM report_ioc x WHERE x.type = i.type AND x.value = i.value)"""
_DEAD_INDICATOR = f"""i.last_seen < :now - {DAY} * {KEEP_DAYS} AND {_UNUSED}
    AND NOT EXISTS (SELECT 1 FROM sighting s WHERE s.indicator_id = i.id AND {_ALIVE})"""  # noqa: S608 - fixed text
# Single old sightings of an indicator that other feeds still list.
_DEAD_SIGHTINGS = f"""SELECT s.indicator_id, s.feed FROM sighting s JOIN indicator i ON i.id = s.indicator_id
    WHERE NOT ({_ALIVE}) AND {_UNUSED}"""  # noqa: S608 - fixed text


def ensure_backup() -> None:
    newest = max((d.stat().st_mtime for d in backup.listing()), default=0)
    if not 0 <= time.time() - newest < BACKUP_MAX_AGE:
        backup.create("auto")
        backup.keep_newest("auto", AUTO_BACKUPS)


def _batches(rows: list):
    return (rows[k : k + DELETE_BATCH] for k in range(0, len(rows), DELETE_BATCH))


def _prune(step) -> str:
    t = db.now()
    with db.session() as con:
        with con:
            con.execute("DELETE FROM enrichment WHERE fetched_at < ?", (t - 30 * DAY,))
            con.execute("DELETE FROM quota WHERE day < ?", (time.strftime("%Y-%m-%d", time.gmtime(t - 62 * DAY)),))
            store.prune_history(con)
        step()
        now = {"now": t}
        dead = [r[0] for r in con.execute(f"SELECT id FROM indicator i WHERE {_DEAD_INDICATOR}", now)]  # noqa: S608 - fixed SQL
        if dead or con.execute(_DEAD_SIGHTINGS + " LIMIT 1", now).fetchone():
            ensure_backup()  # no backup, no deletion: an error here ends the job
        gone = 0
        for chunk in _batches(dead):
            with con:
                # The condition is checked again: a page may have added the indicator to a case meanwhile.
                for iid in chunk:
                    gone += con.execute(
                        f"DELETE FROM indicator AS i WHERE i.id = :id AND {_DEAD_INDICATOR}",  # noqa: S608 - fixed SQL
                        {**now, "id": iid},
                    ).rowcount
            step()
        old = [tuple(r) for r in con.execute(_DEAD_SIGHTINGS, now)]
        for chunk in _batches(old):
            with con:
                con.executemany("DELETE FROM sighting WHERE indicator_id=? AND feed=?", chunk)
                store.rescore(con, sorted({r[0] for r in chunk}))
            step()
        con.execute("PRAGMA optimize=0x10002")  # planner statistics for tables that changed a lot; bounded work
        if gone + len(old) >= BIG_PRUNE:
            # Scattered deletes leave pages half empty instead of free, so the free-page count does not show them.
            with con:
                db.set_meta(con, "compact", 1)
    return f"{gone} expired indicators and {len(old)} old sightings removed"


def compact(path, force: bool = False) -> bool:
    """VACUUM a database file with much empty space. Only while nothing else uses it (before_start)."""
    if not path.exists():
        return False
    con = sqlite3.connect(path, timeout=1, isolation_level=None)
    try:
        pages, free, size = (
            con.execute(f"PRAGMA {p}").fetchone()[0] for p in ("page_count", "freelist_count", "page_size")
        )
        if not force and (free * size < COMPACT_MIN or free < pages * COMPACT_SHARE):
            return False
        # VACUUM writes a full copy, and in WAL mode a second one to the -wal file.
        if shutil.disk_usage(path.parent).free < 2.5 * (pages - free) * size:
            log.warning("not enough free disk space to compact %s", path.name)
            return False
        t0 = time.monotonic()
        con.execute("VACUUM")
        log.info("compacted %s: %.0f MB freed (%.1f s)", path.name, free * size / 1e6, time.monotonic() - t0)
        return True
    except sqlite3.OperationalError as exc:  # in use or no space: nothing is lost, the next start tries again
        log.warning("could not compact %s: %s", path.name, exc)
        return False
    finally:
        con.close()


def before_start() -> None:
    """Run by threatsieve.sh before IntelMQ and the GUI start, when nothing else has the files open."""
    compact(config.EVENTS_DB)
    if config.DB_PATH.exists():
        with db.session() as con:
            db.prepare(con)
            wanted = db.get_meta(con, "compact") is not None
        if compact(config.DB_PATH, force=wanted):
            with db.session() as con:
                con.execute("DELETE FROM meta WHERE key='compact'")
    # Older versions kept every downloaded file and never read them again.
    for f in (config.VAR / "cache").glob("*.bin"):
        f.unlink(missing_ok=True)


JOBS = (Job("prune", 6 * HOUR, _prune), Job("rescore", HOUR, _rescore))  # prune first: less to rescore
_failed: dict[str, float] = {}  # job -> monotonic time of the last failure in this process


def due(con: sqlite3.Connection, job: Job, now: int) -> bool:
    last = int(db.get_meta(con, f"job:{job.name}") or 0)
    # A time in the future means the clock was wrong once. Waiting for it could take years.
    return now - last >= job.every or last > now + 60


def run_due(stop=None, wait=time.sleep) -> list[str]:
    """Run every overdue job once. stop: threading.Event that ends a job between two batches."""

    def step() -> None:
        if stop is not None and stop.is_set():
            raise Stopped
        wait(YIELD)

    done = []
    for job in JOBS:
        # Elapsed time inside one process: the monotonic clock is right here (and only here).
        if time.monotonic() - _failed.get(job.name, float("-inf")) < RETRY_AFTER:
            continue
        with db.session() as con:
            if not due(con, job, db.now()):
                continue
        t0 = time.monotonic()
        try:
            result = job.run(step)
        except Stopped:
            log.info("%s interrupted by shutdown; it runs again after the next start", job.name)
            break
        except Exception:  # one broken job must not stop the feeds or the other jobs
            log.exception("%s failed; next try in %s min", job.name, RETRY_AFTER // 60)
            _failed[job.name] = time.monotonic()
            continue
        _failed.pop(job.name, None)
        with db.session() as con:
            db.set_meta(con, f"job:{job.name}", db.now())
        log.info("%s: %s (%.1f s)", job.name, result, time.monotonic() - t0)
        done.append(job.name)
    return done
