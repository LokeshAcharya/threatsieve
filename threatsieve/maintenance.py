"""Regular upkeep: rescoring (time decay) and pruning.

The tool is often open for a few minutes only, so "every hour of uptime" may never come. The time each
job last finished is stored in the database (wall clock), and an overdue job runs soon after the start.
Several missed runs count as one.
"""

from __future__ import annotations

import logging
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass

from . import backup, db, store
from .feeds import ARCHIVE_FEEDS

log = logging.getLogger("threatsieve.maintenance")
HOUR, DAY = 3600, 86400

START_DELAY = 20  # seconds: let the GUI load its first pages before background work starts
RETRY_AFTER = 15 * 60  # after a failure, so a broken job does not run on every scheduler pass
YIELD = 0.01  # pause between batches: lets the GUI thread run and other writers in

KEEP_DAYS = 90  # drop an indicator when no feed has listed it for this long
# These sources deliver an item once and never list it again, and date it by the event, not by today. Their
# items are kept this long after we received them (CIRCL's window is 365 days of events).
KEEP_ARCHIVE_DAYS = 400
BACKUP_MAX_AGE = 7 * DAY  # a prune that deletes indicators needs a backup at most this old
AUTO_BACKUPS = 2
DELETE_BATCH = 2000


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


# An indicator can go when nothing has listed it recently and the user has not used it. Received
# time counts, not event time: CIRCL sightings are dated up to a year back on the day they arrive.
# "Recently" is measured from the feed's last good fetch, not from today: after a long break (or while a feed
# is down) nothing was listed because nobody asked. A feed that never comes back expires after twice the time.
_ARCHIVE = ",".join(f"'{f}'" for f in sorted(ARCHIVE_FEEDS))  # constants from feeds.py, not input
_CLOCK = f"""max(:now - {DAY} * {KEEP_DAYS},
    min(:now, coalesce((SELECT last_ok FROM feed_state WHERE feed = s.feed), :now)))"""  # noqa: S608 - fixed text
_EXPIRED = f"""i.last_seen < :cut
    AND NOT EXISTS (SELECT 1 FROM sighting s WHERE s.indicator_id = i.id
                    AND (s.feed LIKE 'enrich:%'
                         OR max(s.last_seen, coalesce(s.collected_at, :now))
                            >= {_CLOCK} - {DAY} * CASE WHEN s.feed IN ({_ARCHIVE})
                                                  THEN {KEEP_ARCHIVE_DAYS} ELSE {KEEP_DAYS} END))
    AND NOT EXISTS (SELECT 1 FROM case_item x WHERE x.type = i.type AND x.value = i.value)
    AND NOT EXISTS (SELECT 1 FROM note x WHERE x.type = i.type AND x.value = i.value)
    AND NOT EXISTS (SELECT 1 FROM watch x WHERE x.value = i.value)
    AND NOT EXISTS (SELECT 1 FROM report_ioc x WHERE x.type = i.type AND x.value = i.value)"""  # noqa: S608 - fixed text


def ensure_backup() -> None:
    newest = max((d.stat().st_mtime for d in backup.listing()), default=0)
    if not 0 <= time.time() - newest < BACKUP_MAX_AGE:
        backup.create("auto")
        backup.keep_newest("auto", AUTO_BACKUPS)


def _prune(step) -> str:
    t = db.now()
    limits = {"now": t, "cut": t - KEEP_DAYS * DAY}
    with db.session() as con:
        with con:
            con.execute("DELETE FROM enrichment WHERE fetched_at < ?", (t - 30 * DAY,))
            con.execute("DELETE FROM quota WHERE day < ?", (time.strftime("%Y-%m-%d", time.gmtime(t - 62 * DAY)),))
            store.prune_history(con)
        step()
        ids = [r[0] for r in con.execute(f"SELECT id FROM indicator i WHERE {_EXPIRED}", limits)]  # noqa: S608 - fixed SQL
        if ids:
            ensure_backup()  # no backup, no deletion: an error here ends the job
        gone = 0
        for k in range(0, len(ids), DELETE_BATCH):
            with con:
                # The condition is checked again: a page may have added the indicator to a case meanwhile.
                for iid in ids[k : k + DELETE_BATCH]:
                    gone += con.execute(
                        f"DELETE FROM indicator AS i WHERE i.id = :id AND {_EXPIRED}",  # noqa: S608 - fixed SQL
                        {**limits, "id": iid},
                    ).rowcount
            step()
    return f"{gone} expired indicators removed"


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
