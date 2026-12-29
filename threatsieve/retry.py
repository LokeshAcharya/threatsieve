"""Items of a feed (one article, one event) that could not be downloaded and are tried again later.

A feed's bookmark ("newest item seen") moves on even when one item failed. Without this list that item
would never be asked for again.
"""

from __future__ import annotations

import json
import logging

from . import db

log = logging.getLogger("threatsieve.retry")
HOUR = 3600
MAX_TRIES = 8  # waits of 1, 2, 4, 8, 16, 24, 24 h: about three days


def add(con, feed: str, key: str, data: dict, error: str) -> None:
    """Record a failure (first or repeated). Gives up after MAX_TRIES."""
    row = con.execute("SELECT tries FROM retry_item WHERE feed=? AND key=?", (feed, key)).fetchone()
    tries = (row[0] if row else 0) + 1
    if tries >= MAX_TRIES:
        log.warning("%s: giving up on %s after %s tries (%s)", feed, key, tries, error)
        done(con, feed, key)
        return
    con.execute(
        "INSERT OR REPLACE INTO retry_item(feed, key, data, tries, next_try, error) VALUES(?,?,?,?,?,?)",
        (feed, key, json.dumps(data), tries, db.now() + min(24, 2 ** (tries - 1)) * HOUR, error[:200]),
    )


def due(con, feed: str, limit: int) -> list[dict]:
    rows = con.execute(
        "SELECT data FROM retry_item WHERE feed=? AND next_try<=? ORDER BY next_try LIMIT ?", (feed, db.now(), limit)
    )
    return [json.loads(r[0]) for r in rows]


def done(con, feed: str, key: str) -> None:
    con.execute("DELETE FROM retry_item WHERE feed=? AND key=?", (feed, key))


def waiting(con, feed: str) -> int:
    return con.execute("SELECT count(*) FROM retry_item WHERE feed=?", (feed,)).fetchone()[0]
