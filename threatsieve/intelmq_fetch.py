"""Starts an IntelMQ collector when its feed is due, instead of keeping every collector running.

A running collector downloads as soon as it starts, so every start of the tool used to download every feed
again, whatever its interval. Collectors are now "scheduled" bots: download once, hand over, exit. The time
of the last start is stored in the database. Parsers and the output bot keep running.
"""

from __future__ import annotations

import logging
import re
import subprocess
import time

from . import config, db, intelmq_conf
from .feeds import FEEDS, FEEDS_BY_ID

log = logging.getLogger("threatsieve.intelmq")
HOUR = 3600
MIN_GAP = HOUR  # never ask a provider twice within an hour, not even on "Fetch now" (Spamhaus' rule)
GRACE = 180  # a download may take this long before its missing success line counts as a failure
_DOWNLOADED = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d).* - INFO - Report downloaded")


def last_start(con, feed_id: str) -> int:
    """When the feed was last downloaded. Before the first scheduled start: when its last events arrived."""
    stored = db.get_meta(con, f"imq-start:{feed_id}")
    if stored is not None:
        return int(stored)
    row = con.execute("SELECT last_fetch FROM feed_state WHERE feed=?", (feed_id,)).fetchone()
    return int((row and row[0]) or 0)


def downloaded_since(feed_id: str, since: int) -> bool:
    """Did the collector log a finished download after `since`? (An empty list is a success too, so the
    arrival of events cannot answer this.)"""
    path = config.INTELMQ_ROOT / "var" / "log" / f"{feed_id}-collector.log"
    try:
        with path.open("rb") as fh:
            fh.seek(0, 2)
            fh.seek(max(0, fh.tell() - 20000))
            lines = fh.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return False
    for line in reversed(lines):
        if m := _DOWNLOADED.match(line):
            return time.mktime(time.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")) >= since
    return False


def due(con, feed_id: str) -> bool:
    now, last = db.now(), last_start(con, feed_id)
    ago = now - last
    if ago < 0:  # the clock was wrong once
        return True
    if ago >= FEEDS_BY_ID[feed_id].interval:
        return True
    if ago < MIN_GAP or db.get_meta(con, f"imq-start:{feed_id}") is None:
        return False
    return ago > GRACE and not downloaded_since(feed_id, last)  # it failed: try again before the interval ends


def start(feed_id: str) -> str:
    """Download one feed now, unless it was downloaded less than MIN_GAP ago. Returns a text for the GUI."""
    with db.session() as con:
        wait = MIN_GAP - (db.now() - last_start(con, feed_id))
        if 0 < wait <= MIN_GAP:
            return f"downloaded less than an hour ago; possible again in {wait // 60 + 1} min"
        # Stored before the start: if the tool dies now, the next start must not ask the provider again.
        db.set_meta(con, f"imq-start:{feed_id}", db.now())
    try:
        r = intelmq_conf.ctl("--type", "json", "start", f"{feed_id}-collector", check=False, timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning("collector %s did not start: %s", feed_id, exc)
        return f"collector did not start: {type(exc).__name__}"
    # intelmqctl looks again after half a second. A collector that is already done by then is reported as
    # "disabled" with exit code 1; whether the download worked is read from its log (downloaded_since).
    if r.returncode and r.stdout.strip() != '"disabled"':
        log.warning("collector %s did not start: %s", feed_id, (r.stderr or r.stdout)[-200:].strip())
        return "collector did not start; see the log"
    log.info("started collector %s", feed_id)
    return "download started"


def start_due(stop=None) -> list[str]:
    """Start every due collector, one after another (about a second each, which also spreads the load)."""
    with db.session() as con:
        off = {r[0] for r in con.execute("SELECT feed FROM feed_state WHERE enabled=0")}
        ids = [f.id for f in FEEDS if f.kind == "intelmq" and f.enabled and f.id not in off and due(con, f.id)]
    started = []
    for fid in ids:
        if stop is not None and stop.is_set():
            break
        start(fid)
        started.append(fid)
    return started
