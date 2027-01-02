"""Feed health (healthy / updating / stale / error / not changing / disabled) and IntelMQ bot control."""

from __future__ import annotations

import json
import re
import subprocess
import threading
import time

from . import aggregator, config, db, intelmq_conf, intelmq_fetch
from .feeds import FEEDS, FEEDS_BY_ID

# After a start, feeds are fetched one after another and IntelMQ's events are merged in batches, so for
# a few minutes the data is incomplete. Within this window a feed that is overdue but not yet fetched
# is "updating", not "stale", and the overview says it is catching up.
STARTED = time.time()  # start of this process: the app process runs the scheduler
CATCHUP_WINDOW = 20 * 60  # still overdue after this: really stale
CATCHUP_EVENTS = 1000  # events waiting to be merged that make the numbers visibly incomplete
# Events arrive in bursts and are merged every 15 s, so the queue dips between batches. Catching up ends
# only after it has stayed quiet longer than one merge cycle (seen live: dips to ~800 mid catch-up).
CATCHUP_QUIET = 20
PROBLEMS = ("error", "stale", "unchanged")  # need the user's attention, the worst first
_last_busy = 0.0

_status_cache: dict = {"t": 0.0, "data": {}}
_lock = threading.Lock()
_LOG_TS = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})")


def bot_status(max_age: float = 10.0) -> dict:
    """Status of the bots that should always run. Collectors come and go, so they are left out."""
    if config.DEMO:
        return {}
    with _lock:
        if time.monotonic() - _status_cache["t"] < max_age:
            return _status_cache["data"]
        try:
            r = intelmq_conf.ctl("--type", "json", "status", check=False, timeout=60)
            data = json.loads(r.stdout) if r.stdout.strip().startswith("{") else {}
            data = {k: v for k, v in data.items() if not k.endswith("-collector")}
        except (OSError, subprocess.SubprocessError, ValueError):  # not installed, timed out, bad JSON
            data = {}
        _status_cache.update(t=time.monotonic(), data=data)
        return data


def last_log_error(bot_id: str) -> tuple[str | None, str | None]:
    path = config.INTELMQ_ROOT / "var" / "log" / f"{bot_id}.log"
    if not path.exists():
        return None, None
    try:
        with path.open("rb") as fh:
            fh.seek(0, 2)
            fh.seek(max(0, fh.tell() - 20000))
            lines = fh.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return None, None
    last_ok_line = None
    for line in reversed(lines):
        if " - INFO - Report downloaded" in line or " - INFO - Idling" in line:
            last_ok_line = line
            break
    for line in reversed(lines):
        if " - ERROR - " in line or " - CRITICAL - " in line:
            if last_ok_line and lines.index(last_ok_line) > lines.index(line):
                return None, None  # an error happened, but a later fetch succeeded
            m = _LOG_TS.match(line)
            return (m.group(1) if m else None), line.split(" - ", 3)[-1][:240]
    return None, None


def overdue(f, last_ok: int | None, t: int) -> bool:
    return t - (last_ok or 0) > 2 * f.interval + 3600


def feeds_overview() -> list[dict]:
    t = db.now()
    starting = time.time() - STARTED < CATCHUP_WINDOW
    statuses = bot_status()
    with db.session() as con:
        state = {r["feed"]: dict(r) for r in con.execute("SELECT * FROM feed_state")}
        new7 = {
            r[0]: r[1]
            for r in con.execute(
                "SELECT feed, count(*) FROM sighting WHERE first_seen >= ? GROUP BY feed", (t - 7 * 86400,)
            )
        }
        first = {r[0]: r[1] for r in con.execute("SELECT feed, min(first_seen) FROM sighting GROUP BY feed")}
        partial = {
            r[0][8:]: r[1] for r in con.execute("SELECT key, value FROM meta WHERE key LIKE 'partial:%'") if r[1]
        }
        notes = {r[0][5:]: r[1] for r in con.execute("SELECT key, value FROM meta WHERE key LIKE 'note:%'") if r[1]}
    out = []
    for f in FEEDS:
        s = state.get(f.id, {})
        enabled = bool(s.get("enabled", 1)) and f.enabled
        row = {
            "feed": f,
            "state": s,
            "enabled": enabled,
            "status": "ok",
            "message": "",
            "bot": None,
            "new7": new7.get(f.id, 0),
        }
        last_ok = s.get("last_ok")
        if f.kind == "intelmq":
            row["bot"] = next(
                (
                    s
                    for b in (f"{f.parser}-parser", intelmq_conf.OUTPUT_BOT)
                    if (s := statuses.get(b)) not in (None, "running")
                ),
                None,
            )
        if not enabled:
            row.update(status="disabled", message="Turned off" if f.enabled else f.note)
        elif f.needs_key and not config.api_key(f.needs_key):
            row.update(
                status="nokey",
                message=f"Add your free {config.PROVIDERS[f.needs_key].split(' (')[0]} on the Settings page",
            )
        elif row["bot"]:
            row.update(status="error", message=f"The IntelMQ bot that processes this feed is {row['bot']}")
        elif f.kind == "native" and s.get("last_error") and (s.get("last_fetch") or 0) > (last_ok or 0):
            row.update(status="error", message=s["last_error"])
        elif f.kind == "intelmq" and (err := last_log_error(f"{f.id}-collector"))[1]:
            row.update(status="error", message=f"{err[0]}: {err[1]}")
        elif not last_ok:
            row.update(status="pending", message="Waiting for the first fetch")
        elif starting and last_ok < STARTED and overdue(f, last_ok, t):
            row.update(status="updating", message=f"Fetching after a break (last data {(t - last_ok) // 3600} h ago)")
        elif overdue(f, last_ok, t):
            row.update(status="stale", message=f"No data for {(t - last_ok) // 3600} h")
        elif partial.get(f.id):
            row.update(status="partial", message=partial[f.id])
        elif (
            f.kind == "native"
            and f.category not in ("allowlist", "reference")
            and s.get("last_change")
            and t - s["last_change"] > max(3 * 86400, 3 * f.interval)
        ):
            row.update(status="unchanged", message=f"Content unchanged for {(t - s['last_change']) // 86400} days")
        elif f.kind == "intelmq" and first.get(f.id) and t - first[f.id] > 7 * 86400 and not row["new7"]:
            row.update(status="unchanged", message="No new entries in 7 days")
        if row["status"] == "ok":
            row["message"] = " ".join(x for x in (f.note, notes.get(f.id)) if x)
        out.append(row)
    return out


def catch_up(rows: list[dict] | None = None, pending: int | None = None, now: float | None = None) -> dict | None:
    """Progress while the tool catches up after a start, or None when the data is complete."""
    global _last_busy
    now = time.time() if now is None else now
    up = now - STARTED
    if config.DEMO or up > CATCHUP_WINDOW:
        return None
    rows = feeds_overview() if rows is None else rows
    active = [r for r in rows if r["enabled"] and r["status"] not in ("nokey", "disabled")]
    waiting = sum(1 for r in active if r["status"] in ("updating", "pending"))
    pending = aggregator.pending_events() if pending is None else pending
    if waiting or pending >= CATCHUP_EVENTS:
        _last_busy = now
    elif now - _last_busy >= CATCHUP_QUIET:
        return None
    return {"done": len(active) - waiting, "total": len(active), "pending": pending, "minutes": int(up // 60)}


def set_enabled(feed_id: str, enabled: bool) -> None:
    if config.DEMO:
        return
    f = FEEDS_BY_ID[feed_id]
    if not f.enabled:  # switched off in the catalog
        return
    with db.session() as con:
        con.execute(
            "INSERT INTO feed_state(feed,enabled) VALUES(?,?) ON CONFLICT(feed) DO UPDATE SET enabled=excluded.enabled",
            (feed_id, int(enabled)),
        )
    if f.kind == "intelmq" and not enabled:  # in case it is downloading; the scheduler does all starts
        intelmq_conf.ctl("stop", f"{feed_id}-collector", check=False, timeout=120)


def fetch_now(feed_id: str) -> str:
    if config.DEMO:
        return config.DEMO_OFF
    f = FEEDS_BY_ID[feed_id]
    if not f.enabled:
        return "not collected any more"
    if f.kind == "intelmq":
        return intelmq_fetch.start(feed_id)
    from . import collectors

    return collectors.run(feed_id, force=True).get("status", "")
