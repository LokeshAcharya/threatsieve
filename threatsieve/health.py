"""Feed health (healthy / stale / error / not changing / disabled) and IntelMQ bot control."""

from __future__ import annotations

import json
import re
import subprocess
import threading
import time

from . import config, db, intelmq_conf
from .feeds import FEEDS, FEEDS_BY_ID

_status_cache: dict = {"t": 0.0, "data": {}}
_lock = threading.Lock()
_LOG_TS = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})")


def bot_status(max_age: float = 10.0) -> dict:
    if config.DEMO:
        return {}
    with _lock:
        if time.monotonic() - _status_cache["t"] < max_age:
            return _status_cache["data"]
        try:
            r = intelmq_conf.ctl("--type", "json", "status", check=False, timeout=60)
            data = json.loads(r.stdout) if r.stdout.strip().startswith("{") else {}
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


def feeds_overview() -> list[dict]:
    t = db.now()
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
            row["bot"] = statuses.get(f"{f.id}-collector")
        if not enabled:
            row.update(status="disabled", message="Turned off")
        elif f.needs_key and not config.api_key(f.needs_key):
            row.update(
                status="nokey",
                message=f"Add your free {config.PROVIDERS[f.needs_key].split(' (')[0]} on the Settings page",
            )
        elif f.kind == "intelmq" and row["bot"] not in (None, "running"):
            row.update(status="error", message=f"Collector bot is {row['bot']}")
        elif f.kind == "native" and s.get("last_error") and (s.get("last_fetch") or 0) > (last_ok or 0):
            row.update(status="error", message=s["last_error"])
        elif f.kind == "intelmq" and (err := last_log_error(f"{f.id}-collector"))[1]:
            row.update(status="error", message=f"{err[0]}: {err[1]}")
        elif not last_ok:
            row.update(status="pending", message="Waiting for the first fetch")
        elif t - last_ok > 2 * f.interval + 3600:
            row.update(status="stale", message=f"No data for {(t - last_ok) // 3600} h")
        elif (
            f.kind == "native"
            and f.category not in ("allowlist", "reference")
            and s.get("last_change")
            and t - s["last_change"] > max(3 * 86400, 3 * f.interval)
        ):
            row.update(status="unchanged", message=f"Content unchanged for {(t - s['last_change']) // 86400} days")
        elif f.kind == "intelmq" and first.get(f.id) and t - first[f.id] > 7 * 86400 and not row["new7"]:
            row.update(status="unchanged", message="No new entries in 7 days")
        if f.note and row["status"] == "ok":
            row["message"] = f.note
        out.append(row)
    return out


def set_enabled(feed_id: str, enabled: bool) -> None:
    if config.DEMO:
        return
    f = FEEDS_BY_ID[feed_id]
    with db.session() as con:
        con.execute(
            "INSERT INTO feed_state(feed,enabled) VALUES(?,?) ON CONFLICT(feed) DO UPDATE SET enabled=excluded.enabled",
            (feed_id, int(enabled)),
        )
    if f.kind == "intelmq":
        intelmq_conf.write_runtime(db.disabled_intelmq_feeds())
        bot = f"{feed_id}-collector"
        intelmq_conf.ctl("start" if enabled else "stop", bot, check=False, timeout=120)
        _status_cache["t"] = 0.0


def fetch_now(feed_id: str) -> str:
    if config.DEMO:
        return config.DEMO_OFF
    f = FEEDS_BY_ID[feed_id]
    if f.kind == "intelmq":
        # A collector downloads as soon as it starts, so a restart = fetch now.
        r = intelmq_conf.ctl("restart", f"{feed_id}-collector", check=False, timeout=120)
        _status_cache["t"] = 0.0
        return "restarted collector" if r.returncode == 0 else (r.stdout or r.stderr)[-200:]
    from . import collectors

    with db.session() as con:
        con.execute("UPDATE feed_state SET last_fetch=0 WHERE feed=?", (feed_id,))
    return collectors.run(feed_id, force=True).get("status", "")
