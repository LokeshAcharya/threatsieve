"""Turn IntelMQ events (var/intelmq-events.db) into one record per indicator + one sighting per feed.

Processed events are deleted, so the events table stays small. Re-processing after a crash is
harmless (upserts are idempotent apart from the times_seen counter).
"""

from __future__ import annotations

import logging
from datetime import datetime

from . import config, db, ioc, store
from .feeds import FEEDS_BY_ID

log = logging.getLogger("threatsieve.aggregator")

_CLASS_TO_CATEGORY = {
    "c2-server": "c2",
    "phishing": "phishing",
    "malware-distribution": "malware",
    "brute-force": "bruteforce",
    "scanner": "scanner",
    "spam": "bad-network",
    "infected-system": "malware",
    "proxy": "proxy",
}


def _ts(value: str | None, default: int) -> int:
    if not value:
        return default
    try:
        return int(datetime.fromisoformat(value).timestamp())
    except ValueError:
        return default


def _candidates(ev: dict) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    url = ev.get("source.url")
    if url:
        u = ioc.norm_url(url)
        if u:
            out.append(("url", u))
    elif ev.get("source.fqdn"):
        d = ioc.norm_domain(ev["source.fqdn"])
        if d:
            out.append(("domain", d))
    ip = ev.get("source.ip")
    if ip and ioc.is_public_ip(ip):
        out.append(("ip", ip))
    net = ev.get("source.network")
    if net and not ip and ioc.is_public_net(net):
        res = ioc.detect(net)
        if res:
            out.append(res)
    for h, t in (("malware.hash.sha256", "sha256"), ("malware.hash.sha1", "sha1"), ("malware.hash.md5", "md5")):
        if ev.get(h):
            out.append((t, ev[h].lower()))
    return out


def _detail(ev: dict) -> dict:
    d = {}
    for key, name in (
        ("malware.name", "malware"),
        ("source.port", "port"),
        ("destination.port", "dport"),
        ("protocol.application", "app"),
        ("source.asn", "asn"),
        ("source.as_name", "as_name"),
        ("source.geolocation.cc", "cc"),
        ("time.source", "source_time"),
    ):
        if ev.get(key):
            d[name] = ev[key]
    text = ev.get("event_description.text")
    if text:
        d["desc"] = text[:200]
    extra = db.loads(ev.get("extra"), None)
    if isinstance(extra, dict):
        d.update({k: v for k, v in extra.items() if isinstance(v, (str, int, float)) and len(str(v)) < 120})
    return d


def run_once(batch: int = 20000, max_batches: int = 50) -> dict:
    """Process pending events. Returns counters for the log/GUI."""
    if not config.EVENTS_DB.exists():
        return {"events": 0, "indicators": 0}
    t = store.timer()
    total_ev, touched = 0, set()
    now = db.now()
    ev_con = db.connect(config.EVENTS_DB)
    con = db.connect()
    try:
        for _ in range(max_batches):
            rows = ev_con.execute("SELECT * FROM events ORDER BY id LIMIT ?", (batch,)).fetchall()
            if not rows:
                break
            with con:
                for r in rows:
                    ev = {k: r[k] for k in r.keys() if r[k] is not None}  # noqa: SIM118 - a sqlite3.Row iterates values
                    feed_id = ev.get("feed.name", "unknown")
                    feed = FEEDS_BY_ID.get(feed_id)
                    category = (
                        feed.category if feed else _CLASS_TO_CATEGORY.get(ev.get("classification.type"), "attack")
                    )
                    seen = _ts(ev.get("time.observation"), now)
                    detail = _detail(ev)
                    for type_, value in _candidates(ev):
                        iid = store.upsert_indicator(con, type_, value, seen)
                        store.upsert_sighting(con, iid, feed_id, category, seen, detail)
                        touched.add(iid)
                    # remember when each IntelMQ feed last delivered data
                    con.execute(
                        """INSERT INTO feed_state(feed,last_fetch,last_ok) VALUES(?,?,?)
                                   ON CONFLICT(feed) DO UPDATE SET
                                   last_fetch=max(coalesce(last_fetch,0),excluded.last_fetch),
                                   last_ok=max(coalesce(last_ok,0),excluded.last_ok)""",
                        (feed_id, seen, seen),
                    )
            last_id = rows[-1]["id"]
            with ev_con:
                ev_con.execute("DELETE FROM events WHERE id<=?", (last_id,))
            total_ev += len(rows)
        if touched:
            with con:
                store.rescore(con, list(touched))
                _update_intelmq_feed_counts(con)
    finally:
        con.close()
        ev_con.close()
    res = {"events": total_ev, "indicators": len(touched), "seconds": t()}
    if total_ev:
        log.info("aggregated %s", res)
    return res


def _update_intelmq_feed_counts(con) -> None:
    for feed_id, n in con.execute("""SELECT s.feed, count(*) FROM sighting s JOIN feed_state f ON f.feed=s.feed
                                     WHERE s.last_seen >= f.last_ok - 600 GROUP BY s.feed""").fetchall():
        con.execute("UPDATE feed_state SET item_count=? WHERE feed=?", (n, feed_id))


def pending_events() -> int:
    if not config.EVENTS_DB.exists():
        return 0
    with db.session(config.EVENTS_DB) as c:
        return c.execute("SELECT count(*) FROM events").fetchone()[0]
