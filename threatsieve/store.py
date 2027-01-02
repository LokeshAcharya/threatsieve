"""Write helpers shared by the aggregator and native collectors, plus (re)scoring."""

from __future__ import annotations

import ipaddress
import json
import sqlite3
import time
from urllib.parse import urlsplit

from . import config, guard, ioc, scoring, warninglists
from .db import loads, session
from .db import now as _now


def upsert_indicator(con: sqlite3.Connection, type_: str, value: str, seen: int) -> int:
    start, end = ioc.v4_range(type_, value)
    host = ioc.url_host(value) if type_ == "url" else None
    row = con.execute(
        """INSERT INTO indicator(type,value,first_seen,last_seen,net_start,net_end,host)
           VALUES(?,?,?,?,?,?,?)
           ON CONFLICT(type,value) DO UPDATE SET last_seen=max(last_seen, excluded.last_seen)
           RETURNING id""",
        (type_, value, seen, seen, start, end, host),
    ).fetchone()
    return row[0]


def upsert_sighting(
    con, indicator_id: int, feed: str, category: str, seen: int, detail: dict, collected: int | None = None
) -> None:
    """Three different times:
    seen       when the source says the indicator was active: the event or article date, or the fetch time
               for lists that only say "on the list now". Drives first/last seen and score decay.
    collected  when this tool received it. Drives retention only. Pass it whenever `seen` is not the
               fetch time (CIRCL events, blog articles).
    detail["source_time"]  what the provider printed next to the entry, unchanged, for display.
    """
    con.execute(
        """INSERT INTO sighting(indicator_id,feed,category,first_seen,last_seen,times_seen,detail,collected_at)
           VALUES(?,?,?,?,?,1,?,?)
           ON CONFLICT(indicator_id,feed) DO UPDATE SET
             last_seen=max(last_seen, excluded.last_seen), times_seen=times_seen+1,
             category=excluded.category, detail=excluded.detail,
             collected_at=max(coalesce(collected_at, 0), excluded.collected_at)""",
        (
            indicator_id,
            feed,
            category,
            seen,
            seen,
            json.dumps(detail, separators=(",", ":")),
            seen if collected is None else collected,
        ),
    )


# ---------- allowlist / scanner context ----------
def allowlist_rank(con, domain: str | None) -> tuple[int, str] | None:
    """Rank in Tranco/Umbrella for this exact host (a leading 'www.' is ignored).

    Parent domains are deliberately NOT matched: free hosting platforms (pages.dev, vercel.app,
    github.io, …) are top sites themselves, and phishing lives on their subdomains. Matching
    parents allowlisted 219 of 300 OpenPhish URLs in testing.
    """
    if not domain:
        return None
    cands = [domain]
    if domain.startswith("www."):
        cands.append(domain[4:])
    else:
        cands.append("www." + domain)
    for cand in cands:
        row = con.execute(
            "SELECT rank, list FROM allow_domain WHERE domain=? ORDER BY rank LIMIT 1", (cand,)
        ).fetchone()
        if row:
            return row[0], row[1]
    return None


def user_allowlisted(type_: str, value: str, host: str | None, extra: list[str]) -> bool:
    return guard.user_allowlist(extra).covers(type_, value, host)


def strong_needed(type_: str, value: str) -> int:
    """How many strong operators outweigh a site's popularity. A top site says nothing about one path on it
    (malware on github.com), so one is enough for an exact URL. "https://site/" is the site itself."""
    if type_ != "url":
        return 2
    try:
        u = urlsplit(value)
    except ValueError:
        return 2
    return 1 if u.path.strip("/") or u.query else 2


# A listed scanner address can be handed to somebody else, so a strong listing for one of these wins.
HOSTILE = {"c2", "malware", "phishing"}


def benign_scanner(con, type_: str, value: str, sightings: list[dict] = ()) -> bool:
    """A research scanner: named by the MISP warninglists, or by a GreyNoise lookup."""
    if type_ != "ip":
        return False
    if warninglists.scanner(value) and not any(
        s["category"] in HOSTILE
        and scoring.feed_weight(s["feed"], s["detail"] if isinstance(s["detail"], dict) else loads(s["detail"], {}))
        >= scoring.STRONG_WEIGHT
        for s in sightings
    ):
        return True
    row = con.execute(
        "SELECT data FROM enrichment WHERE provider='greynoise' AND type='ip' AND value=? AND ok=1", (value,)
    ).fetchone()
    if not row:
        return False
    d = loads(row[0], {}) or {}
    return d.get("classification") == "benign" or bool(d.get("riot"))


def sightings_of(con, indicator_id: int) -> list[dict]:
    return [
        dict(r)
        for r in con.execute(
            "SELECT feed, category, first_seen, last_seen, times_seen, detail FROM sighting WHERE indicator_id=?",
            (indicator_id,),
        )
    ]


HISTORY_STEP = 10
HISTORY_KEEP_DAYS = 180


def history_of(con, indicator_id: int, limit: int = 100) -> list[dict]:
    return [
        dict(r)
        for r in con.execute(
            "SELECT ts, score, verdict FROM score_history WHERE indicator_id=? ORDER BY ts DESC LIMIT ?",
            (indicator_id, limit),
        )
    ]


def prune_history(con) -> int:
    cut = _now() - HISTORY_KEEP_DAYS * 86400
    return con.execute("DELETE FROM score_history WHERE ts < ?", (cut,)).rowcount


def rescore(con, ids: list[int] | None = None, now: int | None = None, step=None) -> int:
    """Recompute score/verdict/tags. ids=None → all indicators (applies time decay).

    now:  the time freshness is measured at (default: the current time).
    step: called after each batch, which is then committed. Use it for long runs, so that other writers
    (a note, a case) do not wait for the whole run. Without it the caller's transaction stays open."""
    extra = config.load_settings().get("allowlist_extra", [])
    t = now or _now()
    changed = 0
    if ids is None:
        id_iter = (r[0] for r in con.execute("SELECT id FROM indicator").fetchall())
    else:
        id_iter = iter(ids)
    chunk: list[int] = []
    history: list[tuple] = []

    def flush(chunk):
        nonlocal changed
        marks = ",".join("?" * len(chunk))
        inds = {
            r["id"]: r
            for r in con.execute(
                f"SELECT id,type,value,host,score,verdict,tags FROM indicator WHERE id IN ({marks})",  # noqa: S608 - bound params only
                chunk,
            )
        }
        sights: dict[int, list] = {}
        for r in con.execute(
            f"SELECT indicator_id,feed,category,last_seen,detail FROM sighting WHERE indicator_id IN ({marks})",  # noqa: S608 - bound params only
            chunk,
        ):
            sights.setdefault(r[0], []).append({"feed": r[1], "category": r[2], "last_seen": r[3], "detail": r[4]})
        updates = []
        for iid, r in inds.items():
            dom = r["value"] if r["type"] == "domain" else r["host"]
            popular = r["type"] in ("domain", "url") and allowlist_rank(con, dom) is not None
            s, v, tags = scoring.score(
                r["type"],
                sights.get(iid, []),
                t,
                allowlisted=popular,
                user_allowlisted=user_allowlisted(r["type"], r["value"], r["host"], extra),
                strong_needed=strong_needed(r["type"], r["value"]) if popular else 2,
                benign_scanner=benign_scanner(con, r["type"], r["value"], sights.get(iid, [])),
            )
            tj = json.dumps(tags)
            if s != r["score"] or v != r["verdict"] or tj != r["tags"]:
                updates.append((s, v, tj, iid))
                # Timeline entry when the verdict changes or the score moves by 10+ points.
                # Gradual freshness decay alone stays below that, so the table stays small.
                if v != r["verdict"] or abs(s - r["score"]) >= HISTORY_STEP:
                    history.append((iid, t, s, v))
        con.executemany("UPDATE indicator SET score=?, verdict=?, tags=? WHERE id=?", updates)
        con.executemany("INSERT INTO score_history(indicator_id, ts, score, verdict) VALUES(?,?,?,?)", history)
        history.clear()
        changed += len(updates)

    for iid in id_iter:
        chunk.append(iid)
        if len(chunk) >= 900:  # SQLite parameter limit friendly
            flush(chunk)
            chunk = []
            if step:
                con.commit()
                step()
    if chunk:
        flush(chunk)
    return changed


def allowlist_changed(before: list[str], after: list[str]) -> int:
    """Rescore the indicators that the user's allowlist covers now but did not before, or the other way round.
    Committed in batches, so that a note or the scheduler does not wait. Returns how many were looked at again."""
    old, new = guard.user_allowlist(before), guard.user_allowlist(after)
    with session() as con:
        ids = [
            r["id"]
            for r in con.execute("SELECT id, type, value, host FROM indicator").fetchall()
            if old.covers(r["type"], r["value"], r["host"]) != new.covers(r["type"], r["value"], r["host"])
        ]
        rescore(con, ids, step=lambda: time.sleep(0.01))
    return len(ids)


def asn_for_ip(con, ip: str) -> dict | None:
    start, _ = ioc.v4_range("ip", ip)
    if start is None:
        return None
    row = con.execute(
        "SELECT start,end,asn,country,name FROM asn_range WHERE start<=? ORDER BY start DESC LIMIT 1", (start,)
    ).fetchone()
    if row and row["end"] >= start and row["asn"]:
        return {"asn": row["asn"], "country": row["country"], "name": row["name"]}
    return None


def containing_networks(con, ip: str) -> list[dict]:
    """Listed networks that this address is in, the highest score first."""
    start, _ = ioc.v4_range("ip", ip)
    rows = []
    if start is not None:
        rows = con.execute(
            """SELECT id,type,value,score,verdict FROM indicator WHERE type='cidr'
                              AND net_start<=? AND net_end>=? ORDER BY score DESC LIMIT 10""",
            (start, start),
        ).fetchall()
    else:
        try:
            addr = ipaddress.ip_address(ip)
            for r in con.execute(
                "SELECT id,type,value,score,verdict FROM indicator WHERE type='cidr' AND value LIKE '%:%'"
            ):
                if addr in ipaddress.ip_network(r["value"], strict=False):
                    rows.append(r)
        except ValueError:
            pass
    return [dict(r) for r in rows]


def timer():
    t0 = time.monotonic()
    return lambda: round(time.monotonic() - t0, 2)
