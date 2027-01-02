"""The daily brief: one page with what concerns the user first, then what is new, then what could not be checked.

The same data is shown as a page (/brief) and as plain text for a mail, a chat or a scheduled job. "Nothing new" is
only said if the feeds really delivered: no news because nobody looked is not good news.
"""

from __future__ import annotations

import re

from . import config, db, enrich, epss, health, ioc, products, watch
from .feeds import CATEGORY_LABELS

DAY = 86400
PERIODS = (1, 3, 7)  # days
QUIET = 6 * 3600  # most feeds are fetched at least this often: if none delivered for so long, the data is old
CVE_FEEDS = ("cisa-kev", "epss", "euvd", "nvd")  # what "What I run" is matched against
LEVELS = ("bad", "warn", "neutral", "ok")
MARKING = "TLP:AMBER+STRICT"  # it names the user's products and addresses: only for their own organisation

# A day brings thousands of new malicious values, most of them with the same score. So they are counted by kind, the
# most serious first, and by malware name. Of each kind three are shown: the highest scores, one per site, and of equal
# ones those whose malware is known.
KINDS = ("c2", "phishing", "malware", "attack")
_NEW = """
    WITH new AS (
        SELECT id, type, value, score, verdict, first_seen, coalesce(host, value) AS site,
               CASE WHEN tags LIKE '%"c2"%' THEN 'c2' WHEN tags LIKE '%"phishing"%' THEN 'phishing'
                    WHEN tags LIKE '%"malware"%' THEN 'malware' ELSE 'attack' END AS kind,
               (SELECT min(json_extract(detail, '$.malware')) FROM sighting s WHERE s.indicator_id = i.id
                AND json_extract(detail, '$.malware') NOT LIKE 'unknown%') AS malware
        FROM indicator i WHERE first_seen >= ? AND verdict = 'malicious'),
    sites AS (
        SELECT *, row_number() OVER (PARTITION BY kind, site ORDER BY score DESC, first_seen DESC, id DESC) AS nth
        FROM new),
    ranked AS (
        SELECT *, count(*) OVER (PARTITION BY kind) AS total, row_number() OVER (
                   PARTITION BY kind ORDER BY nth, score DESC, malware IS NULL, first_seen DESC, id DESC) AS place
        FROM sites)
    SELECT * FROM ranked WHERE place <= 3 ORDER BY place"""
_MALWARE = """
    SELECT min(json_extract(s.detail, '$.malware')) AS name, count(DISTINCT i.id) AS n
    FROM indicator i JOIN sighting s ON s.indicator_id = i.id
    WHERE i.first_seen >= ? AND i.verdict = 'malicious' AND json_extract(s.detail, '$.malware') IS NOT NULL
      AND json_extract(s.detail, '$.malware') NOT LIKE 'unknown%'
    GROUP BY lower(json_extract(s.detail, '$.malware')) ORDER BY n DESC, name LIMIT 8"""


def build(days: int = 1) -> dict:
    days = days if days in PERIODS else 1
    now = db.now()
    since = now - days * DAY
    feeds = health.feeds_overview()
    b = {
        "days": days,
        "since": since,
        "until": now,
        "catchup": health.catch_up(feeds),
        "last_data": max((f["state"].get("last_ok") or 0 for f in feeds), default=0),
        "problems": sorted(
            (f for f in feeds if f["status"] in health.PROBLEMS), key=lambda f: health.PROBLEMS.index(f["status"])
        ),
        "behind": [f["feed"].name for f in feeds if f["feed"].id in CVE_FEEDS and not _current(f)],
    }
    with db.session() as con:
        b["products"] = con.execute("SELECT count(*) FROM my_product").fetchone()[0]
        b["cves"] = products.news(con)
        b["watched"] = con.execute("SELECT count(*) FROM watch").fetchone()[0]
        b["watch"] = _watch_hits(con, since)
        b["new"] = _new_malicious(con, since)
        b["total"] = sum(k["total"] for k in b["new"])
        b["malware"] = [(str(r["name"]), r["n"]) for r in con.execute(_MALWARE, (since,))]
        b["kev"] = _new_kev(con, since, {c["cve"] for c in b["cves"]})
        started = int(db.get_meta(con, "history_since", 0))
    b["first_days"] = started if started > since else 0  # every list is new to a tool that has just been installed
    b["old"] = bool(b["last_data"]) and now - b["last_data"] > QUIET
    b["complete"] = bool(b["last_data"]) and not b["old"] and not b["catchup"]
    b["points"] = _points(b)
    return b


def _current(row: dict) -> bool:
    return row["enabled"] and row["status"] in ("ok", "partial", "unchanged")


def _watch_hits(con, since: int) -> list[dict]:
    """Watched entries that feeds list, those with a listing from this period first."""
    out = []
    for m in watch.matches(con):
        for h in m["hits"]:
            seen = con.execute(
                """SELECT feed, first_seen FROM sighting WHERE indicator_id=?
                   ORDER BY feed LIKE 'enrich:%', first_seen DESC""",
                (h["id"],),
            ).fetchall()
            h["feeds"] = [r["feed"] for r in seen]
            h["newest"] = seen[0]["first_seen"] if seen else 0
            # What the user looked up today is not a new listing
            h["new"] = h["newest"] >= since and not seen[0]["feed"].startswith("enrich:")
        if m["hits"]:
            m["hits"].sort(key=lambda h: (not h["new"], -h["score"]))
            out.append({**m["w"], "hits": m["hits"], "new": m["hits"][0]["new"]})
    return sorted(out, key=lambda w: (not w["new"], -w["hits"][0]["score"]))


def _new_malicious(con, since: int) -> list[dict]:
    kinds: dict[str, dict] = {}
    for r in con.execute(_NEW, (since,)).fetchall():
        feeds = [f[0] for f in con.execute("SELECT feed FROM sighting WHERE indicator_id=? ORDER BY feed", (r["id"],))]
        kind = kinds.setdefault(r["kind"], {"kind": r["kind"], "total": r["total"], "rows": []})
        kind["rows"].append({**dict(r), "malware": str(r["malware"] or ""), "feeds": feeds})
    return [kinds[k] for k in KINDS if k in kinds]


def _new_kev(con, since: int, shown: set[str]) -> list[dict]:
    """CVEs that CISA added, or that this tool first saw on its list, in this period; without those shown above."""
    rows = [
        dict(r)
        for r in con.execute(
            """SELECT kev.*, epss.chance FROM kev LEFT JOIN epss USING(cve)
               WHERE date_added >= date(?, 'unixepoch')
                  OR cve IN (SELECT cve FROM cve_news WHERE why='kev' AND ts >= ?)
               ORDER BY date_added DESC, chance DESC, cve""",
            (since, since),
        )
        if r["cve"] not in shown
    ]
    mine = products.running(con, [r["cve"] for r in rows]) if rows else {}
    return [{**r, "mine": mine.get(r["cve"])} for r in rows]


def _s(n: int, one: str, many: str = "") -> str:
    return f"{n:,} {one if n == 1 else many or one + 's'}"


def _names(names: list[str], limit: int = 3) -> str:
    more = len(names) - limit
    return ", ".join(names[:limit]) + (f" and {more} more" if more > 0 else "")


def _points(b: dict, show=str) -> list[tuple[str, str]]:
    """The bottom line: (bad | warn | neutral | ok, sentence). First how far the data can be trusted, then the worst."""
    if not b["last_data"]:
        return [("warn", "No feed has delivered anything yet. The first download takes a few minutes.")]
    first, out = [], []
    if b["old"]:
        last = enrich.utc(b["last_data"])
        first.append(("warn", f"The data is old: no feed has delivered since {last}. Anything newer is missing here."))
    elif b["catchup"]:
        done, total = b["catchup"]["done"], b["catchup"]["total"]
        first.append(("warn", f"Still catching up after the start: {done} of {total} feeds are up to date."))

    hurt = [c for c in b["cves"] if c["affected"] and c["level"] == "exact"]
    for c in hurt[:3]:
        what = "is being exploited" if c["why"] == "kev" else "is likely to be exploited"
        out.append(("bad", f"{c['cve']} affects {_names(c['products'])} and {what}."))
    if len(hurt) > 3:
        out.append(("bad", f"{_s(len(hurt) - 3, 'more CVE affects', 'more CVEs affect')} what you run."))
    if maybe := len(b["cves"]) - len(hurt):
        out.append(("warn", f"{_s(maybe, 'new CVE')} may affect what you run: the version or the name is not clear."))
    if not b["products"]:
        out.append(("neutral", "You have not entered what you run, so no CVE can be matched with it."))
    elif b["behind"]:
        out.append(("warn", f"CVEs for what you run may be missing: no current data from {_names(b['behind'], 4)}."))
    elif not b["cves"]:
        out.append(_nothing(b, "No new CVE affects what you run"))

    new = [w for w in b["watch"] if w["new"]]
    out += [("bad", _newly_listed(w, show)) for w in new[:3]]
    if len(new) > 3:
        out.append(("bad", f"{_s(len(new) - 3, 'more watched entry was', 'more watched entries were')} newly listed."))
    if known := len(b["watch"]) - len(new):
        listed = _s(known, "entry of your watchlist is", "entries of your watchlist are")
        out.append(("warn", f"{listed} still listed, as before this period."))
    if not b["watched"]:
        out.append(("neutral", "Your watchlist is empty, so your own addresses are not checked."))
    elif not b["watch"]:
        out.append(_nothing(b, "No feed lists anything on your watchlist"))

    if b["problems"]:
        names = _names([f["feed"].name for f in b["problems"]])
        out.append(("warn", f"{_s(len(b['problems']), 'feed needs', 'feeds need')} attention: {names}."))
    return first + sorted(out, key=lambda p: LEVELS.index(p[0]))


def _newly_listed(w: dict, show) -> str:
    hit, more = w["hits"][0], sum(h["new"] for h in w["hits"]) - 1
    name = show(w["value"]) + (f" ({w['note']})" if w["note"] else "")
    if more or hit["value"] != w["value"]:
        name = f"{show(hit['value'])}{f' and {more} more' if more else ''}, watched as {name},"
    return f"{name} {'were' if more else 'was'} newly listed by {enrich.feed_label(hit['feeds'][0])}."


def _nothing(b: dict, text: str) -> tuple[str, str]:
    return ("ok", f"{text}.") if b["complete"] else ("neutral", f"{text} in the data so far.")


def period(b: dict) -> str:
    return f"{'24 hours' if b['days'] == 1 else str(b['days']) + ' days'} to {enrich.utc(b['until'])}"


def kind_label(kind: str) -> str:
    return "Attacks and scans" if kind == "attack" else CATEGORY_LABELS[kind]


# ---------- plain text ----------
def text(b: dict) -> str:
    """For a mail, a chat or a terminal. Addresses are defanged, so that nothing turns into a link to malware."""
    lines = ["Threatsieve daily brief" + (" (demo data)" if config.DEMO else ""), period(b), MARKING, ""]

    def section(title: str, rows: list[str], limit: int = 10) -> None:
        if rows:
            more = [f"- and {len(rows) - limit} more"] if len(rows) > limit else []
            lines.extend([title, *(f"- {r}" for r in rows[:limit]), *more, ""])

    section("BOTTOM LINE", [p for _, p in _points(b, ioc.defang)])
    section("NEW CVES FOR WHAT YOU RUN", [_cve_line(c) for c in b["cves"]])
    section("WATCHLIST", [_watch_line(w) for w in b["watch"]])
    rows = [
        f"{kind_label(k['kind'])}, {k['total']:,}: "
        + ", ".join(ioc.defang(r["value"]) + (f" ({r['malware']})" if r["malware"] else "") for r in k["rows"])
        for k in b["new"]
    ]
    if b["malware"]:
        rows.append("Malware named most: " + ", ".join(f"{name} {n:,}" for name, n in b["malware"]))
    section(f"NEW MALICIOUS INDICATORS: {b['total']:,}", rows)
    section(
        "NEW ON CISA'S LIST OF EXPLOITED CVES",
        [f"{k['cve']} {k['vendor']} {k['product']}{_mine(k['mine'])}" for k in b["kev"]],
    )
    rows = [f"{f['feed'].name}: {f['status']}. {f['message'][:120]}" for f in b["problems"]]
    section("FEEDS THAT NEED ATTENTION", rows)
    # Names and messages come from feeds: one line each, without control characters a terminal would act on.
    return "\n".join("".join(c for c in re.sub(r"\s+", " ", x) if c.isprintable()).rstrip() for x in lines)


def _cve_line(c: dict) -> str:
    state = {True: "affected", None: "version not clear"}[c["affected"]] if c["level"] == "exact" else "similar name"
    why = f"exploited, listed {c['date_added']}" if c["why"] == "kev" else "likely to be exploited"
    return f"{c['cve']} {_names(c['products'])}: {state}, {why}, EPSS {epss.chance(c['chance'])}"


def _watch_line(w: dict) -> str:
    hits = [
        ("" if h["value"] == w["value"] else f"{ioc.defang(h['value'])} ")
        + f"listed by {_names([enrich.feed_label(f) for f in h['feeds']])}"
        for h in w["hits"]
    ]
    note = f" ({w['note']})" if w["note"] else ""
    return f"{ioc.defang(w['value'])}{note}: {'NEW, ' if w['new'] else ''}{_names(hits, 2)}"


def _mine(run: dict | None) -> str:
    if not run:
        return ""
    return " (not your version)" if run["affected"] is False else " (you run this)" if run["level"] == "exact" else ""
