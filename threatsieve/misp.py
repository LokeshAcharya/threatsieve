"""MISP feed output, so a MISP instance can subscribe to this tool ("Add feed" → source format "MISP Feed").

Format, taken from MISP's own code and checked against CIRCL's public OSINT feed:
  manifest.json  {event_uuid: {Orgc, Tag, info, date, analysis, threat_level_id, timestamp}}
                 (PyMISP MISPEvent.manifest)
  hashes.csv     "<md5 of attribute value>,<event_uuid>" per line                         (PyMISP feed_meta_generator)
  <uuid>.json    {"Event": {...}} with the fields of PyMISP MISPEvent/MISPAttribute._fields_for_feed;
                 integers are written as strings inside events (PyMISP _int_to_str), as ints in the manifest.
Attribute types and categories follow MISP describeTypes.json sane_defaults.

Events: one per UTC day, holding the indicators first seen that day with score >= min_score,
plus one event per case (exported on request from the case page).
"""

from __future__ import annotations

import hashlib
import json
import time
from datetime import UTC, datetime

from .exports import _stable_uuid4, screen
from .feeds import CATEGORY_LABELS

ORG = {"name": "threatsieve", "uuid": str(_stable_uuid4("threatsieve-org"))}

# threatsieve type -> MISP attribute type, category (describeTypes sane_defaults)
_TYPES = {
    "domain": ("domain", "Network activity"),
    "url": ("url", "Network activity"),
    "md5": ("md5", "Payload delivery"),
    "sha1": ("sha1", "Payload delivery"),
    "sha256": ("sha256", "Payload delivery"),
    "cve": ("vulnerability", "External analysis"),
    "asn": ("AS", "Network activity"),
}
# IPs: attackers (they connect to you) are ip-src; infrastructure you might connect to is ip-dst.
_SRC_CATEGORIES = {"bruteforce", "attack", "scanner"}
_TLP_COLOUR = {"clear": "#ffffff", "green": "#33ff00", "amber": "#ffc000", "amber+strict": "#ffc000", "red": "#ff2b2b"}
FEED_TYPES = ("ip", "cidr", "domain", "url", "md5", "sha1", "sha256")


def _tag(name: str, colour: str = "#3d4148") -> dict:
    return {"colour": colour, "local": False, "name": name, "relationship_type": ""}


def _misp_type(t: str, tags: list[str]) -> tuple[str, str] | None:
    if t in ("ip", "cidr"):
        src = bool(set(tags) & _SRC_CATEGORIES) and not set(tags) & {"c2", "malware", "phishing"}
        return ("ip-src" if src else "ip-dst"), "Network activity"
    return _TYPES.get(t)


def _iso(ts: int) -> str:
    return datetime.fromtimestamp(ts, UTC).isoformat(timespec="seconds")


def attribute(row: dict, event_key: str, comment: str = "") -> dict | None:
    tags = json.loads(row.get("tags") or "[]") if isinstance(row.get("tags"), str) else (row.get("tags") or [])
    mt = _misp_type(row["type"], tags)
    if not mt:
        return None
    a = {
        "category": mt[1],
        "comment": comment or f"threatsieve score {row.get('score', 0)} ({row.get('verdict', 'unknown')})",
        "deleted": False,
        "disable_correlation": False,
        "timestamp": str(int(row.get("last_seen") or time.time())),
        "to_ids": row.get("verdict") == "malicious" and mt[0] not in ("vulnerability", "AS"),
        "type": mt[0],
        "uuid": str(_stable_uuid4(f"misp-attr|{event_key}|{row['type']}|{row['value']}")),
        "value": row["value"],
    }
    if row.get("first_seen"):
        a["first_seen"] = _iso(int(row["first_seen"]))
    if row.get("last_seen") and int(row["last_seen"]) >= int(row.get("first_seen") or 0):
        a["last_seen"] = _iso(int(row["last_seen"]))
    t = [_tag(f'threatsieve:category="{CATEGORY_LABELS.get(c, c)}"') for c in tags if c in CATEGORY_LABELS]
    if t:  # PyMISP omits an empty Tag list
        a["Tag"] = t
    return a


def event(
    key: str,
    info: str,
    date: str,
    rows: list[dict],
    tlp: str = "amber",
    threat_level: int = 2,
    analysis: int = 2,
    extra_tags: list[str] | None = None,
    comments: dict | None = None,
) -> dict:
    """Build {"Event": ...} exactly as PyMISP MISPEvent.to_feed() would."""
    attrs = [a for a in (attribute(r, key, (comments or {}).get((r["type"], r["value"]), "")) for r in rows) if a]
    ts = max([int(a["timestamp"]) for a in attrs] or [int(time.time())])
    tags = [_tag(f"tlp:{tlp}", _TLP_COLOUR.get(tlp, "#ffc000")), _tag('threatsieve:source="aggregated free feeds"')]
    tags += [_tag(t) for t in (extra_tags or [])]
    return {
        "Event": {
            "analysis": str(analysis),
            "date": date,
            "extends_uuid": "",
            "info": info,
            "protected": False,
            "publish_timestamp": str(ts),
            "published": True,
            "threat_level_id": str(threat_level),
            "timestamp": str(ts),
            "uuid": str(_stable_uuid4(f"misp-event|{key}")),
            "Orgc": dict(ORG),
            "Tag": tags,
            "Attribute": attrs,
        }
    }


def manifest_entry(ev: dict) -> dict:
    e = ev["Event"]
    return {
        e["uuid"]: {
            "Orgc": e["Orgc"],
            "Tag": e["Tag"],
            "info": e["info"],
            "date": e["date"],
            "analysis": int(e["analysis"]),
            "threat_level_id": int(e["threat_level_id"]),
            "timestamp": int(e["timestamp"]),
        }
    }


def hash_lines(ev: dict) -> list[str]:
    e = ev["Event"]
    # MD5 because the MISP feed format specifies it: a lookup key for correlation, not a security control
    return [
        f"{hashlib.md5(a['value'].encode(), usedforsecurity=False).hexdigest()},{e['uuid']}"
        for a in e.get("Attribute", [])
    ]


# ---------- the daily feed ----------
def _day_bounds(day: str) -> tuple[int, int]:
    start = int(datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=UTC).timestamp())
    return start, start + 86400


def days(n: int) -> list[str]:
    now = int(time.time())
    return [time.strftime("%Y-%m-%d", time.gmtime(now - i * 86400)) for i in range(max(1, min(n, 30)))]


def day_rows(con, day: str, min_score: int) -> list[dict]:
    lo, hi = _day_bounds(day)
    marks = ",".join("?" * len(FEED_TYPES))
    rows = [
        dict(r)
        for r in con.execute(
            f"""SELECT type, value, score, verdict, tags, first_seen, last_seen FROM indicator
            WHERE first_seen >= ? AND first_seen < ? AND score >= ? AND type IN ({marks})
            ORDER BY score DESC LIMIT 50000""",  # noqa: S608 - bound params only
            (lo, hi, min_score, *FEED_TYPES),
        )
    ]
    return screen(con, rows)


def day_event(con, day: str, min_score: int) -> dict:
    rows = day_rows(con, day, min_score)
    return event(
        f"day|{day}|{min_score}",
        f"threatsieve: indicators first seen {day} (score ≥ {min_score})",
        day,
        rows,
        threat_level=2,
        analysis=2,
    )


def uuid_for_day(day: str, min_score: int) -> str:
    return str(_stable_uuid4(f"misp-event|day|{day}|{min_score}"))


def feed_snapshot(con, n_days: int, min_score: int) -> tuple[dict, list[str], dict[str, dict]]:
    """manifest, hashes.csv lines and the events themselves, built together from one read so that
    a MISP fetch (manifest first, then each event) always sees matching files."""
    manifest: dict = {}
    hashes: list[str] = []
    events: dict[str, dict] = {}
    for day in days(n_days):
        ev = day_event(con, day, min_score)
        if not ev["Event"]["Attribute"]:
            continue
        manifest.update(manifest_entry(ev))
        hashes += hash_lines(ev)
        events[ev["Event"]["uuid"]] = ev
    return manifest, hashes, events
