"""Scoring: combine sightings from independent operators, fade with time, respect allowlists.

score = max(100 × (1 − Π(1 − wᵢ·fᵢ/100)), IPsum)   ("noisy-OR": more independent operators → higher)
  i  = operator (abuse.ch, Dataplane.org, …): its feeds and lookups give one vote, the strongest
  wᵢ = feed weight (0–100)
  IPsum = a list of lists, mostly ones collected here too: a floor (grows with its list count), never added.
          Ignored for Tor exits, which reach its source lists for being Tor.
  fᵢ = 0.5 ^ (days since the feed last listed it, after a grace period / half-life of the type)
"""

from __future__ import annotations

import json

from .feeds import AGGREGATE_FEEDS, FEEDS_BY_ID, operator_of

DAY = 86400
HALF_LIFE_DAYS = {"ip": 10, "cidr": 45, "domain": 30, "url": 14, "asn": 90, "email": 60}
CONTEXT_CATEGORIES = {"tor"}  # tags, never score
STRONG_WEIGHT = 70
# ThreatFox fills in confidence 50 when the submitter gives none (threatfox.abuse.ch/api, "Default: 50"),
# so anything under 75 is an unvetted report: worth a look, not enough to block on its own.
THREATFOX_VETTED = 75
THREATFOX_UNVETTED_WEIGHT = 55


def feed_weight(feed_id: str, detail: dict | None = None) -> int:
    if feed_id == "ipsum":
        count = int((detail or {}).get("lists", 1))
        return min(90, 15 + 10 * count)
    f = FEEDS_BY_ID.get(feed_id)
    if feed_id == "abusech-threatfox" and int((detail or {}).get("confidence") or 0) < THREATFOX_VETTED:
        return THREATFOX_UNVETTED_WEIGHT
    if f:
        return f.weight
    if feed_id.startswith("enrich:"):
        return int((detail or {}).get("weight", 0))
    return 30


def retired(feed_id: str) -> bool:
    """Switched off in the catalog: old sightings stay stored but give no score and no tag."""
    f = FEEDS_BY_ID.get(feed_id)
    return f is not None and not f.enabled


def freshness(type_: str, feed_id: str, last_seen: int, now: int) -> float:
    half = HALF_LIFE_DAYS.get(type_)
    if half is None:  # hashes, CVEs: never fade
        return 1.0
    f = FEEDS_BY_ID.get(feed_id)
    grace = 2 * (f.interval if f else DAY) + 3600
    age = max(0, now - last_seen - grace)
    return 0.5 ** (age / (half * DAY))


def is_current(feed_id: str, last_seen: int, now: int) -> bool:
    f = FEEDS_BY_ID.get(feed_id)
    grace = 2 * (f.interval if f else DAY) + 3600
    return now - last_seen <= grace


def combine(parts: list[float]) -> int:
    keep = 1.0
    for p in parts:
        keep *= 1 - max(0.0, min(100.0, p)) / 100
    return round(100 * (1 - keep))


def score(
    type_: str,
    sightings: list[dict],
    now: int,
    *,
    allowlisted: bool = False,
    benign_scanner: bool = False,
    inherited: list[dict] | None = None,
    user_allowlisted: bool = False,
    strong_needed: int = 2,
) -> tuple[int, str, list[str]]:
    """sightings: dicts with feed, category, last_seen, detail.  inherited: sightings of a
    containing network/ASN (count at 60 %).  Returns (score, verdict, tags).

    allowlisted: a popular site (Tranco, Umbrella). Capped, unless `strong_needed` operators with a strong
    feed list it: 2 for a site as a whole, 1 for one exact URL on it (see store.strong_needed).
    user_allowlisted: on the user's own list. Absolute: always 0, whatever the feeds say."""
    votes: dict[str, float] = {}  # operator -> its strongest sighting
    tags, strong, floor = set(), set(), 0.0
    tor = any(s["category"] == "tor" and freshness(type_, s["feed"], s["last_seen"], now) >= 0.5 for s in sightings)
    for s in sightings:
        if retired(s["feed"]):
            continue
        detail = s["detail"] if isinstance(s["detail"], dict) else json.loads(s["detail"] or "{}")
        tags.add(s["category"])
        if detail.get("malware"):
            tags.add(str(detail["malware"]).lower())
        if s["category"] in CONTEXT_CATEGORIES:
            continue
        w = feed_weight(s["feed"], detail)
        value = w * freshness(type_, s["feed"], s["last_seen"], now)
        if s["feed"] in AGGREGATE_FEEDS:
            floor = max(floor, 0.0 if tor else value)
            continue
        op = operator_of(s["feed"])
        if w >= STRONG_WEIGHT:
            strong.add(op)
        votes[op] = max(votes.get(op, 0.0), value)
    for s in inherited or []:
        if retired(s["feed"]):
            continue
        detail = s["detail"] if isinstance(s["detail"], dict) else json.loads(s["detail"] or "{}")
        w = feed_weight(s["feed"], detail) * 0.6
        op = operator_of(s["feed"])
        votes[op] = max(votes.get(op, 0.0), w * freshness("cidr", s["feed"], s["last_seen"], now))
        tags.add("in-" + s["category"])
    value = max(combine(list(votes.values())), round(floor))
    if user_allowlisted:
        return 0, "allowlisted", sorted(tags | {"allowlisted"})
    if allowlisted and len(strong) < strong_needed:
        value = min(value, 15)
        tags.add("allowlisted")
    if benign_scanner:
        value = min(value, 25)
        tags.add("benign-scanner")
    return value, verdict(value, tags, allowlisted, benign_scanner), sorted(tags)


def roles(type_: str, sightings: list[dict], now: int) -> list[str]:
    """How score() used each sighting, for the "Why this verdict" table:
    vote     the strongest sighting of its operator: added to the other votes
    same     its operator already votes with a stronger sighting
    floor    a list of lists: sets a minimum, never added
    tor      the same, but ignored because this is a Tor exit
    context  a label only        retired  a feed that is no longer used"""
    tor = any(s["category"] == "tor" and freshness(type_, s["feed"], s["last_seen"], now) >= 0.5 for s in sightings)
    out, best = [], {}  # best: operator -> (points, position in out)
    for s in sightings:
        if retired(s["feed"]):
            out.append("retired")
        elif s["category"] in CONTEXT_CATEGORIES:
            out.append("context")
        elif s["feed"] in AGGREGATE_FEEDS:
            out.append("tor" if tor else "floor")
        else:
            detail = s["detail"] if isinstance(s["detail"], dict) else json.loads(s["detail"] or "{}")
            points = feed_weight(s["feed"], detail) * freshness(type_, s["feed"], s["last_seen"], now)
            op = operator_of(s["feed"])
            if op in best and best[op][0] >= points:
                out.append("same")
                continue
            if op in best:
                out[best[op][1]] = "same"
            best[op] = (points, len(out))
            out.append("vote")
    return out


def verdict(value: int, tags: set, allowlisted: bool, benign_scanner: bool) -> str:
    if value >= 70:
        return "malicious"
    if value >= 40:
        return "suspicious"
    if benign_scanner:
        return "scanner"
    if allowlisted:
        return "allowlisted"
    if value > 0:
        return "low"
    if tags:
        return "context"
    return "unknown"


VERDICT_LABELS = {
    "malicious": "Malicious",
    "suspicious": "Suspicious",
    "low": "Low risk",
    "scanner": "Benign scanner",
    "allowlisted": "Allowlisted",
    "context": "Context only",
    "unknown": "No data",
}
