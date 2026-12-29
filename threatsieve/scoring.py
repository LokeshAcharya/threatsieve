"""Scoring: combine sightings from independent feeds, fade with time, respect allowlists.

score = 100 × (1 − Π(1 − wᵢ·fᵢ/100))      ("noisy-OR": more independent sources → higher)
  wᵢ = feed weight (0–100); IPsum weight grows with its list count
  fᵢ = 0.5 ^ (days since the feed last listed it, after a grace period / half-life of the type)
"""

from __future__ import annotations

import json

from .feeds import FEEDS_BY_ID

DAY = 86400
HALF_LIFE_DAYS = {"ip": 10, "cidr": 45, "domain": 30, "url": 14, "asn": 90, "email": 60}
CONTEXT_CATEGORIES = {"tor"}  # tags, never score
STRONG_WEIGHT = 70


def feed_weight(feed_id: str, detail: dict | None = None) -> int:
    if feed_id == "ipsum":
        count = int((detail or {}).get("lists", 1))
        return min(90, 15 + 10 * count)
    f = FEEDS_BY_ID.get(feed_id)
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
) -> tuple[int, str, list[str]]:
    """sightings: dicts with feed, category, last_seen, detail.  inherited: sightings of a
    containing network/ASN (count at 60 %).  Returns (score, verdict, tags)."""
    parts, tags, strong = [], set(), 0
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
        if w >= STRONG_WEIGHT:
            strong += 1
        parts.append(w * freshness(type_, s["feed"], s["last_seen"], now))
    for s in inherited or []:
        if retired(s["feed"]):
            continue
        detail = s["detail"] if isinstance(s["detail"], dict) else json.loads(s["detail"] or "{}")
        w = feed_weight(s["feed"], detail) * 0.6
        parts.append(w * freshness("cidr", s["feed"], s["last_seen"], now))
        tags.add("in-" + s["category"])
    value = combine(parts)
    if allowlisted and strong < 2:
        value = min(value, 15)
        tags.add("allowlisted")
    if benign_scanner:
        value = min(value, 25)
        tags.add("benign-scanner")
    return value, verdict(value, tags, allowlisted, benign_scanner), sorted(tags)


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
