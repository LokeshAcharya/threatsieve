"""Is the score still sensible? Run before and after every scoring change, on a COPY of the database:

    cp var/threatsieve.db /tmp/copy.db && .venv/bin/python -m threatsieve.evaluate /tmp/copy.db

There are no labels, so each operator in turn plays the judge: its listings are hidden, every other IP is scored
without them (and without IPsum, which would leak them back in), and a good score ranks the hidden ones high.
  auc    chance that a hidden IP scores above one the judge does not list (50 = guessing)
  bands  share of each score band the judge lists; it should rise from left to right
Judges list only part of what is bad, so compare runs with each other; a band is not a precision.
Lists that watch the same thing (SSH brute force) agree more. Read-only; prints counts, never indicators.
"""

from __future__ import annotations

import itertools
import sqlite3
import sys
from pathlib import Path

from . import feeds, guard, scoring, warninglists

BANDS = (1, 40, 50, 60, 70, 80, 90, 101)
MIN_LISTED = 1000  # smaller operators give noisy rates
MIN_HIDDEN = 500  # same for operators whose listings hardly anybody else shares (abuse.ch)


def load(con) -> dict[int, list[dict]]:
    out: dict[int, list[dict]] = {}
    for iid, feed, category, last_seen, detail in con.execute(
        """SELECT s.indicator_id, s.feed, s.category, s.last_seen, s.detail
           FROM sighting s JOIN indicator i ON i.id = s.indicator_id
           WHERE i.type = 'ip' AND s.feed NOT LIKE 'enrich:%'"""
    ):
        out.setdefault(iid, []).append({"feed": feed, "category": category, "last_seen": last_seen, "detail": detail})
    return out


def judge(ips: dict[int, list[dict]], operator: str, now: int) -> dict:
    """Hide one operator; how well does the score from everybody else predict its listings?"""
    listed, other = [0] * 101, [0] * 101
    for sightings in ips.values():
        rest = [
            s for s in sightings if s["feed"] not in feeds.AGGREGATE_FEEDS and feeds.operator_of(s["feed"]) != operator
        ]
        if not rest:
            continue
        value = scoring.score("ip", rest, now)[0]
        if value:
            hit = any(feeds.operator_of(s["feed"]) == operator for s in sightings)
            (listed if hit else other)[value] += 1
    n_hit, n_miss = sum(listed), sum(other)
    below, wins = 0, 0.0
    for value in range(101):
        wins += listed[value] * (below + other[value] / 2)
        below += other[value]
    rates = []
    for lo, hi in itertools.pairwise(BANDS):
        n = sum(listed[lo:hi]) + sum(other[lo:hi])
        rates.append((n, 100 * sum(listed[lo:hi]) / n if n else None))
    return {"hidden": n_hit, "auc": 100 * wins / (n_hit * n_miss) if n_hit and n_miss else None, "bands": rates}


def operators(ips: dict[int, list[dict]], minimum: int = MIN_LISTED) -> list[str]:
    count: dict[str, int] = {}
    for sightings in ips.values():
        for op in {
            feeds.operator_of(s["feed"])
            for s in sightings
            if s["feed"] not in feeds.AGGREGATE_FEEDS
            and not scoring.retired(s["feed"])
            and s["category"] not in scoring.CONTEXT_CATEGORIES
        }:
            count[op] = count.get(op, 0) + 1
    return sorted((op for op, n in count.items() if n >= minimum), key=lambda op: -count[op])


def unsafe(con, min_score: int = 70) -> dict[str, int]:
    """Known-harmless values in the blocking range before the export guard. Drive these to zero."""
    out = {"private or reserved": 0, "research scanner": 0, "shared infrastructure": 0}
    nobody = guard.UserAllowlist(())
    for type_, value in con.execute(
        "SELECT type, value FROM indicator WHERE type IN ('ip','cidr') AND score >= ?", (min_score,)
    ):
        reason = guard.refuse(type_, value, None, nobody)
        if reason in out:
            out[reason] += 1
    return out


def report(con, now: int | None = None) -> str:
    now = now or con.execute("SELECT max(last_seen) FROM sighting").fetchone()[0]
    ips = load(con)
    heads = [f"{lo}-{hi - 1}" for lo, hi in itertools.pairwise(BANDS)]
    lines = [f"{'hidden operator':<18}{'listed':>8}{'auc':>7}  " + "".join(f"{h:>8}" for h in heads)]
    aucs = []
    for op in operators(ips):
        r = judge(ips, op, now)
        if r["auc"] is None or r["hidden"] < MIN_HIDDEN:
            continue
        aucs.append(r["auc"])
        bands = "".join(f"{'-' if rate is None or n < 50 else f'{rate:.1f}%':>8}" for n, rate in r["bands"])
        lines.append(f"{op:<18}{r['hidden']:>8}{r['auc']:>7.1f}  {bands}")
    lines.append(f"mean auc {sum(aucs) / len(aucs):.1f}" if aucs else "too little data")
    lines.append(f"stored score >= 70 but harmless: {unsafe(con)}")
    if warninglists.networks_missing():
        lines.append("warning: no scanner lists downloaded yet, so scanners are not counted")
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    if len(argv) != 1 or not Path(argv[0]).is_file():
        print(__doc__)
        return 2
    con = sqlite3.connect(f"{Path(argv[0]).resolve().as_uri()}?mode=ro", uri=True)
    try:
        print(report(con))
    finally:
        con.close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
