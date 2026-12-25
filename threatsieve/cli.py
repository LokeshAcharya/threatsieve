"""Command-line helpers used by threatsieve.sh (and handy on their own).

python -m threatsieve.cli init              create databases, IntelMQ config folders, runtime.yaml
python -m threatsieve.cli lookup <value>    look an indicator up in the local data
python -m threatsieve.cli collect [feed]    run built-in collectors now (all, or one)
python -m threatsieve.cli aggregate         merge pending IntelMQ events
python -m threatsieve.cli rescore           recompute every score
python -m threatsieve.cli stats             counts per type/verdict and feed health
python -m threatsieve.cli demo-seed         fill an empty database with demo data (THREATSIEVE_VAR must point elsewhere)
"""

from __future__ import annotations

import json
import sys

from . import aggregator, collectors, db, intelmq_conf, ioc, store
from .enrich import ago
from .feeds import FEEDS


def cmd_init() -> None:
    db.init()
    intelmq_conf.setup()
    print("Databases and IntelMQ configuration ready.")


def cmd_lookup(value: str) -> int:
    res = ioc.detect(value)
    if not res:
        print(f"'{value}' is not a recognised indicator", file=sys.stderr)
        return 2
    t, v = res
    with db.session() as con:
        r = con.execute("SELECT * FROM indicator WHERE type=? AND value=?", (t, v)).fetchone()
        print(f"{ioc.TYPE_LABELS[t]}: {v}")
        if not r:
            print("  Not in any feed.")
        else:
            print(f"  Score {r['score']}/100 · {r['verdict']} · tags: {', '.join(json.loads(r['tags'])) or '-'}")
            for s in store.sightings_of(con, r["id"]):
                print(f"  - {s['feed']:<24} {s['category']:<12} last seen {ago(s['last_seen'])}")
        if t == "ip":
            a = store.asn_for_ip(con, v)
            if a:
                print(f"  AS{a['asn']} {a['name']} ({a['country']})")
    return 0


def cmd_collect(feed: str | None) -> None:
    ids = [feed] if feed else [f.id for f in FEEDS if f.kind == "native"]
    for fid in ids:
        print(collectors.run(fid, force=bool(feed)))


def cmd_stats() -> None:
    with db.session() as con:
        print("Indicators:", dict(con.execute("SELECT type, count(*) FROM indicator GROUP BY type").fetchall()))
        print("Verdicts:  ", dict(con.execute("SELECT verdict, count(*) FROM indicator GROUP BY verdict").fetchall()))
    print("Pending IntelMQ events:", aggregator.pending_events())
    from .health import feeds_overview

    for r in feeds_overview():
        print(f"  {r['status']:<10} {r['feed'].id:<24} {r['message'][:80]}")


def cmd_demo_seed() -> int:
    from . import config, demo

    if config.VAR.resolve() == (config.ROOT / "var").resolve():
        print("Refusing: demo data goes in its own folder (set THREATSIEVE_VAR, as ./threatsieve.sh demo does).")
        return 2
    db.init()
    with db.session() as con:
        print("demo data:", demo.seed(con))
    return 0


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 1
    cmd, rest = argv[0], argv[1:]
    if cmd == "init":
        cmd_init()
    elif cmd == "lookup" and rest:
        return cmd_lookup(" ".join(rest))
    elif cmd == "collect":
        cmd_collect(rest[0] if rest else None)
    elif cmd == "aggregate":
        print(aggregator.run_once())
    elif cmd == "rescore":
        with db.session() as con:
            print("changed:", store.rescore(con))
    elif cmd == "stats":
        cmd_stats()
    elif cmd == "demo-seed":
        return cmd_demo_seed()
    else:
        print(__doc__)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
