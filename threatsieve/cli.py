"""Command-line helpers used by threatsieve.sh (and handy on their own).

python -m threatsieve.cli init              create databases, IntelMQ config folders, runtime.yaml
python -m threatsieve.cli lookup <value>    look an indicator up in the local data
python -m threatsieve.cli brief [1|3|7]      the daily brief as plain text, for the last 1, 3 or 7 days
python -m threatsieve.cli collect [feed]    run built-in collectors now (all, or one)
python -m threatsieve.cli collect-intelmq   start every IntelMQ collector not run in the last hour
python -m threatsieve.cli aggregate         merge pending IntelMQ events
python -m threatsieve.cli rescore           recompute every score
python -m threatsieve.cli stats             counts per type/verdict and feed health
python -m threatsieve.cli backup [--no-keys]  copy the database and settings to var/backups/
python -m threatsieve.cli restore <folder>  put a backup back (the tool must be stopped)
python -m threatsieve.cli demo-seed         fill an empty database with demo data (THREATSIEVE_VAR must point elsewhere)
"""

from __future__ import annotations

import json
import sys

from . import aggregator, collectors, db, epss, intelmq_conf, ioc, store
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
        if t == "cve":
            k = con.execute("SELECT name, date_added FROM kev WHERE cve=?", (v,)).fetchone()
            loaded = con.execute("SELECT 1 FROM kev LIMIT 1").fetchone()
            missing = "  CISA KEV: not listed" if loaded else "  CISA KEV: not downloaded yet"
            print(f"  CISA KEV: exploited, added {k[1]}: {k[0]}" if k else missing)
            e = epss.of(con, v)
            print(
                f"  EPSS: {epss.chance(e['chance'])} in 30 days, {epss.rank(e['percentile'])}"
                if e
                else "  EPSS: no score"
            )
    return 0


def cmd_brief(days: str) -> int:
    from . import brief

    if days not in map(str, brief.PERIODS):
        print(f"The period is {', '.join(map(str, brief.PERIODS))} days, not '{days}'", file=sys.stderr)
        return 2
    print(brief.text(brief.build(int(days))))
    return 0


def cmd_collect(feed: str | None) -> None:
    ids = [feed] if feed else [f.id for f in FEEDS if f.kind == "native"]
    for fid in ids:
        print(collectors.run(fid, force=bool(feed)))


def cmd_collect_intelmq() -> None:
    from . import intelmq_fetch

    with db.session() as con:
        off = {r[0] for r in con.execute("SELECT feed FROM feed_state WHERE enabled=0")}
    for f in FEEDS:
        if f.kind == "intelmq" and f.enabled and f.id not in off:
            print(f"{f.id}: {intelmq_fetch.start(f.id)}")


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


def cmd_backup(rest: list[str]) -> int:
    from . import backup

    try:
        d = backup.create(keys="--no-keys" not in rest)
    except (backup.BackupError, OSError) as exc:
        print(f"Backup failed: {exc}", file=sys.stderr)
        return 1
    size = sum(f.stat().st_size for f in d.iterdir()) / 1e6
    print(f"Backup written to {d} ({size:.0f} MB)")
    if (d / "settings.json").exists():
        print("It contains your API keys: keep it private, or use --no-keys.")
    return 0


def cmd_restore(source: str) -> int:
    from pathlib import Path

    from . import backup

    try:
        old = backup.restore(Path(source))
    except (backup.BackupError, OSError) as exc:
        print(f"Nothing was restored: {exc}", file=sys.stderr)
        return 1
    db.init()  # brings an older backup up to the current table layout
    print("Restored." + (f" The previous data is in {old}" if old else ""))
    return 0


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 1
    cmd, rest = argv[0], argv[1:]
    if cmd in ("collect", "collect-intelmq", "aggregate", "rescore", "brief"):
        db.init()  # these need every table: bring an older database up to date
    if cmd == "init":
        cmd_init()
    elif cmd == "lookup" and rest:
        return cmd_lookup(" ".join(rest))
    elif cmd == "brief":
        return cmd_brief(rest[0] if rest else "1")
    elif cmd == "collect":
        cmd_collect(rest[0] if rest else None)
    elif cmd == "collect-intelmq":
        cmd_collect_intelmq()
    elif cmd == "aggregate":
        print(aggregator.run_once())
    elif cmd == "rescore":
        with db.session() as con:
            print("changed:", store.rescore(con))
    elif cmd == "stats":
        cmd_stats()
    elif cmd == "backup":
        return cmd_backup(rest)
    elif cmd == "restore" and rest:
        return cmd_restore(rest[0])
    elif cmd == "demo-seed":
        return cmd_demo_seed()
    else:
        print(__doc__)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
