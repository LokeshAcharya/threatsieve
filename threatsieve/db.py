"""SQLite storage. WAL mode lets the GUI read while the background jobs write."""

from __future__ import annotations

import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS indicator (
    id          INTEGER PRIMARY KEY,
    type        TEXT NOT NULL,          -- ip | cidr | domain | url | asn | md5 | sha1 | sha256 | cve
    value       TEXT NOT NULL,
    first_seen  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL,
    score       INTEGER NOT NULL DEFAULT 0,
    verdict     TEXT NOT NULL DEFAULT 'unknown',
    tags        TEXT NOT NULL DEFAULT '[]',
    net_start   INTEGER,                -- IPv4 ip/cidr as integers, for range matching
    net_end     INTEGER,
    host        TEXT,                   -- domain of a URL, for pivoting
    UNIQUE(type, value)
);
CREATE INDEX IF NOT EXISTS idx_ind_score ON indicator(score DESC);
CREATE INDEX IF NOT EXISTS idx_ind_last ON indicator(last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_ind_first ON indicator(first_seen DESC);
CREATE INDEX IF NOT EXISTS idx_ind_net ON indicator(net_start, net_end);
CREATE INDEX IF NOT EXISTS idx_ind_host ON indicator(host);

CREATE TABLE IF NOT EXISTS sighting (
    indicator_id INTEGER NOT NULL REFERENCES indicator(id) ON DELETE CASCADE,
    feed         TEXT NOT NULL,
    category     TEXT NOT NULL,
    first_seen   INTEGER NOT NULL,
    last_seen    INTEGER NOT NULL,
    times_seen   INTEGER NOT NULL DEFAULT 1,
    detail       TEXT NOT NULL DEFAULT '{}',
    collected_at INTEGER,               -- when this tool last received it (last_seen can be an event date)
    PRIMARY KEY (indicator_id, feed)
);
CREATE INDEX IF NOT EXISTS idx_sight_feed ON sighting(feed, first_seen);
CREATE INDEX IF NOT EXISTS idx_sight_malware ON sighting(json_extract(detail, '$.malware'))
    WHERE json_extract(detail, '$.malware') IS NOT NULL;

CREATE TABLE IF NOT EXISTS enrichment (
    provider    TEXT NOT NULL,
    type        TEXT NOT NULL,
    value       TEXT NOT NULL,
    fetched_at  INTEGER NOT NULL,
    ok          INTEGER NOT NULL,
    data        TEXT NOT NULL,
    PRIMARY KEY (provider, type, value)
);

CREATE TABLE IF NOT EXISTS feed_state (
    feed          TEXT PRIMARY KEY,
    enabled       INTEGER NOT NULL DEFAULT 1,
    last_fetch    INTEGER,
    last_ok       INTEGER,
    last_error    TEXT,
    item_count    INTEGER,
    content_hash  TEXT,
    last_change   INTEGER,
    source_date   TEXT                -- date the provider printed in the file, if any
);

CREATE TABLE IF NOT EXISTS retry_item (   -- articles/events that failed to download (see retry.py)
    feed      TEXT NOT NULL,
    key       TEXT NOT NULL,
    data      TEXT NOT NULL,
    tries     INTEGER NOT NULL,
    next_try  INTEGER NOT NULL,
    error     TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (feed, key)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS quota (
    provider TEXT NOT NULL,
    day      TEXT NOT NULL,
    used     INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (provider, day)
);

CREATE TABLE IF NOT EXISTS allow_domain (
    domain TEXT NOT NULL,
    rank   INTEGER NOT NULL,
    list   TEXT NOT NULL,
    PRIMARY KEY (domain, list)            -- a domain can be on both lists; replacing one keeps the other
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS asn_range (
    start   INTEGER PRIMARY KEY,
    end     INTEGER NOT NULL,
    asn     INTEGER NOT NULL,
    country TEXT,
    name    TEXT
);

CREATE TABLE IF NOT EXISTS kev (
    cve          TEXT PRIMARY KEY,
    vendor       TEXT, product TEXT, name TEXT,
    date_added   TEXT, due_date TEXT,
    ransomware   TEXT, description TEXT, action TEXT, notes TEXT
);

CREATE TABLE IF NOT EXISTS epss (
    cve        TEXT PRIMARY KEY,
    chance     REAL NOT NULL,  -- of being exploited in the next 30 days, 0 to 1
    percentile REAL NOT NULL
) WITHOUT ROWID;

-- "What I run" (products.py): the user's list, the products of exploited and high-EPSS CVEs, and when each was new.
CREATE TABLE IF NOT EXISTS my_product (
    id      INTEGER PRIMARY KEY,
    vendor  TEXT NOT NULL COLLATE NOCASE,
    product TEXT NOT NULL COLLATE NOCASE,   -- '' = everything by this vendor
    version TEXT NOT NULL DEFAULT '',       -- '' = not stated; "10.2.7, 11.0.3" = two in use
    added   INTEGER NOT NULL,
    UNIQUE(vendor, product)
);
CREATE TABLE IF NOT EXISTS my_product_name (  -- the user's answer to "is this similar name yours too?"
    product_id INTEGER NOT NULL REFERENCES my_product(id) ON DELETE CASCADE,
    name       TEXT NOT NULL COLLATE NOCASE,
    same       INTEGER NOT NULL,              -- 1 = the same product, 0 = another one
    PRIMARY KEY (product_id, name)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS cve_product (    -- names from ENISA (euvd.py) and NVD (nvd.py)
    cve      TEXT NOT NULL,
    source   TEXT NOT NULL,                 -- enisa | nvd
    vendor   TEXT NOT NULL,                 -- '' = not known
    product  TEXT NOT NULL,                 -- '' = this source names no product for this CVE
    versions TEXT NOT NULL,                 -- JSON list of the affected versions, as the source writes them
    ts       INTEGER NOT NULL,              -- when it was read
    PRIMARY KEY (cve, source, vendor, product)
);
CREATE TABLE IF NOT EXISTS cve_news (
    cve  TEXT NOT NULL,
    why  TEXT NOT NULL,                     -- kev: CISA lists it | epss: its score became high
    ts   INTEGER NOT NULL,                  -- when this tool saw it; 0 = it was so before the tool looked
    seen INTEGER NOT NULL DEFAULT 0,        -- the user marked it as checked
    PRIMARY KEY (cve, why)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS watch (
    value  TEXT PRIMARY KEY,
    type   TEXT NOT NULL,
    note   TEXT NOT NULL DEFAULT '',
    added  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS report (
    id         INTEGER PRIMARY KEY,
    source     TEXT NOT NULL,
    title      TEXT NOT NULL,
    link       TEXT NOT NULL UNIQUE,
    published  INTEGER NOT NULL,
    fetched_at INTEGER NOT NULL,
    ioc_count  INTEGER NOT NULL DEFAULT 0,
    attack     TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS report_pub ON report(published DESC);
CREATE TABLE IF NOT EXISTS report_ioc (
    report_id INTEGER NOT NULL REFERENCES report(id) ON DELETE CASCADE,
    type      TEXT NOT NULL,
    value     TEXT NOT NULL,
    PRIMARY KEY (report_id, type, value)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS report_ioc_value ON report_ioc(type, value);
CREATE TABLE IF NOT EXISTS attack_technique (
    id      TEXT PRIMARY KEY,          -- T1059 / T1059.001
    name    TEXT NOT NULL,
    tactics TEXT NOT NULL DEFAULT ''   -- comma-separated kill-chain phases
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);
-- Verdict / score changes over time (the indicator timeline). Written by store.rescore.
CREATE TABLE IF NOT EXISTS score_history (
    indicator_id INTEGER NOT NULL REFERENCES indicator(id) ON DELETE CASCADE,
    ts           INTEGER NOT NULL,
    score        INTEGER NOT NULL,
    verdict      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS score_history_ind ON score_history(indicator_id, ts);
-- Analyst notes on any indicator (kept by value, so they survive indicator expiry).
CREATE TABLE IF NOT EXISTS note (
    id     INTEGER PRIMARY KEY,
    type   TEXT NOT NULL,
    value  TEXT NOT NULL,
    ts     INTEGER NOT NULL,
    text   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS note_value ON note(type, value);
-- Cases (investigations): observables + a timeline of notes, closed with a resolution (TheHive model).
CREATE TABLE IF NOT EXISTS case_file (
    id          INTEGER PRIMARY KEY,
    title       TEXT NOT NULL,
    summary     TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'open',   -- open | resolved | false_positive | duplicate
    tlp         TEXT NOT NULL DEFAULT 'amber',
    created     INTEGER NOT NULL,
    updated     INTEGER NOT NULL,
    uuid        TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS case_item (
    case_id INTEGER NOT NULL REFERENCES case_file(id) ON DELETE CASCADE,
    type    TEXT NOT NULL,
    value   TEXT NOT NULL,
    added   INTEGER NOT NULL,
    comment TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (case_id, type, value)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS case_item_value ON case_item(type, value);
CREATE TABLE IF NOT EXISTS case_event (
    id      INTEGER PRIMARY KEY,
    case_id INTEGER NOT NULL REFERENCES case_file(id) ON DELETE CASCADE,
    ts      INTEGER NOT NULL,
    kind    TEXT NOT NULL,                    -- note | added | removed | status
    text    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS case_event_case ON case_event(case_id, ts);
"""

# The IntelMQ SQL output bot inserts exactly these event fields (see intelmq_conf.OUTPUT_FIELDS).
EVENT_FIELDS = [
    "time.source",
    "time.observation",
    "feed.name",
    "feed.provider",
    "feed.url",
    "classification.type",
    "classification.taxonomy",
    "classification.identifier",
    "source.ip",
    "source.network",
    "source.fqdn",
    "source.url",
    "source.asn",
    "source.as_name",
    "source.port",
    "source.geolocation.cc",
    "destination.ip",
    "destination.fqdn",
    "destination.url",
    "destination.port",
    "malware.name",
    "malware.hash.md5",
    "malware.hash.sha1",
    "malware.hash.sha256",
    "protocol.application",
    "event_description.text",
    "comment",
    "extra",
]


def connect(path: Path = config.DB_PATH) -> sqlite3.Connection:
    con = sqlite3.connect(path, timeout=30)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    con.execute("PRAGMA busy_timeout=30000")
    con.execute("PRAGMA foreign_keys=ON")
    return con


@contextmanager
def session(path: Path = config.DB_PATH):
    con = connect(path)
    try:
        yield con
        con.commit()
    finally:
        con.close()


def prepare(con) -> None:
    """Create missing tables and bring an older database up to date. Safe to run on every start."""
    columns = {r[1] for r in con.execute("PRAGMA table_info(cve_product)")}
    if columns and "versions" not in columns:  # downloaded names only; they are read again, now with versions
        con.execute("DROP TABLE cve_product")
        con.execute("DELETE FROM meta WHERE key='euvd:all'")
    con.executescript(SCHEMA)
    if "collected_at" not in {r[1] for r in con.execute("PRAGMA table_info(sighting)")}:
        con.execute("ALTER TABLE sighting ADD COLUMN collected_at INTEGER")
    if "version" not in {r[1] for r in con.execute("PRAGMA table_info(my_product)")}:
        con.execute("ALTER TABLE my_product ADD COLUMN version TEXT NOT NULL DEFAULT ''")
    if con.execute("SELECT 1 FROM sighting WHERE collected_at IS NULL LIMIT 1").fetchone():
        # Rows from before the column existed (or written by an older version after a downgrade). Lists were
        # stored with the fetch time. For archive feeds it is unknown: count from today, which only keeps more.
        from .feeds import ARCHIVE_FEEDS

        marks = ",".join("?" * len(ARCHIVE_FEEDS))
        con.execute(
            f"""UPDATE sighting SET collected_at = CASE WHEN feed IN ({marks}) THEN ? ELSE last_seen END
                WHERE collected_at IS NULL""",  # noqa: S608 - bound params only
            (*ARCHIVE_FEEDS, now()),
        )
    if [r[1] for r in con.execute("PRAGMA table_info(allow_domain)") if r[5]] == ["domain"]:
        # Was one row per domain. Rebuilt in one transaction; the next daily fetch fills in the overlaps.
        con.commit()
        with con:
            con.execute("BEGIN IMMEDIATE")
            con.execute("ALTER TABLE allow_domain RENAME TO allow_domain_old")
            con.execute("""CREATE TABLE allow_domain (domain TEXT NOT NULL, rank INTEGER NOT NULL, list TEXT NOT NULL,
                           PRIMARY KEY (domain, list)) WITHOUT ROWID""")
            con.execute("INSERT INTO allow_domain SELECT domain, rank, list FROM allow_domain_old")
            con.execute("DROP TABLE allow_domain_old")
    con.commit()


def init() -> None:
    config.ensure_dirs()
    with session() as con:
        prepare(con)
        if get_meta(con, "history_since") is None:  # verdict timeline starts when this table appeared
            set_meta(con, "history_since", str(now()))
    init_events_db()


def init_events_db() -> None:
    """Create the table IntelMQ's SQL output writes to (IntelMQ only ships Postgres DDL)."""
    cols = ",\n".join(f'    "{f}" TEXT' for f in EVENT_FIELDS)
    with session(config.EVENTS_DB) as con:
        con.execute(f'CREATE TABLE IF NOT EXISTS events (\n    "id" INTEGER PRIMARY KEY AUTOINCREMENT,\n{cols}\n)')


def now() -> int:
    return int(time.time())


def get_meta(con, key, default=None):
    row = con.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return row[0] if row else default


def set_meta(con, key, value) -> None:
    con.execute(
        "INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value))
    )


def loads(text, default=None):
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return default
