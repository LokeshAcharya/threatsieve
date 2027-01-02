"""Collectors this tool runs itself: formats IntelMQ can't parse, and reference data.

Each collector downloads with conditional GET (ETag / Last-Modified), records feed health in
feed_state, and writes indicators/sightings or reference tables.
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import io
import json
import logging
import re
import zipfile
from datetime import UTC, datetime
from urllib.parse import urlsplit

import httpx

from . import USER_AGENT, config, db, epss, euvd, nvd, products, retry, store, warninglists
from .feeds import ALLOWLIST_TOP, FEEDS_BY_ID, IPSUM_MIN_COUNT

log = logging.getLogger("threatsieve.collectors")


class NotModified(Exception):
    pass


class MissingKey(Exception):
    pass


def _auth(f, key: str) -> tuple[str, dict, dict]:
    """URL, extra headers and query params for feeds that need an API key."""
    url, headers, params = f.url, {}, {}
    if "{key}" in url:
        url = url.replace("{key}", key)  # abuse.ch: key is part of the path
    if f.id == "abuseipdb-blacklist":
        headers = {"Key": key, "Accept": "text/plain"}
        # Free plan: confidenceMinimum is a subscriber feature (list = score 100); cap 10,000 IPs.
        params = {"limit": 10000}
    return url, headers, params


def _secret_safe(text: str, key: str) -> str:
    return text.replace(key, "***") if key else text


HOUR = 3600
DAY = 24 * HOUR
# Providers that ask for a minimum time between downloads, whatever the reason for the download.
# Spamhaus: "Automated downloads must be at least one hour apart", or the address may be firewalled.
MIN_GAP = {"Spamhaus": HOUR}


def too_soon(con, feed_id: str) -> int:
    """Seconds until this feed may be downloaded again (0 = now)."""
    row = con.execute("SELECT last_fetch FROM feed_state WHERE feed=?", (feed_id,)).fetchone()
    since = db.now() - ((row and row[0]) or 0)
    return max(0, MIN_GAP.get(FEEDS_BY_ID[feed_id].provider, 0) - since) if since >= 0 else 0


# Tables that are replaced as a whole. A list shorter than this is not the real thing.
FLOOR = {
    "cisa-kev": 500,
    "epss": 200_000,
    "euvd": 2000,
    "tranco": ALLOWLIST_TOP // 2,
    "umbrella": ALLOWLIST_TOP // 2,
    "iptoasn": 100_000,
}
SHRINK_WAIT = 3 * 86400  # a list that stays under half its old size this long is believed


def _accept(con, feed_id: str, n: int) -> None:
    """Call before replacing a table: refuse junk and sudden shrinking, so the old data stays."""
    floor = FLOOR.get(feed_id, 1)
    if n < floor:
        raise ValueError(f"only {n:,} entries recognised, expected at least {floor:,}. Kept the previous data.")
    row = con.execute("SELECT item_count FROM feed_state WHERE feed=?", (feed_id,)).fetchone()
    before, key = (row and row[0]) or 0, f"shrunk:{feed_id}"
    if n * 2 < before:
        since = int(db.get_meta(con, key) or 0)
        if not since:
            since = db.now()
            with con:
                db.set_meta(con, key, since)
        if db.now() - since < SHRINK_WAIT:
            raise ValueError(f"the list shrank from {before:,} to {n:,} entries. Kept the previous data for now.")
    with con:
        con.execute("DELETE FROM meta WHERE key=?", (key,))


def _need_some(n: int) -> int:
    if not n:
        raise ValueError("no entries recognised in the response (format changed, or an error page?)")
    return n


def forget_version(con, feed_id: str) -> None:
    """Make the next download unconditional."""
    con.execute("DELETE FROM meta WHERE key=?", (f"version:{feed_id}",))


def _still_listed(con, feed_id: str) -> None:
    """304 Not Modified: everything in the last download is still on the list today. Without this, entries
    of a list that rarely changes would fade, and expire although they are still listed."""
    t = db.now()
    with con:
        con.execute(
            """UPDATE sighting SET last_seen=max(last_seen, :t), collected_at=:t WHERE feed=:f AND collected_at=
               (SELECT max(collected_at) FROM sighting WHERE feed=:f)""",
            {"t": t, "f": feed_id},
        )
        con.execute(
            """UPDATE indicator SET last_seen=max(last_seen, :t) WHERE id IN
               (SELECT indicator_id FROM sighting WHERE feed=:f AND collected_at=:t)""",
            {"t": t, "f": feed_id},
        )


def _download(feed_id: str, con) -> tuple[bytes, dict]:
    """Returns the body and its version (ETag, Last-Modified). The caller stores the version only after the
    body was parsed and saved: a 304 answer means "you already have this", which must be true."""
    f = FEEDS_BY_ID[feed_id]
    key = config.api_key(f.needs_key) if f.needs_key else ""
    if f.needs_key and not key:
        raise MissingKey()
    url, auth_headers, params = _auth(f, key)
    headers = {"User-Agent": USER_AGENT, **auth_headers}
    have = con.execute("SELECT item_count FROM feed_state WHERE feed=?", (feed_id,)).fetchone()
    if have and have[0]:
        version = db.loads(db.get_meta(con, f"version:{feed_id}"), {})
        if version.get("etag"):
            headers["If-None-Match"] = version["etag"]
        if version.get("last-modified"):
            headers["If-Modified-Since"] = version["last-modified"]
    try:
        with httpx.Client(timeout=120, follow_redirects=True, headers=headers) as client:
            r = client.get(url, params=params)
    except httpx.HTTPError as exc:  # messages can contain the URL, and so the key
        raise RuntimeError(_secret_safe(f"{type(exc).__name__}: {exc}", key)) from None
    if r.status_code == 304:
        raise NotModified()
    if r.status_code in (401, 403) and f.needs_key:
        raise RuntimeError(f"HTTP {r.status_code}: the API key was rejected. Check it on the Settings page.")
    if r.status_code == 429:
        raise RuntimeError("HTTP 429: rate limited by the provider; will retry later.")
    if r.status_code >= 400:
        raise RuntimeError(_secret_safe(f"HTTP {r.status_code}: {r.text[:160]}", key))
    body = r.content
    if not body.strip():
        raise ValueError("empty response")
    if r.headers.get("content-type", "").startswith("text/html") and feed_id not in ("tranco", "umbrella"):
        raise ValueError("got an HTML page instead of feed data (URL changed?)")
    return body, {h: r.headers[h] for h in ("etag", "last-modified") if h in r.headers}


def _record(
    con,
    feed_id: str,
    *,
    ok: bool,
    count: int | None = None,
    body: bytes | None = None,
    error: str | None = None,
    source_date: str | None = None,
    version: dict | None = None,
    partial: str | None = None,
) -> None:
    """partial: what is missing from a run that otherwise worked ("" = nothing, None = leave as it was)."""
    t = db.now()
    digest = hashlib.sha256(body).hexdigest() if body is not None else None
    row = con.execute("SELECT content_hash, last_change FROM feed_state WHERE feed=?", (feed_id,)).fetchone()
    changed = digest is not None and (row is None or row["content_hash"] != digest)
    with con:
        con.execute("INSERT INTO feed_state(feed) VALUES(?) ON CONFLICT(feed) DO NOTHING", (feed_id,))
        if version is not None:
            db.set_meta(con, f"version:{feed_id}", json.dumps(version))
        if partial is not None:
            db.set_meta(con, f"partial:{feed_id}", partial[:300])
        if ok:
            con.execute(
                """UPDATE feed_state SET last_fetch=?, last_ok=?, last_error=NULL,
                           item_count=coalesce(?, item_count), content_hash=coalesce(?, content_hash),
                           last_change=CASE WHEN ? THEN ? ELSE last_change END,
                           source_date=coalesce(?, source_date) WHERE feed=?""",
                (t, t, count, digest, changed, t, source_date, feed_id),
            )
        else:
            con.execute("UPDATE feed_state SET last_fetch=?, last_error=? WHERE feed=?", (t, error, feed_id))


# ---------- individual parsers ----------
def _ipsum(con, body: bytes) -> tuple[int, str | None]:
    text = body.decode("utf-8", "replace")
    m = re.search(r"#\s*Last update:\s*(.+)", text)
    t = db.now()
    ids, n = [], 0
    with con:
        for line in text.splitlines():
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) != 2 or not parts[1].isdigit():
                continue
            ip, count = parts[0], int(parts[1])
            if count < IPSUM_MIN_COUNT or not store.ioc.is_public_ip(ip):
                continue
            iid = store.upsert_indicator(con, "ip", ip, t)
            store.upsert_sighting(con, iid, "ipsum", "attack", t, {"lists": count})
            ids.append(iid)
            n += 1
        store.rescore(con, ids)
    return _need_some(n), (m.group(1).strip() if m else None)


def _asndrop(con, body: bytes) -> tuple[int, str | None]:
    t, ids, n, ts = db.now(), [], 0, None
    with con:
        for line in body.decode("utf-8", "replace").splitlines():
            rec = db.loads(line, None)
            if not isinstance(rec, dict):
                continue
            if rec.get("type") == "metadata":
                ts = rec.get("timestamp")
                continue
            if "asn" not in rec:
                continue
            iid = store.upsert_indicator(con, "asn", f"AS{int(rec['asn'])}", t)
            store.upsert_sighting(
                con,
                iid,
                "spamhaus-asndrop",
                "bad-asn",
                t,
                {k: rec[k] for k in ("asname", "cc", "rir", "domain") if rec.get(k)},
            )
            ids.append(iid)
            n += 1
        store.rescore(con, ids)
    from datetime import datetime

    return _need_some(n), (datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%d %H:%M UTC") if ts else None)


def _tor(con, body: bytes) -> tuple[int, str | None]:
    t, ids = db.now(), []
    with con:
        for line in body.decode("utf-8", "replace").splitlines():
            ip = line.strip()
            if ip and not ip.startswith("#") and store.ioc.is_public_ip(ip):
                iid = store.upsert_indicator(con, "ip", ip, t)
                store.upsert_sighting(con, iid, "tor-exits", "tor", t, {})
                ids.append(iid)
        store.rescore(con, ids)
    return _need_some(len(ids)), None


def _kev(con, body: bytes) -> tuple[int, str | None]:
    d = json.loads(body)
    vulns = [v for v in d.get("vulnerabilities", []) if v.get("cveID")]
    _accept(con, "cisa-kev", len(vulns))
    with con:
        con.execute("DELETE FROM kev")
        con.executemany(
            "INSERT OR REPLACE INTO kev VALUES(?,?,?,?,?,?,?,?,?,?)",
            [
                (
                    v.get("cveID"),
                    v.get("vendorProject"),
                    v.get("product"),
                    v.get("vulnerabilityName"),
                    v.get("dateAdded"),
                    v.get("dueDate"),
                    v.get("knownRansomwareCampaignUse"),
                    v.get("shortDescription"),
                    v.get("requiredAction"),
                    v.get("notes"),
                )
                for v in vulns
            ],
        )
        products.remember(con, "kev")
    return len(vulns), d.get("catalogVersion")


def _epss(con, body: bytes) -> tuple[int, str | None]:
    text, model, date = epss.unpack(body)
    count = sum(1 for _ in epss.rows(text))
    _accept(con, "epss", count)
    same_model = epss.info(con).get("model") in (None, model)
    with con:
        con.execute("DELETE FROM epss")
        con.executemany("INSERT OR REPLACE INTO epss(cve, chance, percentile) VALUES(?,?,?)", epss.rows(text))
        db.set_meta(con, "epss", json.dumps({"model": model, "date": date}))
        products.remember(con, "epss", news=same_model)  # a new model moves many scores at once; that is no news
    return count, date


def _toplist(con, body: bytes, name: str) -> tuple[int, str | None]:
    with zipfile.ZipFile(io.BytesIO(body)) as z:
        member = z.namelist()[0]
        rows = []
        with z.open(member) as fh:
            for i, rec in enumerate(csv.reader(io.TextIOWrapper(fh, "utf-8", errors="replace"))):
                if i >= ALLOWLIST_TOP:
                    break
                if len(rec) >= 2 and rec[0].isdigit():
                    rows.append((rec[1].strip().lower().rstrip("."), int(rec[0]), name))
    _accept(con, name, len(rows))
    with con:
        con.execute("DELETE FROM allow_domain WHERE list=?", (name,))
        con.executemany(
            """INSERT INTO allow_domain(domain,rank,list) VALUES(?,?,?)
                           ON CONFLICT(domain,list) DO UPDATE SET rank=min(rank,excluded.rank)""",
            rows,
        )
        ids = [r[0] for r in con.execute("SELECT id FROM indicator WHERE type IN ('domain','url')")]
        store.rescore(con, ids)
    return len(rows), None


def _iptoasn(con, body: bytes) -> tuple[int, str | None]:
    rows = []
    for line in gzip.decompress(body).decode("utf-8", "replace").splitlines():
        p = line.split("\t")
        if len(p) < 5:
            continue
        s, e = store.ioc.v4_range("ip", p[0])[0], store.ioc.v4_range("ip", p[1])[0]
        if s is None or e is None:
            continue
        rows.append((s, e, int(p[2]), None if p[3] == "None" else p[3], p[4]))
    _accept(con, "iptoasn", len(rows))
    with con:
        con.execute("DELETE FROM asn_range")
        con.executemany("INSERT OR REPLACE INTO asn_range VALUES(?,?,?,?,?)", rows)
    return len(rows), None


# ---------- keyed feeds ----------
# URLhaus urls_online.txt on 2026-12-27: 360,200 URLs, 349,000 of them (97 %) on raw.githubusercontent.com
# and github.com. Keeping all would more than double the database for one shared platform; the rest of a
# host's URLs are still checked by the URLhaus lookup when an indicator is opened.
URLS_PER_HOST = 1000


def _lines_feed(
    con, body: bytes, feed_id: str, category: str, kind: str, per_host: int | None = None
) -> tuple[int, str | None]:
    """Plain one-value-per-line lists (URLhaus urls_online.txt, MalwareBazaar sha256_recent.txt,
    AbuseIPDB blacklist in text/plain). per_host: keep at most this many URLs per host."""
    t, ids = db.now(), []
    hosts: dict[str, int] = {}
    skipped = 0
    with con:
        for line in body.decode("utf-8", "replace").splitlines():
            v = line.strip()
            if not v or v.startswith("#"):
                continue
            res = store.ioc.detect(v)
            if not res or (kind and res[0] != kind and not (kind == "url" and res[0] == "url")):
                continue
            if res[0] == "ip" and not store.ioc.is_public_ip(res[1]):
                continue
            if per_host and res[0] == "url":
                host = (urlsplit(res[1]).hostname or "").lower()
                hosts[host] = hosts.get(host, 0) + 1
                if hosts[host] > per_host:
                    skipped += 1
                    continue
            iid = store.upsert_indicator(con, res[0], res[1], t)
            store.upsert_sighting(con, iid, feed_id, category, t, {})
            ids.append(iid)
        store.rescore(con, ids)
        if per_host:
            full = sorted((h for h, n in hosts.items() if n > per_host), key=lambda h: -hosts[h])
            db.set_meta(
                con,
                f"note:{feed_id}",
                f"Kept {per_host:,} URLs per host; left out {skipped:,} more on {', '.join(full)}." if skipped else "",
            )
    if not ids and body.strip():
        raise ValueError("no indicators recognised in the response (format changed?)")
    return len(ids), None


def _walk_iocs(obj):
    """Yield dicts that describe one IOC, whatever the JSON nesting (ThreatFox: {id: [ {...} ]})."""
    if isinstance(obj, dict):
        if "ioc_value" in obj or "ioc" in obj:
            yield obj
        else:
            for v in obj.values():
                yield from _walk_iocs(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _walk_iocs(v)


_TF_CATEGORY = {"botnet_cc": "c2", "payload_delivery": "malware", "payload": "malware"}


def _threatfox(con, body: bytes) -> tuple[int, str | None]:
    data = json.loads(body)
    t, ids = db.now(), []
    with con:
        for rec in _walk_iocs(data):
            raw = str(rec.get("ioc_value") or rec.get("ioc") or "").strip()
            if (rec.get("ioc_type") or "").startswith("ip:port") or (
                raw.count(":") == 1 and raw.split(":")[1].isdigit()
            ):
                raw = raw.rsplit(":", 1)[0]
            res = store.ioc.detect(raw)
            if not res or (res[0] == "ip" and not store.ioc.is_public_ip(res[1])):
                continue
            tags = rec.get("tags")
            detail = {
                k: v
                for k, v in {
                    "malware": rec.get("malware_printable") or rec.get("malware"),
                    "threat": rec.get("threat_type"),
                    "confidence": rec.get("confidence_level"),
                    "reference": rec.get("reference"),
                    "source_time": rec.get("first_seen_utc") or rec.get("first_seen"),
                    "tags": ",".join(tags) if isinstance(tags, list) else tags,
                }.items()
                if v
            }
            iid = store.upsert_indicator(con, res[0], res[1], t)
            store.upsert_sighting(
                con, iid, "abusech-threatfox", _TF_CATEGORY.get(rec.get("threat_type"), "malware"), t, detail
            )
            ids.append(iid)
        store.rescore(con, ids)
    if not ids:
        raise ValueError("no IOCs recognised in ThreatFox JSON (format changed?)")
    return len(ids), None


_OTX_TYPES = {
    "IPv4": "ip",
    "IPv6": "ip",
    "domain": "domain",
    "hostname": "domain",
    "URL": "url",
    "URI": "url",
    "FileHash-MD5": "md5",
    "FileHash-SHA1": "sha1",
    "FileHash-SHA256": "sha256",
    "CVE": "cve",
    "CIDR": "cidr",
}


def _otx_run(con) -> tuple[int, str | None, bytes, str]:
    """GET /api/v1/pulses/subscribed?modified_since=… (paginated through 'next'). Incremental."""
    key = config.api_key("otx")
    if not key:
        raise MissingKey()
    since = db.get_meta(con, "otx:since") or datetime.fromtimestamp(db.now() - 30 * 86400, UTC).strftime(
        "%Y-%m-%dT%H:%M:%S"
    )
    url = "https://otx.alienvault.com/api/v1/pulses/subscribed"
    params = {"limit": 50, "modified_since": since}
    # A run stops after 20 pages. The order of the pages is not documented, so "newest seen" must not
    # become the bookmark until the last page was read: the next run continues where this one stopped.
    left = db.loads(db.get_meta(con, "otx:unfinished"), None)
    if left and left["url"].startswith(url):
        url, params, since = left["url"], None, left["newest"]
    t, ids, newest, pages, digest = db.now(), [], since, 0, hashlib.sha256()
    with httpx.Client(timeout=60, headers={"User-Agent": USER_AGENT, "X-OTX-API-KEY": key}) as client:
        while url and pages < 20:  # at most 1,000 pulses per run
            r = client.get(url, params=params)
            if r.status_code in (401, 403):
                raise RuntimeError(f"HTTP {r.status_code}: the OTX key was rejected. Check it on the Settings page.")
            if r.status_code >= 400:
                raise RuntimeError(f"HTTP {r.status_code}: {r.text[:160]}")
            digest.update(r.content)
            data = r.json()
            with con:
                for pulse in data.get("results", []):
                    newest = max(newest, (pulse.get("modified") or "")[:19])
                    fams = [
                        m.get("display_name") or m.get("id") if isinstance(m, dict) else str(m)
                        for m in pulse.get("malware_families") or []
                    ]
                    att = [a.get("id") if isinstance(a, dict) else str(a) for a in pulse.get("attack_ids") or []]
                    detail = {
                        "pulse": (pulse.get("name") or "")[:110],
                        "author": pulse.get("author_name"),
                        "malware": fams[0] if fams else None,
                        "tags": ",".join((pulse.get("tags") or [])[:6]),
                        "attack": ",".join(a for a in att if a)[:200],
                    }
                    detail = {k: v for k, v in detail.items() if v}
                    for ind in pulse.get("indicators") or []:
                        typ = _OTX_TYPES.get(ind.get("type"))
                        if not typ:
                            continue
                        res = store.ioc.detect(str(ind.get("indicator", "")))
                        if not res or (res[0] == "ip" and not store.ioc.is_public_ip(res[1])):
                            continue
                        iid = store.upsert_indicator(con, res[0], res[1], t)
                        store.upsert_sighting(con, iid, "otx-pulses", "attack", t, detail)
                        ids.append(iid)
            url, params, pages = data.get("next"), None, pages + 1
    with con:
        store.rescore(con, ids)
        if url:
            db.set_meta(con, "otx:unfinished", json.dumps({"url": url, "newest": newest}))
        else:
            db.set_meta(con, "otx:since", newest)
            con.execute("DELETE FROM meta WHERE key='otx:unfinished'")
    note = "more pulses to fetch; continues with the next run" if url else ""
    return len(ids), f"pulses modified since {since[:10]}", digest.digest(), note


_MISP_TYPES = {
    "ip-dst": "ip",
    "ip-src": "ip",
    "ip-dst|port": "ip",
    "ip-src|port": "ip",
    "domain": "domain",
    "hostname": "domain",
    "domain|ip": "domain",
    "url": "url",
    "md5": "md5",
    "sha1": "sha1",
    "sha256": "sha256",
    "filename|md5": "md5",
    "filename|sha1": "sha1",
    "filename|sha256": "sha256",
}
_HASHES = {"md5", "sha1", "sha256"}


# Automated daily bulk dumps (tens of thousands of DGA/tracker domains each) would bury the curated
# reports; Maltrail is its own project and can be added as a separate feed if wanted.
_CIRCL_SKIP = ("Maltrail IOC for",)


def _circl_event(client, base: str, uuid_: str):
    """The event, or a text saying why it could not be read."""
    try:
        er = client.get(f"{base}{uuid_}.json")
        return er.json().get("Event", {}) if er.status_code == 200 else f"HTTP {er.status_code}"
    except (httpx.HTTPError, ValueError, AttributeError) as exc:
        return type(exc).__name__


def _circl_run(con) -> tuple[int, str | None, bytes, str]:
    """MISP feed: manifest.json lists events. Oldest-first, ≤100 events per run (4 parallel downloads),
    remembering the last event timestamp so the next run continues. Window: last 365 days."""
    from concurrent.futures import ThreadPoolExecutor

    base = "https://www.circl.lu/doc/misp/feed-osint/"
    done = int(db.get_meta(con, "circl:since") or 0)
    floor = db.now() - 365 * 86400
    with httpx.Client(timeout=60, headers={"User-Agent": USER_AGENT}) as client:
        r = client.get(base + "manifest.json")
        r.raise_for_status()
        manifest = r.json()
        _need_some(len(manifest))
        pending = sorted(
            (int(v.get("timestamp", 0)), k, v.get("info", ""))
            for k, v in manifest.items()
            if int(v.get("timestamp", 0)) > max(done, floor) and not str(v.get("info", "")).startswith(_CIRCL_SKIP)
        )
        new = pending[:100]
        # The bookmark is a time: take every event with the same time as the last one, or they are lost.
        new += [p for p in pending[100:] if p[0] == new[-1][0]]
        again = [(d["ts"], d["uuid"], d["info"]) for d in retry.due(con, "circl-osint", 20)]
        batch = new + [a for a in again if a[1] not in {n[1] for n in new}]
        with ThreadPoolExecutor(max_workers=4) as pool:
            events = list(pool.map(lambda item: _circl_event(client, base, item[1]), batch))
    if new and all(isinstance(ev, str) for ev in events):
        raise RuntimeError(f"none of {len(batch)} events could be downloaded ({events[0]})")
    ids, failed = [], []
    for (ts, uuid, info), ev in zip(batch, events):
        if isinstance(ev, str):
            failed.append((ts, uuid, info, ev))
            continue
        attrs = list(ev.get("Attribute") or [])
        for obj in ev.get("Object") or []:
            attrs += obj.get("Attribute") or []
        tags = " ".join(t.get("name", "") for t in ev.get("Tag") or [])
        att = sorted(set(re.findall(r"\b(T1\d{3}(?:\.\d{3})?)\b", tags)))
        detail = {"event": info[:110], "date": ev.get("date")}
        if att:
            detail["attack"] = ",".join(att[:20])
        with con:
            for a in attrs:
                typ = _MISP_TYPES.get(a.get("type"))
                if not typ or not (a.get("to_ids") or typ in _HASHES):
                    continue
                val = str(a.get("value", ""))
                if "|" in val:
                    val = val.split("|")[1] if a["type"].startswith("filename|") else val.split("|")[0]
                res = store.ioc.detect(val)
                if not res or (res[0] == "ip" and not store.ioc.is_public_ip(res[1])):
                    continue
                iid = store.upsert_indicator(con, res[0], res[1], ts)
                store.upsert_sighting(con, iid, "circl-osint", "malware", ts, detail, collected=db.now())
                ids.append(iid)
            retry.done(con, "circl-osint", uuid)
    with con:  # the bookmark passes failed events only together with their entry in the retry list
        store.rescore(con, list(set(ids)))
        for ts, uuid, info, why in failed:
            retry.add(con, "circl-osint", uuid, {"ts": ts, "uuid": uuid, "info": info}, why)
        db.set_meta(con, "circl:since", max([done, *(n[0] for n in new)]))
        waiting = retry.waiting(con, "circl-osint")
    left = len(pending) - len(new)
    return (
        len(set(ids)),
        f"{len(batch)} events this run, {left} still to fetch" if left else "up to date",
        hashlib.sha256(json.dumps(sorted(manifest)).encode()).digest(),
        f"{waiting} events could not be downloaded; they are tried again later" if waiting else "",
    )


EUVD_EVERY = 30 * 86400  # names rarely change, so the whole set is read again once a month
ON_A_LIST = "SELECT cve FROM kev UNION SELECT cve FROM epss WHERE chance >= ?"


def _keep_names(con, source: str, found: dict[str, euvd.Names]) -> None:
    con.executemany("DELETE FROM cve_product WHERE cve=? AND source=?", [(cve, source) for cve in found])
    con.executemany(
        "INSERT OR REPLACE INTO cve_product(cve, source, vendor, product, versions, ts) VALUES(?,?,?,?,?,?)",
        [
            (cve, source, vendor, product, json.dumps(versions, ensure_ascii=False), db.now())
            for cve, names in found.items()
            for (vendor, product), versions in (names or {("", ""): []}).items()
        ],
    )


def _euvd_run(con) -> tuple[int, str | None, bytes, str]:
    """Products of every exploited or high-EPSS CVE: all at once, then only for CVEs that are new on the lists."""
    if (wait := int(db.get_meta(con, "euvd:wait") or 0)) > db.now():
        raise euvd.Refused(f"ENISA refused requests. Asking again in {-(-(wait - db.now()) // HOUR)} h.")
    missing = [
        r[0]
        for r in con.execute(f"{ON_A_LIST} EXCEPT SELECT cve FROM cve_product WHERE source='enisa'", (epss.HIGH,))  # noqa: S608 - a constant
    ]
    everything = db.now() - int(db.get_meta(con, "euvd:all") or 0) >= EUVD_EVERY or len(missing) > 100
    found = {}
    if everything or missing:  # usually nothing is missing, and ENISA is not asked at all
        try:
            with httpx.Client(timeout=90, headers={"User-Agent": USER_AGENT}) as client:
                found = euvd.everything(client) if everything else euvd.some(client, missing)
        except euvd.Refused:
            with con:
                db.set_meta(con, "euvd:wait", db.now() + DAY)
            raise
    if everything:
        _accept(con, "euvd", len(found))
    with con:
        if everything:
            con.execute("DELETE FROM cve_product WHERE source='enisa'")
            db.set_meta(con, "euvd:all", db.now())
        _keep_names(con, "enisa", found)
    total = con.execute("SELECT count(DISTINCT cve) FROM cve_product WHERE source='enisa'").fetchone()[0]
    return total, f"{len(found):,} CVEs read" if found else "up to date", str(sorted(found)).encode(), ""


def _nvd_run(con) -> tuple[int, str | None, bytes, str]:
    """The same from NVD, a few hundred CVEs at a time, the newest first. Then only new ones, and now and then again:
    after a week where NVD had nothing yet, otherwise after three months."""
    todo = [
        r[0]
        for r in con.execute(
            f"""SELECT cve FROM ({ON_A_LIST}) EXCEPT SELECT cve FROM cve_product
                WHERE source='nvd' AND ts > CASE WHEN product='' THEN ? ELSE ? END""",  # noqa: S608 - a constant
            (epss.HIGH, db.now() - 7 * DAY, db.now() - 90 * DAY),
        )
    ]
    todo.sort(key=lambda cve: [int(n) for n in cve.split("-")[1:]], reverse=True)
    done = 0
    if todo:
        with httpx.Client(timeout=60, headers={"User-Agent": USER_AGENT}) as client:
            try:
                for found in nvd.groups(client, todo):
                    with con:  # NVD fails often: keep each answer at once
                        _keep_names(con, "nvd", found)
                    done += len(found)
            except (httpx.HTTPError, KeyError, TypeError, ValueError):
                if not done:
                    raise
    total = con.execute("SELECT count(DISTINCT cve) FROM cve_product WHERE source='nvd'").fetchone()[0]
    left = len(todo) - done
    return total, f"{left:,} CVEs left to read" if left else "up to date", str(todo[:done]).encode(), ""


def _reports_run(con):
    from . import reports

    return reports.run(con)


def _warninglists_run(con):
    with httpx.Client(timeout=60, follow_redirects=True, headers={"User-Agent": USER_AGENT}) as client:

        def fetch(url):
            r = client.get(url)
            r.raise_for_status()
            return r.content

        n, note = warninglists.build(fetch)
        cleaned = __import__("threatsieve.reports", fromlist=["clean_existing"]).clean_existing(con)
    with con:  # the scanner networks may have changed: let maintenance.py rescore everything next, in batches
        db.set_meta(con, "job:rescore", 0)
    if cleaned["removed"]:
        note += f"; removed {cleaned['removed']} reference links/benign hashes from reports"
    missing = "research scanners are not recognised yet: no network list could be downloaded"
    partial = missing if warninglists.networks_missing() else ""
    return n, note[:200], hashlib.sha256(warninglists.LOCAL.read_bytes()).digest(), partial


def _tlds(con, body):
    words = [w.strip() for w in body.decode("ascii", "replace").splitlines() if w.strip() and not w.startswith("#")]
    if len(words) < 500 or not all(w.replace("-", "").isalnum() for w in words):
        raise ValueError(f"unexpected TLD list ({len(words)} lines)")
    tmp = config.VAR / "tlds.txt.tmp"
    tmp.write_bytes(body)
    tmp.replace(config.VAR / "tlds.txt")
    store.ioc.reload_tlds()
    return len(words), body.decode("ascii", "replace").splitlines()[0].lstrip("# ")[:60]


def _attack(con, body):
    from . import reports

    return reports.attack_run(con, body)


CUSTOM = {
    "otx-pulses": _otx_run,
    "circl-osint": _circl_run,
    "euvd": _euvd_run,
    "nvd": _nvd_run,
    "blog-reports": _reports_run,
    "misp-warninglists": _warninglists_run,
}


PARSERS = {
    "ipsum": _ipsum,
    "spamhaus-asndrop": _asndrop,
    "tor-exits": _tor,
    "cisa-kev": _kev,
    "epss": _epss,
    "tranco": lambda con, b: _toplist(con, b, "tranco"),
    "umbrella": lambda con, b: _toplist(con, b, "umbrella"),
    "iptoasn": _iptoasn,
    "abusech-urlhaus": lambda con, b: _lines_feed(con, b, "abusech-urlhaus", "malware", "url", URLS_PER_HOST),
    "abusech-malwarebazaar": lambda con, b: _lines_feed(con, b, "abusech-malwarebazaar", "malware", "sha256"),
    "abuseipdb-blacklist": lambda con, b: _lines_feed(con, b, "abuseipdb-blacklist", "attack", "ip"),
    "abusech-threatfox": _threatfox,
    "mitre-attack": _attack,
    "iana-tlds": _tlds,
}


def run(feed_id: str, force: bool = False) -> dict:
    con = db.connect()
    try:
        if wait := too_soon(con, feed_id):
            return {"feed": feed_id, "status": f"too soon: this provider allows it again in {wait // 60 + 1} min"}
        if force:
            with con:
                forget_version(con, feed_id)
        try:
            if feed_id in CUSTOM:
                count, source_date, body, *rest = CUSTOM[feed_id](con)
                partial = rest[0] if rest else ""
                _record(con, feed_id, ok=True, count=count, body=body, source_date=source_date, partial=partial)
                log.info("collected %s: %s items", feed_id, count)
                return {"feed": feed_id, "status": "ok", "items": count}
            body, version = _download(feed_id, con)
        except NotModified:
            _still_listed(con, feed_id)
            _record(con, feed_id, ok=True)
            return {"feed": feed_id, "status": "not modified"}
        except MissingKey:
            _record(con, feed_id, ok=False, error="needs API key")
            return {"feed": feed_id, "status": "needs key"}
        before = con.execute("SELECT item_count FROM feed_state WHERE feed=?", (feed_id,)).fetchone()
        before = (before and before[0]) or 0
        count, source_date = PARSERS[feed_id](con, body)
        # Lists of indicators only add sightings, so a short one does no harm; but say so.
        partial = f"Only {count:,} entries, {before:,} last time" if before >= 100 and count * 2 < before else ""
        _record(
            con, feed_id, ok=True, count=count, body=body, source_date=source_date, version=version, partial=partial
        )
        log.info("collected %s: %s items", feed_id, count)
        return {"feed": feed_id, "status": "ok", "items": count}
    except Exception as exc:  # noqa: BLE001 - recorded and shown on the Feeds page
        msg = f"{type(exc).__name__}: {exc}"[:300]
        log.warning("collector %s failed: %s", feed_id, msg)
        _record(con, feed_id, ok=False, error=msg)
        return {"feed": feed_id, "status": "error", "error": msg}
    finally:
        con.close()


def due(con, feed_id: str) -> bool:
    f = FEEDS_BY_ID[feed_id]
    if f.needs_key and not config.api_key(f.needs_key):
        return False
    row = con.execute("SELECT enabled, last_fetch, last_ok FROM feed_state WHERE feed=?", (feed_id,)).fetchone()
    if row is None:
        return True
    if not row["enabled"]:
        return False
    last = row["last_fetch"] or 0
    complete = row["last_ok"] == row["last_fetch"] and not db.get_meta(con, f"partial:{feed_id}")
    wait = f.interval if complete else min(f.interval, HOUR)  # retry errors and missing parts sooner
    if feed_id == "misp-warninglists" and warninglists.networks_missing():
        wait = min(wait, HOUR)  # first start after an upgrade: scanners are not recognised until this has run
    return db.now() - last >= wait or last > db.now() + 60  # a time in the future: the clock was wrong
