"""Threat reports from security blogs: pull IOCs and MITRE ATT&CK technique IDs out of articles.

Rules for what counts as an IOC in free prose (so links to vendor pages and examples stay out):
  * file hashes and CVE ids anywhere in the article;
  * defanged values anywhere (hxxp://, example[.]com, 1.2.3[.]4), since authors defang on purpose;
  * plain IPs/domains/URLs only after an "Indicators of compromise" / "IOCs" heading;
  * never: private IPs, the blog's own domain, sites in the Tranco/Umbrella top lists, file names.
Feeds checked live on 2026-12-21 (Talos returned 403 to scripted clients; Google TI RSS returns HTML).
"""

from __future__ import annotations

import hashlib
import html
import json
import logging
import pyexpat
import re
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from email.utils import parsedate_to_datetime

import httpx

from . import db, ioc, retry, store, warninglists

log = logging.getLogger("threatsieve.reports")
UA = "Mozilla/5.0 (X11; Linux x86_64) threatsieve/0.1"

# (id, name, RSS URL, full text in feed?)  Checked 2026-12-21.
SOURCES = [
    ("checkpoint", "Check Point Research", "https://research.checkpoint.com/feed/", True),
    ("msft", "Microsoft Threat Intelligence", "https://www.microsoft.com/en-us/security/blog/feed/", True),
    ("securelist", "Kaspersky Securelist", "https://securelist.com/feed/", True),
    ("proofpoint", "Proofpoint Threat Insight", "https://www.proofpoint.com/us/threat-insight-blog.xml", True),
    ("dfir", "The DFIR Report", "https://thedfirreport.com/feed/", False),
    ("unit42", "Palo Alto Unit 42", "https://unit42.paloaltonetworks.com/feed/", False),
    ("eset", "ESET WeLiveSecurity", "https://www.welivesecurity.com/en/rss/feed/", False),
    ("sans", "SANS ISC diaries", "https://isc.sans.edu/rssfeed_full.xml", True),
]
NS = {"content": "http://purl.org/rss/1.0/modules/content/", "atom": "http://www.w3.org/2005/Atom"}
MAX_NEW_PER_SOURCE = 8  # articles fetched per source per run (newest first)

_IOC_HEADING = re.compile(r"(?i)\b(indicators? of compromise|iocs?|indicators|network indicators|file indicators)\b")
# A heading that ends an IOC section (the references / detection content that usually follows it).
_STOP_HEADING = re.compile(
    r"(?i)^\s*(references?|sources?|further reading|related(?: (?:articles|posts|reading|content))?|read more|"
    r"(?:mitre )?att&ck(?: (?:techniques|mapping|matrix|ttps))?|mitre|ttps|"
    r"detections?|detection (?:rules|opportunities|logic)|"
    r"hunting(?: queries)?|yara(?: rules?)?|sigma(?: rules?)?|snort|suricata|acknowledg\w*|about (?:the )?authors?|"
    r"conclusions?|summary|recommendations?|mitigations?|protections?|appendix|share this|tags?|credits)\s*:?\s*$"
)
_DEFANG = re.compile(r"\[\.\]|\(\.\)|\[dot\]|hxxp|\[:\]|\[://\]", re.IGNORECASE)
_ATTACK = re.compile(r"\b(T1\d{3}(?:\.\d{3})?)\b")
# Domain-looking file names ("payload.zip", "run.ps1") are not domains.
_FILE_TLDS = {
    "zip",
    "mov",
    "exe",
    "dll",
    "ps1",
    "bat",
    "js",
    "vbs",
    "lnk",
    "iso",
    "py",
    "sh",
    "doc",
    "docx",
    "xls",
    "xlsx",
    "pdf",
    "rar",
    "7z",
    "tmp",
    "dat",
    "log",
    "txt",
    "jar",
    "msi",
    "hta",
    "php",
    "html",
    "htm",
}


def html_text(h: str) -> str:
    h = re.sub(r"(?is)<(script|style|nav|footer|header|aside|form)[^>]*>.*?</\1>", " ", h)
    h = re.sub(r"(?i)<br\s*/?>|</(p|div|li|tr|h\d|pre|td|th)>", "\n", h)
    return re.sub(r"[ \t\r\f\v]+", " ", html.unescape(re.sub(r"<[^>]+>", " ", h)))


def extract_iocs(text: str, own_host: str, allow) -> list[tuple[str, str]]:
    """allow(domain) -> True if the domain is well known (top-list allowlisted).

    Rules: hashes and CVE ids anywhere; defanged values anywhere; plain IPs/domains/URLs only inside an
    "Indicators of compromise" section, which ends at the next References / ATT&CK / Detection heading.
    Never: links to security-vendor and reference sites (MISP warninglist security-provider-blogpost) except
    payload downloads (some authors defang every link), known false-positive hashes
    (MISP ti-falsepositives / empty-hashes), private addresses, the
    blog's own domain, top-list domains unless defanged, and file names that look like domains."""
    first_third = len(text) // 3  # IOC headings in the first third are usually a table of contents
    out, seen = [], set()
    in_ioc = False
    for line_start, line in _lines(text):
        short = len(line.strip()) <= 80
        if short and line_start >= first_third and _IOC_HEADING.search(line):
            in_ioc = True
            continue
        if in_ioc and short and _STOP_HEADING.match(line):
            in_ioc = False
            continue
        defanged = bool(_DEFANG.search(line))
        for t, v in ioc.extract(line):
            if (t, v) in seen or t in ("asn", "email"):
                continue
            if t in ("md5", "sha1", "sha256"):
                if warninglists.benign_hash(v):
                    continue
            elif t == "cve":
                pass
            elif (
                not (in_ioc or defanged)
                or (t == "ip" and not ioc.is_public_ip(v))
                or (t == "cidr" and not ioc.is_public_net(v))
            ):
                continue
            elif t in ("domain", "url"):
                host = v if t == "domain" else ioc.url_host(v)
                if not host or host.rsplit(".", 1)[-1] in _FILE_TLDS:
                    continue
                if ioc.detect(host) and ioc.detect(host)[0] == "ip" and not ioc.is_public_ip(host):
                    continue  # lab/victim-side addresses (http://192.168.x.x/...)
                if host == own_host or host.endswith("." + own_host) or own_host.endswith("." + host):
                    continue
                # reference sites even when defanged: some authors defang every link, citations included
                if warninglists.reference_host(host) and not (t == "url" and warninglists.payload_url(v)):
                    continue  # e.g. attack.mitre.org/techniques/..., nvd.nist.gov/vuln/...
                if not defanged and allow(host):
                    continue
            seen.add((t, v))
            out.append((t, v))
    return out


def _lines(text: str):
    pos = 0
    for line in text.split("\n"):
        yield pos, line
        pos += len(line) + 1


def attack_ids(text: str) -> list[str]:
    return sorted(set(_ATTACK.findall(text)))


def _drop_orphans(con, ids: list[int]) -> None:
    """Delete indicators that no feed lists any more (after their report sightings were removed)."""
    marks = ",".join("?" * len(ids))  # only "?" placeholders go into the SQL text; values are bound
    con.execute(
        f"""DELETE FROM indicator WHERE id IN ({marks}) AND NOT EXISTS
            (SELECT 1 FROM sighting s WHERE s.indicator_id=indicator.id)""",  # noqa: S608 - bound params only
        ids,
    )


def _refuse_entities(*_args) -> None:
    raise ET.ParseError("XML entity declarations are not allowed")


def parse_xml(xml_bytes: bytes) -> ET.Element:
    """Parse untrusted XML (RSS/Atom from the internet).

    Entity-expansion and external-entity attacks need an <!ENTITY> declaration, which comes before the
    document body; a first expat pass refuses any, as defusedxml does. No real feed declares entities.
    https://docs.python.org/3/library/xml.html#xml-vulnerabilities
    """
    check = pyexpat.ParserCreate()
    check.EntityDeclHandler = _refuse_entities
    check.Parse(xml_bytes, True)
    return ET.fromstring(xml_bytes)  # noqa: S314 - checked above: no entity declarations


def _items(xml_bytes: bytes):
    root = parse_xml(xml_bytes)
    for it in root.findall(".//item"):
        yield {
            "title": (it.findtext("title") or "").strip(),
            "link": (it.findtext("link") or "").strip(),
            "date": it.findtext("pubDate") or "",
            "body": it.findtext("content:encoded", default="", namespaces=NS) or it.findtext("description") or "",
        }
    for it in root.findall(".//atom:entry", NS):
        link = it.find("atom:link", NS)
        yield {
            "title": (it.findtext("atom:title", default="", namespaces=NS)).strip(),
            "link": link.get("href", "") if link is not None else "",
            "date": it.findtext("atom:updated", default="", namespaces=NS),
            "body": it.findtext("atom:content", default="", namespaces=NS),
        }


def _ts(date_text: str) -> int:
    for parse in (parsedate_to_datetime, datetime.fromisoformat):
        try:
            return int(parse(date_text.strip()).timestamp())
        except (TypeError, ValueError, IndexError):
            continue
    return db.now()


def _title(t: str) -> str:
    """Some feeds (SANS ISC) escape entities twice, e.g. "&#x5b;Guest Diary&#x5d;"."""
    for _ in range(2):
        t = html.unescape(t)
    return " ".join(t.split())


def run(con) -> tuple[int, str | None, bytes, str]:
    """Collector entry point (registered in collectors.CUSTOM as 'blog-reports')."""
    known = {r[0] for r in con.execute("SELECT link FROM report")}
    allow_cache: dict[str, bool] = {}

    def allow(host: str) -> bool:
        if host not in allow_cache:
            allow_cache[host] = store.allowlist_rank(con, host) is not None
        return allow_cache[host]

    digest, todo, errors = hashlib.sha256(), [], []
    with httpx.Client(timeout=25, follow_redirects=True, headers={"User-Agent": UA}) as client:

        def get_feed(src):
            try:
                r = client.get(src[2])
                r.raise_for_status()
                items = list(_items(r.content))
                if not items:
                    raise ValueError("no entries")
                return src, items
            except Exception as exc:  # noqa: BLE001 - one bad feed must not stop the others
                return src, exc

        with ThreadPoolExecutor(4) as pool:
            feeds = list(pool.map(get_feed, SOURCES))
        for src, items in feeds:
            if isinstance(items, Exception):
                errors.append(f"{src[1]}: {type(items).__name__}")
                continue
            items = [{**i, "link": ioc.web_link(i["link"])} for i in items]  # http(s) only, never javascript:
            fresh = [i for i in items if i["link"] and i["link"] not in known][:MAX_NEW_PER_SOURCE]
            todo += [(src, i) for i in fresh]
            known.update(i["link"] for i in fresh)  # two blogs can link to the same article
        if len(errors) == len(SOURCES):
            raise RuntimeError("no blog could be read: " + ", ".join(errors))
        by_id = {s[0]: s for s in SOURCES}
        again = [d for d in retry.due(con, "blog-reports", 20) if d["source"] in by_id]
        todo += [(by_id[d["source"]], {**d, "body": ""}) for d in again]

        def get_article(job):
            """The article text, and an error if the page could not be read but may be there later."""
            src, it = job
            if src[3] and len(it["body"]) >= 3000:
                return src, it, it["body"], ""
            try:
                r = client.get(it["link"])
            except httpx.HTTPError as exc:
                return src, it, it["body"], type(exc).__name__
            if r.status_code == 200 and "html" in r.headers.get("content-type", ""):
                return src, it, r.text, ""
            gone = r.status_code in (200, 404, 410)  # 200: a PDF or similar, which stays one
            return src, it, it["body"], "" if gone else f"HTTP {r.status_code}"

        with ThreadPoolExecutor(4) as pool:
            articles = list(pool.map(get_article, todo))

    total = 0
    for src, it, body, failed in articles:
        text = html_text(body)
        digest.update(it["link"].encode())
        own = (ioc.url_host(it["link"]) or "").removeprefix("www.")
        found = extract_iocs(text, own, allow)
        techniques = attack_ids(text)
        published = _ts(it["date"])
        with con:
            if failed:  # store what the feed itself said, and read the page later
                job = {"source": src[0], "title": it["title"], "link": it["link"], "date": it["date"]}
                retry.add(con, "blog-reports", it["link"], job, failed)
            else:
                retry.done(con, "blog-reports", it["link"])
            cur = con.execute(
                """INSERT OR IGNORE INTO report(source, title, link, published, fetched_at, ioc_count, attack)
                   VALUES(?,?,?,?,?,?,?) RETURNING id""",
                (
                    src[0],
                    _title(it["title"])[:300],
                    it["link"],
                    published,
                    db.now(),
                    sum(1 for t, _ in found if t != "cve"),
                    json.dumps(techniques),
                ),
            )
            row = cur.fetchone()
            if not row:  # known: either a repeated link, or a retry that has the full text now
                if failed:
                    continue
                row = con.execute("SELECT id FROM report WHERE link=?", (it["link"],)).fetchone()
                con.execute(
                    "UPDATE report SET ioc_count=?, attack=? WHERE id=?",
                    (sum(1 for t, _ in found if t != "cve"), json.dumps(techniques), row[0]),
                )
            rid, ids = row[0], []
            detail = {"report": _title(it["title"])[:120], "link": it["link"], "source": src[1]}
            if techniques:
                detail["attack"] = ",".join(techniques[:20])
            for t, v in found:
                con.execute("INSERT OR IGNORE INTO report_ioc(report_id, type, value) VALUES(?,?,?)", (rid, t, v))
                if t == "cve":
                    continue
                iid = store.upsert_indicator(con, t, v, published)
                store.upsert_sighting(con, iid, "blog-reports", "malware", published, detail, collected=db.now())
                ids.append(iid)
            store.rescore(con, ids)
            total += len(found)
    missing = []
    if errors:
        missing.append(f"{len(errors)} of {len(SOURCES)} blogs failed: " + ", ".join(errors))
    if waiting := retry.waiting(con, "blog-reports"):
        missing.append(f"{waiting} articles could not be downloaded; they are tried again later")
    return total, f"{len(articles) - len(again)} new articles", digest.digest(), "; ".join(missing)


# ---------- MITRE ATT&CK technique names ----------
ATTACK_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
)


def _iter_stix_objects(text: str):
    """Decode the bundle's "objects" array one object at a time (the file is ~55 MB; this keeps
    memory to the raw text plus one object instead of the whole parsed tree)."""
    start = text.index('"objects"')
    i = text.index("[", start) + 1
    dec = json.JSONDecoder()
    n = len(text)
    while i < n:
        while i < n and text[i] in " \t\r\n,":
            i += 1
        if i >= n or text[i] == "]":
            return
        obj, i = dec.raw_decode(text, i)
        yield obj


def attack_run(con, body: bytes) -> tuple[int, str | None]:
    """Parser for the 'mitre-attack' feed: technique id -> name, tactics."""
    rows, version = [], None
    for o in _iter_stix_objects(body.decode("utf-8")):
        if o.get("type") == "x-mitre-collection":
            version = o.get("x_mitre_version")
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ext = next(
            (
                r.get("external_id")
                for r in o.get("external_references") or []
                if r.get("source_name") == "mitre-attack"
            ),
            None,
        )
        if not ext:
            continue
        tactics = ",".join(
            k.get("phase_name", "")
            for k in o.get("kill_chain_phases") or []
            if k.get("kill_chain_name") == "mitre-attack"
        )
        rows.append((ext, o.get("name", ""), tactics))
    if len(rows) < 100:
        raise ValueError(f"only {len(rows)} techniques found (format changed?)")
    with con:
        con.execute("DELETE FROM attack_technique")
        con.executemany("INSERT OR REPLACE INTO attack_technique(id, name, tactics) VALUES(?,?,?)", rows)
    return len(rows), f"ATT&CK v{version}" if version else None


def technique_names(con, ids) -> list[dict]:
    ids = sorted({i for i in ids if i})
    if not ids:
        return []
    wanted = sorted(set(ids) | {i.split(".")[0] for i in ids})
    marks = ",".join("?" * len(wanted))
    known = {r["id"]: r for r in con.execute(f"SELECT * FROM attack_technique WHERE id IN ({marks})", wanted)}  # noqa: S608 - bound params only
    out = []
    for i in ids:
        r = known.get(i)
        parent = known.get(i.split(".")[0]) if "." in i else None
        name = r["name"] if r else None
        if r and parent:
            name = f"{parent['name']}: {r['name']}"
        out.append(
            {
                "id": i,
                "name": name,
                "tactics": (r["tactics"] if r else ""),
                "url": "https://attack.mitre.org/techniques/" + i.replace(".", "/") + "/",
            }
        )
    return out


def clean_existing(con) -> dict:
    """Apply the current reference-host / false-positive-hash rules to reports already stored
    (their text is not kept, so the section rule only applies to new articles)."""
    bad = []
    for t, v in con.execute(
        "SELECT DISTINCT type, value FROM report_ioc WHERE type IN ('url','domain','md5','sha1','sha256')"
    ):
        if t in ("url", "domain"):
            host = v if t == "domain" else ioc.url_host(v)
            if host and warninglists.reference_host(host) and not (t == "url" and warninglists.payload_url(v)):
                bad.append((t, v))
        elif warninglists.benign_hash(v):
            bad.append((t, v))
    ids = []
    for t, v in bad:
        con.execute("DELETE FROM report_ioc WHERE type=? AND value=?", (t, v))
        row = con.execute("SELECT id FROM indicator WHERE type=? AND value=?", (t, v)).fetchone()
        if row:
            con.execute("DELETE FROM sighting WHERE indicator_id=? AND feed='blog-reports'", (row[0],))
            ids.append(row[0])
    con.execute("""UPDATE report SET ioc_count=(SELECT count(*) FROM report_ioc ri
                   WHERE ri.report_id=report.id AND ri.type<>'cve')""")
    if ids:
        store.rescore(con, ids)
        _drop_orphans(con, ids)
    return {"removed": len(bad), "examples": [v for _, v in bad[:12]]}


def rescan(con) -> dict:
    """Re-extract every stored report with the current rules. Uses the RSS body when the article is still
    in its feed (same text as the first run), otherwise downloads the article page."""
    allow_cache: dict[str, bool] = {}

    def allow(host: str) -> bool:
        if host not in allow_cache:
            allow_cache[host] = store.allowlist_rank(con, host) is not None
        return allow_cache[host]

    rows = [dict(r) for r in con.execute("SELECT id, source, link, title, published FROM report")]
    by_src = {s[0]: s for s in SOURCES}
    bodies: dict[str, str] = {}
    with httpx.Client(timeout=25, follow_redirects=True, headers={"User-Agent": UA}) as client:

        def get_feed(src):
            try:
                r = client.get(src[2])
                r.raise_for_status()
                return src, list(_items(r.content))
            except Exception:  # noqa: BLE001 - one bad feed must not stop the rescan
                return src, []

        with ThreadPoolExecutor(4) as pool:
            for src, items in pool.map(get_feed, SOURCES):
                if src[3]:
                    bodies.update({i["link"]: i["body"] for i in items if len(i["body"]) >= 3000})

        def get_body(row):
            if row["link"] in bodies:
                return row, bodies[row["link"]]
            try:
                r = client.get(row["link"])
                if r.status_code == 200 and "html" in r.headers.get("content-type", ""):
                    return row, r.text
            except httpx.HTTPError:
                pass
            return row, None

        with ThreadPoolExecutor(4) as pool:
            fetched = list(pool.map(get_body, rows))

    before = con.execute("SELECT count(*) FROM report_ioc WHERE type<>'cve'").fetchone()[0]
    redone, skipped, touched = 0, 0, set()
    for row, body in fetched:
        if body is None:
            skipped += 1
            continue
        text = html_text(body)
        own = (ioc.url_host(row["link"]) or "").removeprefix("www.")
        found = extract_iocs(text, own, allow)
        old = {(r[0], r[1]) for r in con.execute("SELECT type, value FROM report_ioc WHERE report_id=?", (row["id"],))}
        new = set(found)
        src = by_src.get(row["source"])
        detail = {"report": row["title"][:120], "link": row["link"], "source": src[1] if src else row["source"]}
        techniques = attack_ids(text)
        if techniques:
            detail["attack"] = ",".join(techniques[:20])
        for t, v in old - new:
            con.execute("DELETE FROM report_ioc WHERE report_id=? AND type=? AND value=?", (row["id"], t, v))
            if t != "cve":
                still = con.execute(
                    """SELECT 1 FROM report_ioc ri JOIN report r ON r.id=ri.report_id
                                       WHERE ri.type=? AND ri.value=? LIMIT 1""",
                    (t, v),
                ).fetchone()
                ind = con.execute("SELECT id FROM indicator WHERE type=? AND value=?", (t, v)).fetchone()
                if ind and not still:
                    con.execute("DELETE FROM sighting WHERE indicator_id=? AND feed='blog-reports'", (ind[0],))
                    touched.add(ind[0])
        for t, v in new - old:
            con.execute("INSERT OR IGNORE INTO report_ioc(report_id, type, value) VALUES(?,?,?)", (row["id"], t, v))
            if t != "cve":
                iid = store.upsert_indicator(con, t, v, row["published"])
                store.upsert_sighting(con, iid, "blog-reports", "malware", row["published"], detail, collected=db.now())
                touched.add(iid)
        con.execute(
            "UPDATE report SET ioc_count=?, attack=? WHERE id=?",
            (sum(1 for t, _ in found if t != "cve"), json.dumps(techniques), row["id"]),
        )
        redone += 1
    if touched:
        store.rescore(con, list(touched))
        ids = list(touched)
        _drop_orphans(con, ids)
    after = con.execute("SELECT count(*) FROM report_ioc WHERE type<>'cve'").fetchone()[0]
    return {"reports": redone, "unreachable": skipped, "iocs_before": before, "iocs_after": after}
