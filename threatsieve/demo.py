"""Demo data: a small synthetic database for screenshots and try-outs, with no feeds and no network.

Everything here is made up, using only values reserved for documentation, so a demo can never show
or block a real host:
  IPv4  192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24   (RFC 5737)
  IPv6  2001:db8::/32                                  (RFC 3849)
  ASNs  AS64496-AS64511                                (RFC 5398)
  names example.com / example.net / example.org        (RFC 2606)
Malware families, organisations and report titles are fictional; the reports are credited to
"Demo data (fictional)", never to a real publisher. Hashes are SHA-256 of "threatsieve-demo-N".
Real, public reference data is used as published, not invented: CISA KEV entries with their CVE records and the
EPSS scores of one day, and MITRE ATT&CK technique names.

Run through ./threatsieve.sh demo, which uses its own data folder (var/demo) and never touches var/.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import random
from pathlib import Path

from . import cases, config, db, products, store
from .feeds import FEEDS, FEEDS_BY_ID

DAY = 86400
SOURCE = "demo"
SOURCE_NAME = "Demo data (fictional)"

ASNS = [  # start network, AS number, country, name
    ("192.0.2.0/24", 64500, "NL", "EXAMPLE-HOSTING-A"),
    ("198.51.100.0/24", 64501, "US", "EXAMPLE-CLOUD-B"),
    ("203.0.113.0/24", 64502, "DE", "EXAMPLE-ISP-C"),
]

# CISA Known Exploited Vulnerabilities entries, exactly as CISA lists them (public domain, CC0 1.0).
KEV = json.loads((Path(__file__).parent / "data" / "demo_kev.json").read_text())
# Their CVE records as CIRCL served them on 2027-01-01, in the short form cverecord.summary() makes.
CVE_RECORDS = json.loads((Path(__file__).parent / "data" / "demo_cve.json").read_text())["records"]

# Their EPSS scores as FIRST.org published them on this day: chance of exploitation in 30 days, percentile.
EPSS_INFO = {"model": "v2026.06.15", "date": "2026-12-30"}
EPSS = [
    ("CVE-2024-55956", 0.93968, 0.99847),
    ("CVE-2024-3400", 0.99999, 1.0),
    ("CVE-2024-1709", 0.9998, 0.9998),
    ("CVE-2024-21887", 0.99999, 1.0),
    ("CVE-2023-4966", 0.99999, 0.99997),
    ("CVE-2023-20198", 0.99781, 0.99955),
    ("CVE-2023-34362", 0.99934, 0.99971),
    ("CVE-2021-44228", 0.99999, 1.0),
    ("CVE-2021-44168", 0.00906, 0.61786),  # exploited, and still a low forecast
]

MY_PRODUCTS = [
    ("Fortinet", "FortiOS", "7.2.11"),
    ("Palo Alto Networks", "PAN-OS", "11.1.1"),
    ("Progress", "MOVEit Transfer", ""),
]
NEW_CVE = "CVE-2024-3400"  # as if CISA had listed it a few hours ago

# MITRE ATT&CK technique names and tactics, as published.
ATTACK = [
    ("T1566", "Phishing", "initial-access"),
    ("T1566.001", "Spearphishing Attachment", "initial-access"),
    ("T1566.002", "Spearphishing Link", "initial-access"),
    ("T1190", "Exploit Public-Facing Application", "initial-access"),
    ("T1078", "Valid Accounts", "stealth,persistence,privilege-escalation,initial-access"),
    ("T1059.001", "PowerShell", "execution"),
    ("T1204.002", "Malicious File", "execution"),
    ("T1547.001", "Registry Run Keys / Startup Folder", "persistence,privilege-escalation"),
    ("T1027", "Obfuscated Files or Information", "stealth"),
    ("T1110", "Brute Force", "credential-access"),
    ("T1110.003", "Password Spraying", "credential-access"),
    ("T1071.001", "Web Protocols", "command-and-control"),
    ("T1105", "Ingress Tool Transfer", "command-and-control"),
    ("T1041", "Exfiltration Over C2 Channel", "exfiltration"),
    ("T1486", "Data Encrypted for Impact", "impact"),
]


def demo_hash(n: int) -> str:
    return hashlib.sha256(f"threatsieve-demo-{n}".encode()).hexdigest()


class _Seeder:
    def __init__(self, con, now: int, rng: random.Random):
        self.con, self.now, self.rng = con, now, rng
        self.ids: dict[tuple[str, str], int] = {}

    def ago(self, days: float) -> int:
        return int(self.now - days * DAY)

    def sight(self, type_: str, value: str, feed: str, first_days: float, last_days: float = 0.1, **detail) -> int:
        """List `value` on `feed` from `first_days` ago until `last_days` ago."""
        category = detail.pop("category", None) or FEEDS_BY_ID[feed].category
        first, last = self.ago(first_days), self.ago(last_days)
        iid = store.upsert_indicator(self.con, type_, value, first)
        store.upsert_indicator(self.con, type_, value, last)
        store.upsert_sighting(self.con, iid, feed, category, first, detail)
        store.upsert_sighting(self.con, iid, feed, category, last, detail)
        self.ids[(type_, value)] = iid
        return iid

    def ids_of(self, type_: str, prefix: str) -> list[str]:
        """Seeded values of one type that start with `prefix`, in the order they were added."""
        return [v for (t, v) in self.ids if t == type_ and v.startswith(prefix)]

    def ips(self, net: str, count: int, skip: set[str] = frozenset()) -> list[str]:
        hosts = [str(h) for h in ipaddress.ip_network(net).hosts() if str(h) not in skip]
        return self.rng.sample(hosts, count)


def _reference(con, now: int) -> None:
    for net, asn, cc, name in ASNS:
        n = ipaddress.ip_network(net)
        con.execute(
            "INSERT OR REPLACE INTO asn_range VALUES(?,?,?,?,?)",
            (int(n.network_address), int(n.broadcast_address), asn, cc, name),
        )
    con.executemany(
        """INSERT OR REPLACE INTO kev(cve, vendor, product, name, date_added, due_date, ransomware, description,
                                      action, notes)
           VALUES(:cve, :vendor, :product, :name, :date_added, :due_date, :ransomware, :description,
                  :action, :notes)""",
        KEV,
    )
    con.executemany("INSERT OR REPLACE INTO epss(cve, chance, percentile) VALUES(?,?,?)", EPSS)
    db.set_meta(con, "epss", json.dumps(EPSS_INFO))
    con.executemany(
        "INSERT OR REPLACE INTO enrichment(provider, type, value, fetched_at, ok, data) VALUES('circl','cve',?,?,1,?)",
        [(cve, now, json.dumps({**record, "_state": "ok"})) for cve, record in CVE_RECORDS.items()],
    )
    con.executemany(
        "INSERT OR IGNORE INTO cve_product(cve, source, vendor, product, versions, ts) VALUES(?,?,?,?,?,?)",
        [
            (cve, source, p["vendor"], p["product"], json.dumps(p["versions"]), now)
            for cve, record in CVE_RECORDS.items()
            for p in record["products"][:20]
            for source in ("enisa", "nvd")
        ],
    )
    con.executemany("INSERT OR REPLACE INTO attack_technique(id, name, tactics) VALUES(?,?,?)", ATTACK)
    # Reserved names stand in for the top-sites list, so the allowlist cap shows up in the demo.
    con.executemany(
        "INSERT OR REPLACE INTO allow_domain(domain, rank, list) VALUES(?,?,?)",
        [("example.com", 1, "tranco"), ("www.example.com", 1, "tranco"), ("example.org", 2, "tranco")],
    )


def _indicators(s: _Seeder) -> None:
    rng = s.rng
    # Campaign 1: "Northwind" credential phishing, with a loader dropped from a fake invoice.
    phish = ["login-northwind.example.com", "northwind-secure.example.net", "verify-northwind.example.org"]
    for i, d in enumerate(phish):
        s.sight("domain", d, "openphish", 6 - i, 0.2)
        s.sight("url", f"https://{d}/signin/index.php", "openphish", 6 - i, 0.2)
    s.sight("url", "https://login-northwind.example.com/signin/verify.php", "openphish", 3, 0.3)
    s.sight("ip", "198.51.100.23", "feodo", 9, 0.2, malware="DemoLoader")
    s.sight("ip", "198.51.100.23", "ipsum", 8, 0.4, lists=6)
    s.sight("ip", "198.51.100.24", "feodo", 5, 0.5, malware="DemoLoader")
    s.sight("ip", "198.51.100.24", "binarydefense", 5, 0.5)
    s.sight("ip", "198.51.100.77", "feodo", 20, 11, malware="SampleRAT")  # an older C2 that went quiet
    # New today: a third C2 and a fresh phishing page on the same kit.
    s.sight("ip", "198.51.100.25", "feodo", 0.4, 0.1, malware="DemoLoader")
    s.sight("ip", "198.51.100.25", "ipsum", 0.3, 0.1, lists=3)
    s.sight("url", "https://verify-northwind.example.org/account/update.php", "openphish", 0.5, 0.2)
    s.sight(
        "url",
        "http://cdn.example.net/files/invoice_2026-12.zip",
        "circl-osint",
        5,
        1,
        malware="DemoLoader",
        category="malware",
    )
    s.sight("domain", "cdn.example.net", "circl-osint", 5, 1, malware="DemoLoader", category="malware")
    for n in (1, 2, 3):
        s.sight("sha256", demo_hash(n), "circl-osint", 5, 1, malware="DemoLoader", category="malware")
    s.sight("sha256", demo_hash(4), "circl-osint", 18, 12, malware="SampleRAT", category="malware")

    # SSH/RDP brute force and scanning from one access provider.
    brute = s.ips("203.0.113.0/25", 26)
    for i, ip in enumerate(brute):
        first = rng.uniform(0.1, 0.9) if i < 4 else rng.uniform(2, 25)  # a few started today
        for feed in rng.sample(
            ["blocklistde-strong", "dataplane-sshpwauth", "dangerrulez-bfb", "blocklistde-all", "cins-army"],
            rng.randint(1, 3),
        ):
            s.sight("ip", ip, feed, first, rng.uniform(0.05, min(first, 4)))
        if rng.random() < 0.5:
            s.sight("ip", ip, "ipsum", first, 0.3, lists=rng.randint(1, 6))
    scanners = s.ips("192.0.2.0/25", 18, skip={"192.0.2.10"})
    for ip in scanners:
        s.sight("ip", ip, "dshield-block", rng.uniform(3, 20), rng.uniform(0.1, 2))
        if rng.random() < 0.3:
            s.sight("ip", ip, "turris-greylist", rng.uniform(3, 20), rng.uniform(0.1, 3))
    # The office VPN gateway (also on the watchlist) shows up on one greylist: a watchlist hit to look into.
    s.sight("ip", "192.0.2.10", "turris-greylist", 2, 0.5)

    # A hijacked network block and a listed ASN.
    s.sight("cidr", "192.0.2.128/25", "spamhaus-drop", 40, 0.3)
    s.sight("cidr", "192.0.2.64/27", "spamhaus-drop", 3, 0.3)
    for ip in s.ips("192.0.2.128/25", 6):
        s.sight("ip", ip, "blocklistde-all", rng.uniform(1, 10), rng.uniform(0.1, 1))
    s.sight("asn", "AS64511", "spamhaus-asndrop", 60, 0.3)

    # Tor exits: context, never a score on their own.
    for ip in s.ips("203.0.113.192/27", 6):
        s.sight("ip", ip, "tor-exits", rng.uniform(10, 30), 0.05)
    s.sight("ip", "2001:db8:10::7", "tor-exits", 15, 0.05)

    # IPv6 attackers and a spread of one-off listings in the cloud range.
    for ip in ("2001:db8:5::21", "2001:db8:5::22", "2001:db8:9::3"):
        s.sight("ip", ip, "blocklistde-all", rng.uniform(1, 9), 0.4)
    for ip in s.ips("198.51.100.128/25", 30):
        s.sight(
            "ip",
            ip,
            rng.choice(["cins-army", "binarydefense", "turris-greylist", "blocklistde-all"]),
            rng.uniform(1, 28),
            rng.uniform(0.1, 6),
        )

    # A top site on one weak list: the allowlist caps it.
    s.sight("domain", "www.example.com", "blocklistde-all", 4, 1)


REPORTS = [  # days ago, slug, title, IOCs, ATT&CK ids
    (
        1,
        "northwind-phishing-kit",
        "Northwind-themed phishing kit harvests banking credentials",
        [
            ("domain", "login-northwind.example.com"),
            ("domain", "northwind-secure.example.net"),
            ("url", "https://login-northwind.example.com/signin/verify.php"),
            ("ip", "198.51.100.23"),
        ],
        ["T1566", "T1566.002", "T1078"],
    ),
    (
        2,
        "demoloader-invoice-lures",
        "DemoLoader spreads through fake December invoices",
        [
            ("url", "http://cdn.example.net/files/invoice_2026-12.zip"),
            ("sha256", demo_hash(1)),
            ("sha256", demo_hash(2)),
            ("ip", "198.51.100.24"),
            ("cve", "CVE-2024-3400"),
        ],
        ["T1566.001", "T1204.002", "T1059.001", "T1547.001", "T1027", "T1071.001", "T1105"],
    ),
    (
        4,
        "password-spraying-vpn",
        "Password spraying against VPN portals from rented hosts",
        [("cidr", "192.0.2.128/25"), ("cve", "CVE-2024-21887")],
        ["T1110", "T1110.003", "T1078", "T1190"],
    ),
    (
        8,
        "file-transfer-exploitation",
        "Mass exploitation of file-transfer servers, a recap",
        [("cve", "CVE-2024-55956"), ("cve", "CVE-2023-34362")],
        ["T1190", "T1041", "T1486"],
    ),
    (
        12,
        "samplerat-retired",
        "SampleRAT command servers go dark",
        [("ip", "198.51.100.77"), ("sha256", demo_hash(4))],
        ["T1071.001", "T1041"],
    ),
]


def _reports(s: _Seeder) -> None:
    for days, slug, title, iocs, attack in REPORTS:
        published = s.ago(days)
        link = f"https://blog.example.org/demo/{slug}"
        rid = s.con.execute(
            "INSERT INTO report(source, title, link, published, fetched_at, ioc_count, attack) VALUES(?,?,?,?,?,?,?) "
            "RETURNING id",
            (SOURCE, title, link, published, published, sum(1 for t, _ in iocs if t != "cve"), json.dumps(attack)),
        ).fetchone()[0]
        detail = {"report": title, "link": link, "source": SOURCE_NAME, "attack": ",".join(attack)}
        for t, v in iocs:
            s.con.execute("INSERT OR IGNORE INTO report_ioc(report_id, type, value) VALUES(?,?,?)", (rid, t, v))
            if t != "cve":
                iid = store.upsert_indicator(s.con, t, v, published)
                store.upsert_sighting(s.con, iid, "blog-reports", "malware", published, detail)


def _history(s: _Seeder) -> None:
    """Earlier verdicts for a few indicators, so the verdict timeline has a story."""
    steps = {
        ("ip", "198.51.100.23"): [(9, 25, "low"), (8, 55, "suspicious"), (6, 88, "malicious")],
        ("domain", "login-northwind.example.com"): [(6, 45, "suspicious"), (5, 84, "malicious")],
        ("ip", "198.51.100.77"): [(20, 80, "malicious"), (14, 62, "suspicious"), (11, 41, "suspicious")],
    }
    for key, rows in steps.items():
        iid = s.ids.get(key)
        if iid:
            s.con.executemany(
                "INSERT INTO score_history(indicator_id, ts, score, verdict) VALUES(?,?,?,?)",
                [(iid, s.ago(d), sc, v) for d, sc, v in rows],
            )


def _cases(s: _Seeder) -> None:
    def make(title, summary, tlp, days, items, notes, status=None, closing=""):
        cid = cases.create(s.con, title, summary, tlp)
        t0 = s.ago(days)
        s.con.execute("UPDATE case_file SET created=?, updated=? WHERE id=?", (t0, t0, cid))
        s.con.execute("DELETE FROM case_event WHERE case_id=?", (cid,))
        for i, (t, v, comment) in enumerate(items):
            ts = t0 + i * 600
            s.con.execute(
                "INSERT INTO case_item(case_id, type, value, added, comment) VALUES(?,?,?,?,?)",
                (cid, t, v, ts, comment),
            )
        s.con.execute(
            "INSERT INTO case_event(case_id, ts, kind, text) VALUES(?,?,?,?)",
            (cid, t0, "added", f"Added {len(items)} indicators"),
        )
        last = t0
        for d, text in notes:
            last = s.ago(d)
            s.con.execute("INSERT INTO case_event(case_id, ts, kind, text) VALUES(?,?,?,?)", (cid, last, "note", text))
        if status:
            last += 3600
            s.con.execute(
                "INSERT INTO case_event(case_id, ts, kind, text) VALUES(?,?,?,?)",
                (cid, last, "status", f"Status: {status.replace('_', ' ')}. {closing}".strip()),
            )
            s.con.execute("UPDATE case_file SET status=? WHERE id=?", (status, cid))
        s.con.execute("UPDATE case_file SET updated=? WHERE id=?", (last, cid))

    make(
        "Northwind phishing wave",
        "Staff received fake Northwind sign-in pages and invoice attachments.",
        "amber",
        5,
        [
            ("domain", "login-northwind.example.com", "Link in the reported e-mail"),
            ("url", "https://login-northwind.example.com/signin/verify.php", ""),
            ("domain", "northwind-secure.example.net", "Same kit, second domain"),
            ("url", "http://cdn.example.net/files/invoice_2026-12.zip", "Attachment download"),
            ("sha256", demo_hash(1), "Invoice archive"),
            ("ip", "198.51.100.23", "Loader beacon"),
        ],
        [
            (4.5, "Three users clicked; passwords reset, sessions revoked."),
            (3, "Blocked both domains on the proxy. Waiting on the mail-gateway search for more recipients."),
            (1, "The loader's second C2 (198.51.100.24) is in two feeds now; added to the firewall list."),
        ],
    )
    make(
        "SSH brute force against bastion",
        "Burst of failed SSH logins on the bastion host.",
        "green",
        12,
        [("ip", ip, "") for ip in s.ids_of("ip", "203.0.113.")[:5]],
        [
            (11, "All sources are in brute-force feeds; fail2ban already banned them."),
            (10, "Key-only login was already enforced; no successful logins."),
        ],
        status="resolved",
        closing="No access gained; sources blocked.",
    )
    make(
        "Scanner hits on VPN gateway",
        "IDS alert on scans of the VPN gateway.",
        "clear",
        16,
        [("ip", ip, "") for ip in s.ids_of("ip", "192.0.2.")[:3]],
        [(15, "Internet-wide scanners (DShield). Nothing targeted.")],
        status="false_positive",
        closing="Background scanning.",
    )


def _extras(s: _Seeder) -> None:
    for t, v, text, d in [
        ("ip", "198.51.100.23", "Beacons every 60 s over HTTPS with a fixed user agent; seen in proxy logs.", 4),
        ("domain", "login-northwind.example.com", "Kit copies the real sign-in page; registered 6 days ago.", 5),
    ]:
        s.con.execute("INSERT INTO note(type, value, ts, text) VALUES(?,?,?,?)", (t, v, s.ago(d), text))
    s.con.executemany(
        "INSERT OR REPLACE INTO watch(value, type, note, added) VALUES(?,?,?,?)",
        [
            ("192.0.2.10", "ip", "Office VPN gateway", s.ago(30)),
            ("192.0.2.0/28", "cidr", "Office network", s.ago(30)),
            ("northwind.example.com", "domain", "Our main domain", s.ago(30)),
        ],
    )
    for mine in MY_PRODUCTS:
        products.add(s.con, *mine)
    s.con.execute("UPDATE my_product SET added=?", (s.ago(30),))
    s.con.execute("UPDATE cve_news SET ts=? WHERE cve=?", (s.ago(0.2), NEW_CVE))


def _feed_state(s: _Seeder) -> None:
    counts = dict(s.con.execute("SELECT feed, count(*) FROM sighting GROUP BY feed").fetchall())
    for f in FEEDS:
        if f.needs_key:
            continue  # shown as "needs a key", as on a fresh install
        last_ok = s.now - int(s.rng.uniform(0.05, 0.6) * f.interval)
        s.con.execute(
            """INSERT OR REPLACE INTO feed_state
                 (feed, enabled, last_fetch, last_ok, item_count, last_change, source_date)
               VALUES(?,1,?,?,?,?,?)""",
            (f.id, last_ok, last_ok, counts.get(f.id, 0), last_ok, None),
        )


def seed(con, now: int | None = None, rng_seed: int = 2026) -> dict:
    """Fill an empty database with the demo data. Deterministic for a given (now, rng_seed)."""
    if con.execute("SELECT count(*) FROM indicator").fetchone()[0]:
        raise RuntimeError("the demo database is not empty; ./threatsieve.sh demo starts from a fresh one")
    now = now or db.now()
    s = _Seeder(con, now, random.Random(rng_seed))  # noqa: S311 - seeded for repeatable demo data, not security
    with con:
        _reference(con, now)
        _indicators(s)
        _reports(s)
        _feed_state(s)
        db.set_meta(con, "history_since", str(s.ago(30)))
    store.rescore(con, now=now)
    with con:
        _history(s)
        _cases(s)
        _extras(s)
    n = con.execute("SELECT count(*) FROM indicator").fetchone()[0]
    return {"indicators": n, "reports": len(REPORTS), "cases": 3, "var": str(config.VAR)}
