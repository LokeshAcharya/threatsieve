"""Feed catalog: one place that defines every source, how it is collected and how much it counts.

kind="intelmq": collected and parsed by IntelMQ bots (runtime.yaml is generated from this list).
kind="native":  collected by this tool (formats IntelMQ has no parser for, or non-IOC data).

weight:    0–100, how much a sighting in this feed counts towards the score.
category:  what a listing means (shown in the GUI and used in exports).
interval:  seconds between fetches; respects each provider's guidance (Spamhaus ≥ 1 h).
URLs and formats verified on 2026-12-21.
"""

from __future__ import annotations

from dataclasses import dataclass, field

HOUR = 3600
DAY = 86400


@dataclass(frozen=True)
class Feed:
    id: str
    name: str
    provider: str
    url: str
    kind: str  # intelmq | native
    category: str
    weight: int
    interval: int
    parser: str = ""  # key into PARSERS (intelmq feeds)
    homepage: str = ""
    note: str = ""
    needs_key: str = ""  # provider key name in config.PROVIDERS
    enabled: bool = True  # False: never collected, and stored sightings no longer count
    tags: tuple = field(default_factory=tuple)


# IntelMQ parser groups. Several collectors can share one parser bot.
PARSERS = {
    "spamhaus": {"module": "intelmq.bots.parsers.spamhaus.parser_drop", "parameters": {}},
    "blocklistde": {"module": "intelmq.bots.parsers.blocklistde.parser", "parameters": {}},
    "ciarmy": {"module": "intelmq.bots.parsers.ci_army.parser", "parameters": {}},
    "openphish": {"module": "intelmq.bots.parsers.openphish.parser", "parameters": {}},
    "dshield": {"module": "intelmq.bots.parsers.dshield.parser_block", "parameters": {}},
    "dataplane": {"module": "intelmq.bots.parsers.dataplane.parser", "parameters": {}},
    "dangerrulez": {"module": "intelmq.bots.parsers.danger_rulez.parser", "parameters": {}},
    "feodo": {"module": "intelmq.bots.parsers.abusech.parser_feodotracker", "parameters": {}},
    "turris": {"module": "intelmq.bots.parsers.turris.parser", "parameters": {}},
    # Plain lists of IPs and/or CIDRs, one per line, '#' comments.
    # source.network accepts single IPs too (stored as /32); the aggregator turns /32 back into an IP.
    "netlist": {
        "module": "intelmq.bots.parsers.generic.parser_csv",
        "parameters": {
            "columns": ["source.network"],
            "delimiter": ",",
            "skip_header": False,
            "type": "blacklist",
            "default_url_protocol": "http://",
        },
    },
}

FEEDS: list[Feed] = [
    # ---------- IntelMQ-collected ----------
    Feed(
        "spamhaus-drop",
        "Spamhaus DROP",
        "Spamhaus",
        "https://www.spamhaus.org/drop/drop.txt",
        "intelmq",
        "bad-network",
        85,
        12 * HOUR,
        "spamhaus",
        "https://www.spamhaus.org/drop/",
        "Hijacked or criminal networks. Free; do not redistribute.",
    ),
    Feed(
        "spamhaus-dropv6",
        "Spamhaus DROP IPv6",
        "Spamhaus",
        "https://www.spamhaus.org/drop/dropv6.txt",
        "intelmq",
        "bad-network",
        85,
        12 * HOUR,
        "spamhaus",
        "https://www.spamhaus.org/drop/",
    ),
    Feed(
        "blocklistde-all",
        "blocklist.de (all)",
        "blocklist.de",
        "https://lists.blocklist.de/lists/all.txt",
        "intelmq",
        "attack",
        45,
        6 * HOUR,
        "blocklistde",
        "https://www.blocklist.de/",
        "Attacks on SSH, mail, web, FTP, SIP reported in the last 48 h.",
    ),
    Feed(
        "blocklistde-strong",
        "blocklist.de strong IPs",
        "blocklist.de",
        "https://lists.blocklist.de/lists/strongips.txt",
        "intelmq",
        "bruteforce",
        65,
        6 * HOUR,
        "blocklistde",
        "https://www.blocklist.de/",
    ),
    Feed(
        "cins-army",
        "CINS Army",
        "Sentinel IPS",
        "http://cinsscore.com/list/ci-badguys.txt",
        "intelmq",
        "attack",
        55,
        6 * HOUR,
        "ciarmy",
        "https://cinsscore.com/",
    ),
    Feed(
        "openphish",
        "OpenPhish community",
        "OpenPhish",
        "https://www.openphish.com/feed.txt",
        "intelmq",
        "phishing",
        80,
        6 * HOUR,
        "openphish",
        "https://openphish.com/",
    ),
    Feed(
        "dshield-block",
        "DShield top attackers",
        "SANS ISC",
        "https://www.dshield.org/block.txt",
        "intelmq",
        "scanner",
        40,
        12 * HOUR,
        "dshield",
        "https://isc.sans.edu/",
    ),
    Feed(
        "dataplane-sshpwauth",
        "Dataplane SSH password auth",
        "Dataplane.org",
        "https://dataplane.org/sshpwauth.txt",
        "intelmq",
        "bruteforce",
        45,
        6 * HOUR,
        "dataplane",
        "https://dataplane.org/",
    ),
    Feed(
        "dataplane-telnetlogin",
        "Dataplane Telnet login",
        "Dataplane.org",
        "https://dataplane.org/telnetlogin.txt",
        "intelmq",
        "bruteforce",
        45,
        6 * HOUR,
        "dataplane",
        "https://dataplane.org/",
    ),
    Feed(
        "dataplane-vncrfb",
        "Dataplane VNC login",
        "Dataplane.org",
        "https://dataplane.org/vncrfb.txt",
        "intelmq",
        "bruteforce",
        40,
        6 * HOUR,
        "dataplane",
        "https://dataplane.org/",
    ),
    Feed(
        "dangerrulez-bfb",
        "BruteForceBlocker",
        "Danger Rulez",
        "http://danger.rulez.sk/projects/bruteforceblocker/blist.php",
        "intelmq",
        "bruteforce",
        45,
        6 * HOUR,
        "dangerrulez",
        "https://danger.rulez.sk/",
    ),
    Feed(
        "feodo",
        "Feodo Tracker C2",
        "abuse.ch",
        "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
        "intelmq",
        "c2",
        50,
        12 * HOUR,
        "feodo",
        "https://feodotracker.abuse.ch/",
        "Not updated since 2026-03-04, so weighted low.",
    ),
    Feed(
        "turris-greylist",
        "Turris greylist",
        "CZ.NIC Turris",
        "https://view.sentinel.turris.cz/greylist-data/greylist-latest.csv",
        "intelmq",
        "attack",
        40,
        12 * HOUR,
        "turris",
        "https://view.sentinel.turris.cz/",
    ),
    Feed(
        "firehol-level1",
        "FireHOL level 1",
        "FireHOL",
        "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
        "intelmq",
        "bad-network",
        70,
        12 * HOUR,
        "netlist",
        "https://iplists.firehol.org/",
        "Off: it is DROP + Feodo + DShield, which are collected directly, plus unallocated space "
        "(fullbogons), which is not a criminal network.",
        enabled=False,
    ),
    Feed(
        "et-block",
        "Emerging Threats block IPs",
        "Proofpoint ET",
        "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt",
        "intelmq",
        "attack",
        65,
        12 * HOUR,
        "netlist",
        "https://rules.emergingthreats.net/",
        "Off: it is built from DROP, DShield and abuse.ch, which are collected directly.",
        enabled=False,
    ),
    Feed(
        "binarydefense",
        "Binary Defense banlist",
        "Binary Defense",
        "https://www.binarydefense.com/banlist.txt",
        "intelmq",
        "attack",
        55,
        12 * HOUR,
        "netlist",
        "https://www.binarydefense.com/",
    ),
    # ---------- Native (collected by this tool) ----------
    Feed(
        "ipsum",
        "IPsum (2+ lists)",
        "stamparm",
        "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
        "native",
        "attack",
        0,
        12 * HOUR,
        homepage="https://github.com/stamparm/ipsum",
        note="Weight grows with the number of lists that contain the IP.",
    ),
    Feed(
        "spamhaus-asndrop",
        "Spamhaus ASN-DROP",
        "Spamhaus",
        "https://www.spamhaus.org/drop/asndrop.json",
        "native",
        "bad-asn",
        80,
        12 * HOUR,
        homepage="https://www.spamhaus.org/drop/",
    ),
    Feed(
        "tor-exits",
        "Tor exit nodes",
        "Tor Project",
        "https://check.torproject.org/torbulkexitlist",
        "native",
        "tor",
        0,
        HOUR,
        homepage="https://check.torproject.org/",
        note="Context only: Tor is not malicious by itself.",
    ),
    Feed(
        "cisa-kev",
        "CISA Known Exploited Vulnerabilities",
        "CISA",
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "native",
        "kev",
        0,
        12 * HOUR,
        homepage="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    ),
    # Published once a day at about 13:30 UTC; checked 2026-12-31. FIRST asks bulk users to take this file, not the API.
    Feed(
        "epss",
        "EPSS exploit forecast",
        "FIRST.org",
        "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
        "native",
        "reference",
        0,
        DAY,
        homepage="https://www.first.org/epss/",
        note="Chance that a CVE is exploited in the next 30 days. Shown beside CISA KEV; it does not change verdicts.",
    ),
    # Asked only about CVEs that are new on the two lists above, so mostly not at all; everything once a month.
    Feed(
        "euvd",
        "EUVD product names",
        "ENISA",
        "https://euvdservices.enisa.europa.eu/api/search",
        "native",
        "reference",
        0,
        6 * HOUR,
        homepage="https://euvd.enisa.europa.eu/",
        note="Products of exploited and high-EPSS CVEs, for What I run. Your own list is not sent.",
    ),
    # At most 450 CVEs each time, until all are read (a few hours after the first start). Then mostly none.
    Feed(
        "nvd",
        "NVD products and versions",
        "NIST",
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        "native",
        "reference",
        0,
        15 * 60,
        homepage="https://nvd.nist.gov/",
        note="Second source for the same CVEs, and the only one for many older ones. Your own list is not sent.",
    ),
    Feed(
        "tranco",
        "Tranco top sites (allowlist)",
        "Tranco",
        "https://tranco-list.eu/top-1m.csv.zip",
        "native",
        "allowlist",
        0,
        DAY,
        homepage="https://tranco-list.eu/",
    ),
    Feed(
        "umbrella",
        "Cisco Umbrella top sites (allowlist)",
        "Cisco",
        "https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip",
        "native",
        "allowlist",
        0,
        DAY,
        homepage="https://s3-us-west-1.amazonaws.com/umbrella-static/index.html",
    ),
    Feed(
        "iptoasn",
        "IP to ASN (iptoasn.com)",
        "iptoasn.com",
        "https://iptoasn.com/data/ip2asn-v4.tsv.gz",
        "native",
        "reference",
        0,
        DAY,
        homepage="https://iptoasn.com/",
        note="Offline IP → ASN / country lookups.",
    ),
    Feed(
        "blog-reports",
        "Threat reports (security blogs)",
        "8 research blogs",
        "https://research.checkpoint.com/feed/",
        "native",
        "malware",
        35,
        2 * HOUR,
        homepage="https://thedfirreport.com/",
        note="IOCs and ATT&CK techniques pulled from new articles (Check Point, Microsoft, Securelist, "
        "Proofpoint, DFIR Report, Unit 42, ESET, SANS ISC).",
    ),
    Feed(
        "iana-tlds",
        "IANA top-level domains",
        "IANA",
        "https://data.iana.org/TLD/tlds-alpha-by-domain.txt",
        "native",
        "reference",
        0,
        7 * DAY,
        homepage="https://www.iana.org/domains/root/db",
        note="Real TLDs, used to reject junk like 'math.random' when extracting IOCs from text.",
    ),
    Feed(
        "misp-warninglists",
        "MISP warninglists (false positives)",
        "MISP project",
        "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/security-provider-blogpost/list.json",
        "native",
        "reference",
        0,
        7 * DAY,
        homepage="https://github.com/MISP/misp-warninglists",
        note="Security-vendor/reference sites and benign hashes that reports mention but are not IOCs, "
        "and the networks of research scanners (CC0).",
    ),
    Feed(
        "mitre-attack",
        "MITRE ATT&CK techniques",
        "MITRE",
        "https://raw.githubusercontent.com/mitre-attack/"
        "attack-stix-data/master/enterprise-attack/enterprise-attack.json",
        "native",
        "reference",
        0,
        7 * DAY,
        homepage="https://attack.mitre.org/",
        note="Technique names for ATT&CK ids found in reports and pulses.",
    ),
    Feed(
        "circl-osint",
        "CIRCL OSINT (MISP feed)",
        "CIRCL",
        "https://www.circl.lu/doc/misp/feed-osint/manifest.json",
        "native",
        "malware",
        45,
        12 * HOUR,
        homepage="https://www.circl.lu/doc/misp/feed-osint/",
        note="Curated OSINT reports (events updated in the last 365 days).",
    ),
    # ---------- Native, need a free API key (enter it on the Settings page) ----------
    # abuse.ch export URLs: /v2/files/exports/{key}/{file}; file names from the official OpenAPI spec
    # (abusech-docs.spamhaus.com, checked 2026-12-21). Generated every 5 min; fetch no more often.
    Feed(
        "abusech-urlhaus",
        "URLhaus malware URLs (online)",
        "abuse.ch",
        "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/urls_online.txt",
        "native",
        "malware",
        85,
        HOUR,
        homepage="https://urlhaus.abuse.ch/",
        needs_key="abusech",
        note="URLs serving malware right now.",
    ),
    Feed(
        "abusech-threatfox",
        "ThreatFox IOCs (48 h)",
        "abuse.ch",
        "https://threatfox-api.abuse.ch/v2/files/exports/{key}/recent.json",
        "native",
        "c2",
        85,
        HOUR,
        homepage="https://threatfox.abuse.ch/",
        needs_key="abusech",
        note="C2 servers, payload URLs and hashes, with malware family.",
    ),
    Feed(
        "abusech-malwarebazaar",
        "MalwareBazaar hashes (recent)",
        "abuse.ch",
        "https://mb-api.abuse.ch/v2/files/exports/{key}/sha256_recent.txt",
        "native",
        "malware",
        90,
        HOUR,
        homepage="https://bazaar.abuse.ch/",
        needs_key="abusech",
        note="SHA-256 of newly shared malware samples.",
    ),
    Feed(
        "otx-pulses",
        "OTX subscribed pulses",
        "AlienVault / LevelBlue",
        "https://otx.alienvault.com/api/v1/pulses/subscribed",
        "native",
        "attack",
        50,
        HOUR,
        homepage="https://otx.alienvault.com/",
        needs_key="otx",
        note="Indicators from pulses you subscribe to (follow users/pulses on OTX to add more).",
    ),
    Feed(
        "abuseipdb-blacklist",
        "AbuseIPDB blacklist (100 % confidence)",
        "AbuseIPDB",
        "https://api.abuseipdb.com/api/v2/blacklist",
        "native",
        "attack",
        80,
        6 * HOUR,
        homepage="https://www.abuseipdb.com/",
        needs_key="abuseipdb",
        note="Free plan: IPs with confidence 100, up to 10,000; 5 downloads/day (fetched 4×/day).",
    ),
]

FEEDS_BY_ID = {f.id: f for f in FEEDS}
# Sources that deliver an item once instead of listing it on every fetch. "Not seen lately" says nothing
# about them, so retention counts from the day an item was received (see maintenance.py).
ARCHIVE_FEEDS = frozenset({"circl-osint", "blog-reports", "otx-pulses", "ct-watch"})
# Lists built from other lists. They can raise a score to their own weight but are never added to it.
AGGREGATE_FEEDS = {"ipsum"}
# Lookups at an organisation that also runs a feed above: same data, so the same single vote.
LOOKUP_PROVIDER = {
    "threatfox": "abuse.ch",
    "urlhaus": "abuse.ch",
    "malwarebazaar": "abuse.ch",
    "abuseipdb": "AbuseIPDB",
    "otx": "AlienVault / LevelBlue",
}


def operator_of(feed_id: str) -> str:
    """Who stands behind a sighting. Everything from one operator counts as one vote."""
    if feed_id.startswith("enrich:"):
        pid = feed_id.removeprefix("enrich:")
        return LOOKUP_PROVIDER.get(pid, pid)
    f = FEEDS_BY_ID.get(feed_id)
    return f.provider if f else feed_id


# IntelMQ events carry feed.name; we set it to the feed id so events map straight back here.

CATEGORY_LABELS = {
    "c2": "Command & control",
    "phishing": "Phishing",
    "malware": "Malware delivery",
    "bruteforce": "Brute force",
    "attack": "Attacks",
    "scanner": "Scanning",
    "bad-network": "Criminal network",
    "bad-asn": "Criminal ASN",
    "tor": "Tor exit",
    "kev": "Exploited CVE",
    "allowlist": "Allowlist",
    "reference": "Reference",
}

# Only keep IPsum entries seen on at least this many source lists.
IPSUM_MIN_COUNT = 2
# Number of top domains taken from each allowlist (the tail of top-1M lists contains junk).
ALLOWLIST_TOP = 100_000
