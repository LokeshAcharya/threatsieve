"""Known false positives, from MISP warninglists (CC0 1.0, https://github.com/MISP/misp-warninglists).

security-provider-blogpost : hostnames of security vendors / reference sites (attack.mitre.org, nvd.nist.gov,
                             virustotal.com, github.com, …). Links to them in a report are references, not IOCs.
ti-falsepositives, common-ioc-false-positive, empty-hashes : hashes that often appear in IOC lists but are benign.
SCANNER_LISTS : networks of organisations that scan the whole internet for research (Censys, Shodan, Shadowserver, …).
SHARED_LISTS  : networks where one address serves very many sites or crawls for a search engine; never block them.

The bundled copy is threatsieve/data/warninglists.json;
the "misp-warninglists" reference feed refreshes var/warninglists.json.
"""

from __future__ import annotations

import bisect
import ipaddress
import json
import logging
from functools import lru_cache

from . import config

LISTS = {
    "security-provider-blogpost": "lists/security-provider-blogpost/list.json",
    "common-ioc-false-positive": "lists/common-ioc-false-positive/list.json",
    "ti-falsepositives": "lists/ti-falsepositives/list.json",
    "empty-hashes": "lists/empty-hashes/list.json",
}
# Chosen by hits on collected data, 2026-12-28. Left out on purpose: "akamai" (includes Linode customer servers)
# and "public-dns-v4" (tens of thousands of open resolvers, many of them somebody's hacked router).
SCANNER_LISTS = (
    "alphastrike-scanning",
    "censys-scanning",
    "internet-census-nt-scanning",
    "modat-nt-scanning",
    "modat-scanner",
    "onyphe-nt-scanning",
    "onyphe-scanner",
    "palo-alto-networks-cortex-xpanse",
    "research-scanner-nt-scanning",
    "shadowserver",
    "shadowserver-nt-scanning",
    "shodan-nt-scanning",
    "shodan-scanning",
    "stretchoid-nt-scanning",
    "stretchoid-scanning",
)
SHARED_LISTS = ("cloudflare", "fastly", "googlebot")
NETWORK_LISTS = SCANNER_LISTS + SHARED_LISTS
BASE = "https://raw.githubusercontent.com/MISP/misp-warninglists/main/"
BUNDLED = config.ROOT / "threatsieve" / "data" / "warninglists.json"
LOCAL = config.VAR / "warninglists.json"
log = logging.getLogger("threatsieve.warninglists")

# Reference / knowledge-base hosts the MISP list lacks (checked 2026-12-22), plus the report sources themselves.
EXTRA_REFERENCE_HOSTS = {
    "mitre.org",
    "cve.mitre.org",
    "cve.org",
    "cwe.mitre.org",
    "capec.mitre.org",
    "cisa.gov",
    "first.org",
    "learn.microsoft.com",
    "msrc.microsoft.com",
    "support.microsoft.com",
    "docs.microsoft.com",
    "bazaar.abuse.ch",
    "urlhaus.abuse.ch",
    "threatfox.abuse.ch",
    "feodotracker.abuse.ch",
    "tria.ge",
    "malpedia.caad.fkie.fraunhofer.de",
    "unit42.paloaltonetworks.com",
    "research.checkpoint.com",
    "thedfirreport.com",
    "proofpoint.com",
    "exploit-db.com",
    "attackerkb.com",
    "osv.dev",
    "wikipedia.org",
    "web.archive.org",
    "archive.org",
    "en.wikipedia.org",
}


@lru_cache(maxsize=1)
def _data() -> dict:
    for p in (LOCAL, BUNDLED):
        try:
            d = json.loads(p.read_text())
            return {k: set(v["values"]) for k, v in d["lists"].items()}
        except (OSError, ValueError, KeyError):
            continue
    return {}


def reload() -> None:
    _data.cache_clear()
    _ranges.cache_clear()


@lru_cache(maxsize=4)
def _ranges(names: tuple[str, ...]) -> dict[int, tuple[list[int], list[int]]]:
    """{4: (starts, ends), 6: (starts, ends)} of the merged networks in these lists."""
    nets: dict[int, list] = {4: [], 6: []}
    for name in names:
        for v in _data().get(name, ()):
            try:
                net = ipaddress.ip_network(v, strict=False)
            except ValueError:
                continue
            nets[net.version].append(net)
    merged = {ver: list(ipaddress.collapse_addresses(n)) for ver, n in nets.items()}
    return {
        ver: ([int(n.network_address) for n in m], [int(n.broadcast_address) for n in m]) for ver, m in merged.items()
    }


def _inside(names: tuple[str, ...], value: str) -> bool:
    """True if this address (or the whole of this network) lies in one of the listed networks."""
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return False
    starts, ends = _ranges(names)[net.version]
    i = bisect.bisect_right(starts, int(net.network_address)) - 1
    return i >= 0 and ends[i] >= int(net.broadcast_address)


def scanner(value: str) -> bool:
    return _inside(SCANNER_LISTS, value)


def shared(value: str) -> bool:
    return _inside(SHARED_LISTS, value)


def networks_missing() -> bool:
    """True until the network lists have been downloaded (they are not in the bundled copy)."""
    return not any(_data().get(name) for name in NETWORK_LISTS)


def reference_host(host: str) -> bool:
    """True for a security-vendor or reference site (or a subdomain of one)."""
    h = (host or "").lower().rstrip(".").removeprefix("www.")
    hosts = _data().get("security-provider-blogpost", set()) | EXTRA_REFERENCE_HOSTS
    parts = h.split(".")
    for i in range(len(parts) - 1):
        cand = ".".join(parts[i:])
        if cand in hosts or "www." + cand in hosts:
            return True
    return False


# Code-hosting sites are in the vendor list (their repos are cited as references), but malware is also
# served from them. A direct download there is an IOC: archives, release assets, raw files, executables.
_CODE_HOSTS = (
    "github.com",
    "raw.githubusercontent.com",
    "gist.githubusercontent.com",
    "gitlab.com",
    "bitbucket.org",
    "codeberg.org",
)
_PAYLOAD_PATH = ("/archive/", "/releases/download/", "/raw/", "/-/raw/", "/downloads/")
_PAYLOAD_EXT = (
    ".zip",
    ".rar",
    ".7z",
    ".exe",
    ".dll",
    ".msi",
    ".ps1",
    ".bat",
    ".vbs",
    ".js",
    ".jar",
    ".apk",
    ".sh",
    ".bin",
    ".elf",
    ".iso",
    ".lnk",
    ".hta",
    ".scr",
    ".py",
    ".gz",
    ".tar",
)


def payload_url(url: str) -> bool:
    from urllib.parse import urlsplit

    try:
        u = urlsplit(url)
    except ValueError:
        return False
    host = (u.hostname or "").lower()
    if not any(host == h or host.endswith("." + h) for h in _CODE_HOSTS):
        return False
    path = u.path.lower()
    return (
        host.endswith("githubusercontent.com") or any(x in path for x in _PAYLOAD_PATH) or path.endswith(_PAYLOAD_EXT)
    )


def benign_hash(value: str) -> bool:
    v = value.lower()
    d = _data()
    return any(v in d.get(k, ()) for k in ("ti-falsepositives", "common-ioc-false-positive", "empty-hashes"))


def build(fetch) -> tuple[int, str]:
    """Refresh var/warninglists.json. fetch(url) -> bytes. Returns (item count, note)."""
    out = {"source": "MISP warninglists (CC0 1.0), https://github.com/MISP/misp-warninglists", "lists": {}}
    for name, path in LISTS.items():
        d = json.loads(fetch(BASE + path))
        out["lists"][name] = {
            "version": d.get("version"),
            "type": d.get("type"),
            "values": sorted({str(v).strip().lower() for v in d["list"] if str(v).strip()}),
        }
    failed = 0
    for name in NETWORK_LISTS:
        try:
            d = json.loads(fetch(f"{BASE}lists/{name}/list.json"))
            values = sorted({str(ipaddress.ip_network(str(v).strip(), strict=False)) for v in d["list"]})
        except Exception as exc:  # noqa: BLE001 - one renamed list must not cost the others; keep the last copy
            log.warning("warninglist %s not refreshed: %s", name, exc)
            values, d, failed = sorted(_data().get(name, ())), {}, failed + 1
        out["lists"][name] = {"version": d.get("version"), "type": "cidr", "values": values}
    LOCAL.write_text(json.dumps(out, separators=(",", ":")))
    reload()
    n = sum(len(v["values"]) for v in out["lists"].values())
    note = ", ".join(f"{k} v{out['lists'][k]['version']}" for k in LISTS)
    return n, f"{note} + {len(NETWORK_LISTS) - failed} of {len(NETWORK_LISTS)} network lists"
