"""Known false positives, from MISP warninglists (CC0 1.0, https://github.com/MISP/misp-warninglists).

security-provider-blogpost : hostnames of security vendors / reference sites (attack.mitre.org, nvd.nist.gov,
                             virustotal.com, github.com, …). Links to them in a report are references, not IOCs.
ti-falsepositives, common-ioc-false-positive, empty-hashes : hashes that often appear in IOC lists but are benign.

The bundled copy is threatsieve/data/warninglists.json; the "misp-warninglists" reference feed refreshes var/warninglists.json.
"""

from __future__ import annotations

import json
from functools import lru_cache

from . import config

LISTS = {
    "security-provider-blogpost": "lists/security-provider-blogpost/list.json",
    "common-ioc-false-positive": "lists/common-ioc-false-positive/list.json",
    "ti-falsepositives": "lists/ti-falsepositives/list.json",
    "empty-hashes": "lists/empty-hashes/list.json",
}
BASE = "https://raw.githubusercontent.com/MISP/misp-warninglists/main/"
BUNDLED = config.ROOT / "threatsieve" / "data" / "warninglists.json"
LOCAL = config.VAR / "warninglists.json"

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
    LOCAL.write_text(json.dumps(out, separators=(",", ":")))
    reload()
    n = sum(len(v["values"]) for v in out["lists"].values())
    return n, ", ".join(f"{k} v{v['version']}" for k, v in out["lists"].items())
