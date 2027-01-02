"""Product names and affected versions from NIST's National Vulnerability Database.

ENISA (euvd.py) names no product for about half of all exploited and high-EPSS CVEs, most of them from before 2018,
and its version ranges are sometimes incomplete. So NVD is asked about all of these CVEs, in groups: it does not
learn which products the user runs (see products.py).

From https://nvd.nist.gov/developers, checked on 2027-01-02: 5 requests in 30 seconds without a key, 6 seconds
between requests, at most 100 CVEs each. In tests 100 at once were refused and 50 worked. NVD often answers with an
error 500 or 503; the collector keeps what it got and goes on later.
"""

from __future__ import annotations

import re
import time
from collections.abc import Iterator

import httpx

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NOTICE = "This product uses data from the NVD API but is not endorsed or certified by the NVD."
GROUP = 50
PAUSE = 6.5
MAX_FAILED = 4
BUDGET = 90  # seconds of one run; the other feeds wait meanwhile

Names = dict[tuple[str, str], list[str]]


def _plain(text: str) -> str:
    return re.sub(r"\\(.)", r"\1", text)


def _versions(match: dict, version: str, update: str) -> str:
    """The affected versions, written like ENISA does (see versions.py)."""
    if version not in ("*", "-"):
        return version if update in ("*", "-") else f"{version} {update}"
    low = _plain(match.get("versionStartIncluding") or match.get("versionStartExcluding") or "0")
    if end := match.get("versionEndExcluding"):
        return f"{low} <{_plain(end)}"
    if end := match.get("versionEndIncluding"):
        return f"{low} ≤{_plain(end)}"
    return "unspecified"  # "*" without a limit: all versions of that time, and nobody knows about later ones


def names(cve: dict) -> Names:
    """Raises KeyError, TypeError or ValueError if the record looks different."""
    found: dict[tuple[str, str], set[str]] = {}
    for config in cve.get("configurations", []):
        for node in config["nodes"]:
            for m in node["cpeMatch"]:
                if not m["vulnerable"] or node.get("negate"):
                    continue  # only the platform it runs on
                # cpe:2.3:a:vendor:product:version:update:...   a colon inside a name is written as \:
                _, _, _, vendor, product, version, update, *_ = (
                    _plain(x) for x in re.split(r"(?<!\\):", m["criteria"])
                )
                key = vendor.replace("_", " ")[:200], product.replace("_", " ")[:300]
                found.setdefault(key, set()).add(_versions(m, version, update)[:200])
    return {k: sorted(v) for k, v in found.items()}


def read(client: httpx.Client, cves: list[str]) -> dict[str, Names]:
    """Raises on a failed request. A CVE that NVD does not know, or has not analysed yet, gets no names."""
    r = client.get(API, params={"cveIds": ",".join(cves)})
    r.raise_for_status()
    got = {v["cve"]["id"]: names(v["cve"]) for v in r.json()["vulnerabilities"]}
    return {c: got.get(c, {}) for c in cves}


def groups(client: httpx.Client, cves: list[str]) -> Iterator[dict[str, Names]]:
    """Answers, group by group, for as long as the time budget lasts. Several failures in a row end it."""
    todo = [cves[i : i + GROUP] for i in range(0, len(cves), GROUP)]
    end, failed = time.monotonic() + BUDGET, 0
    while todo:
        group = todo.pop(0)
        try:
            answer = read(client, group)
        except (httpx.HTTPError, KeyError, TypeError, ValueError) as exc:
            failed += 1
            refused = isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code in (403, 429)
            if refused or failed == MAX_FAILED or time.monotonic() > end:
                raise
            todo.append(group)
        else:
            failed = 0
            yield answer
        if todo and time.monotonic() > end:
            return
        if todo:
            time.sleep(PAUSE)
