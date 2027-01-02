"""Vendor and product names of exploited and high-EPSS CVEs, from ENISA's EU Vulnerability Database (EUVD).

CISA often names products loosely ("Multiple Products", "Chromium V8") and EPSS has no names at all. ENISA lists
the products of each CVE and can be asked for all exploited and all high-EPSS CVEs at once. So the names of every
such CVE are collected, and nobody learns which products the user runs (see products.py).

Checked against real answers on 2027-01-02. No key is needed; ENISA allows reuse if the source is named.
"""

from __future__ import annotations

import re
import time
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache

import httpx

from .cverecord import CVE_ID
from .epss import HIGH

API = "https://euvdservices.enisa.europa.eu/api/"
PAGE = 100  # the most ENISA returns at once
MAX_PAGES = 200  # 46 pages of high EPSS and 20 of exploited CVEs on 2027-01-02
UNSTATED = {"", "-", "n/a", "unknown", "[unknown]", "unspecified"}
# Words that come and go in a vendor's name: "Apache" and "Apache Software Foundation", "SAP" and "SAP SE".
_FILLER = {
    *("ag", "co", "corp", "corporation", "foundation", "gmbh", "group", "inc", "international", "labs", "llc", "ltd"),
    *("networks", "project", "se", "software", "systems", "technologies", "the"),
}

Names = set[tuple[str, str]]  # (vendor, product); vendor "" = not known


@lru_cache(maxsize=50_000)
def vendor_words(name: str) -> tuple[str, ...]:
    words = tuple(re.findall(r"[^\W_]+", name.casefold()))
    return tuple(w for w in words if w not in _FILLER) or words


def same_vendor(a: str, b: str) -> bool:
    """Also true for "Check Point" and "checkpoint", "Samsung" and "Samsung Mobile"."""
    x, y = vendor_words(a), vendor_words(b)
    n = min(len(x), len(y))
    return n > 0 and (x[:n] == y[:n] or "".join(x) == "".join(y))


def names(entry: dict) -> tuple[str, Names]:
    """The CVE and its products. Raises KeyError, TypeError or AttributeError if the entry looks different.

    ENISA files products by name, so a product can carry another company's name: Apple's iOS is under Cisco, Adobe
    Connect under Tanium. The entry's own list of vendors is right, so it decides. Where that list is empty, the
    product's vendor only counts if the description, the links, the publisher or a product name mention it.
    """
    cve = next(a for a in [*entry["aliases"].split(), ""] if not a or CVE_ID.fullmatch(a))
    vendors = [v["vendor"]["name"].strip() for v in entry["enisaIdVendor"]]
    vendors = [v for v in vendors if v.casefold() not in UNSTATED]
    found = {
        ((p["product"].get("vendor") or {}).get("name", "").strip(), p["product"]["name"].strip())
        for p in entry["enisaIdProduct"]
    }
    text = " ".join([entry["description"], entry["references"], entry["assigner"], *(p for _, p in found)])
    text = re.sub(r"[\W_]+", "", text.casefold())

    def vendor(v: str) -> str:
        if v.casefold() not in UNSTATED and any(same_vendor(v, x) for x in vendors):
            return v
        if len(vendors) == 1:
            return vendors[0]
        return v if v.casefold() not in UNSTATED and "".join(vendor_words(v)) in text else ""

    return cve, {(vendor(v)[:200], p[:300]) for v, p in found if p.casefold() not in UNSTATED}


def _get(client: httpx.Client, path: str, **params) -> httpx.Response:
    for wait in (2, None):
        try:
            r = client.get(API + path, params=params)
            if r.status_code < 500:
                return r
        except httpx.TransportError:
            if wait is None:
                raise
        if wait:
            time.sleep(wait)
    return r


def _search(client: httpx.Client, **query) -> list[dict]:
    def page(n: int) -> dict:
        r = _get(client, "search", **query, size=PAGE, page=n)
        r.raise_for_status()
        d = r.json()
        if not isinstance(d, dict) or not isinstance(d.get("items"), list) or not isinstance(d.get("total"), int):
            raise ValueError("ENISA's answer has another format than this tool knows")  # noqa: TRY004 - bad data
        return d

    first = page(0)
    pages = -(-first["total"] // PAGE)
    if pages > MAX_PAGES:
        raise ValueError(f"ENISA returned {first['total']:,} entries; the filter seems to be ignored")
    with ThreadPoolExecutor(max_workers=3) as pool:
        return [*first["items"], *(e for d in pool.map(page, range(1, pages)) for e in d["items"])]


def everything(client: httpx.Client) -> dict[str, Names]:
    """All exploited CVEs and all with a high EPSS score."""
    out: dict[str, Names] = {}
    for entry in _search(client, exploited="true") + _search(client, fromEpss=round(HIGH * 100), toEpss=100):
        try:
            cve, found = names(entry)
        except (KeyError, TypeError, AttributeError):
            continue  # the collector refuses the result if too few are left
        if cve:
            out[cve] = found
    return out


def some(client: httpx.Client, cves: list[str]) -> dict[str, Names]:
    """The same for single CVEs. One that ENISA does not have yet is left out, and asked for again next time."""
    out, unreadable = {}, 0
    for cve in cves:
        r = _get(client, "enisaid", id=cve)
        if r.status_code == 404:
            continue
        r.raise_for_status()
        try:
            got, found = names(r.json())
        except (KeyError, TypeError, AttributeError):
            unreadable += 1  # one odd entry must not hold up the others
            continue
        if got == cve:
            out[cve] = found
    if unreadable and not out:
        raise ValueError(f"ENISA's entries have another format than this tool knows ({unreadable} of {len(cves)})")
    return out
