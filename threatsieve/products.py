""" "What I run": the user's vendors and products, matched against exploited CVEs and CVEs with a high EPSS score.

Everything here happens on this computer. CISA KEV brings a vendor and product for each entry, ENISA more exact
ones (euvd.py), and they are compared with the user's list locally: no service is asked about a product.

Names differ between sources, so a match is "exact" or "possible". Affected versions are not compared: version
rules differ per vendor, and a wrong "not affected" would be worse than one CVE too many.
"""

from __future__ import annotations

import re
from collections import defaultdict
from difflib import SequenceMatcher
from functools import lru_cache

from . import db, epss
from .euvd import same_vendor, vendor_words

LOOK_BACK = 14 * 86400  # a product that is added today also gets the news of the last two weeks
_VERSION = re.compile(r"v?\d.*|versions?|prior|before")
_LISTED = {  # what counts as news, and since when it has been so
    "kev": "SELECT cve, CAST(strftime('%s', date_added) AS INTEGER) FROM kev",
    "epss": f"SELECT cve, 0 FROM epss WHERE chance >= {epss.HIGH}",  # noqa: S608 - a constant
}


# ---------- comparing names ----------
@lru_cache(maxsize=50_000)
def _product(vendor: str, name: str) -> tuple[str, ...]:
    """The words of a product name without its vendor: "Cisco IOS XE Software" -> ios, xe."""
    words = tuple(w for w in re.findall(r"[^\W_]+", name.casefold()) if w not in ("software", "the"))
    for prefix in (tuple(re.findall(r"[^\W_]+", vendor.casefold())), vendor_words(vendor)):
        if prefix and words[: len(prefix)] == prefix:
            return words[len(prefix) :]
    return words


@lru_cache(maxsize=50_000)
def _parts(name: str) -> tuple[str, ...]:
    """ "IOS, IOS XR, and IOS XE" names three products. The whole name comes first."""
    return (name, *(p for p in re.split(r"[,;/()&]|\band\b|\bor\b", name) if re.search(r"\w", p)))


def _compare(vendor: str, product: str, name: str) -> str | None:
    if re.search(r"\bmultiple\b", name, re.IGNORECASE):
        return "possible"
    mine, level = _product(vendor, product), None
    for i, part in enumerate(_parts(name)):
        theirs = _product(vendor, part)
        if i and not theirs:
            continue  # "Adaptive Security Appliance (ASA) Software": the last part names nothing
        rest = theirs[len(mine) :]
        if theirs[: len(mine)] == mine and (not rest or _VERSION.fullmatch(rest[0])):
            return "exact"  # the same name, or one with a version: "Windows 10 Version 1809"
        if "".join(theirs) == "".join(mine):
            return "exact"  # "Forti OS"
        # One name is a longer form of the other: "Pulse Connect Secure", or plain "Windows" for "Windows Server".
        if set(mine) <= set(theirs) or mine[: len(theirs)] == theirs:
            level = "possible"
    return level


def match(vendor: str, product: str, names: list[tuple[str, str]]) -> tuple[str, str] | None:
    """("exact" or "possible", the name that matched), or None. product "" = everything by this vendor."""
    best = None
    for v, p in names:
        label = p if not v or vendor_words(p)[: len(vendor_words(v))] == vendor_words(v) else f"{v} {p}"
        if not v:  # vendor not known: only a product name that says it, or the very same product name, will do
            if vendor_words(p)[: len(vendor_words(vendor))] == vendor_words(vendor):
                level = _compare(vendor, product, p) if product else "exact"
            else:
                level = "possible" if product and _product(vendor, product) == _product(vendor, p) != () else None
        elif same_vendor(vendor, v):
            level = _compare(vendor, product, p) if product else "exact"
        else:
            level = None
        if level == "exact":
            return level, label
        if level and not best:
            best = level, label
    return best


# ---------- what is known about the CVEs ----------
def remember(con, why: str, news: bool = True) -> None:
    """Call after a list was replaced: note which CVEs are on it for the first time. The first list ever is taken as
    it is; news=False notes the CVEs without making them news."""
    if not con.execute(f"SELECT 1 FROM {why} LIMIT 1").fetchone():  # noqa: S608 - a key of _LISTED
        return  # not downloaded yet
    first = db.get_meta(con, f"news:{why}") is None
    t = db.now()
    con.executemany(
        "INSERT OR IGNORE INTO cve_news(cve, why, ts) VALUES(?,?,?)",
        [(r[0], why, (r[1] or 0) if first else t if news else 0) for r in con.execute(_LISTED[why]).fetchall()],
    )
    if first:
        db.set_meta(con, f"news:{why}", t)


def _known(con, cves: list[str] | None = None) -> list[dict]:
    """CVEs that are exploited or have a high EPSS score, with every name they go by (all, or only some CVEs)."""
    some, args = "", []
    if cves is not None:
        some, args = f"WHERE cve IN ({','.join('?' * len(cves))})", cves
    theirs = defaultdict(list)
    for cve, v, p in con.execute(f"SELECT cve, vendor, product FROM cve_product {some}", args):  # noqa: S608 - bound
        if p:
            theirs[cve].append((v, p))
    chance = dict(
        con.execute(
            f"SELECT cve, chance FROM epss WHERE cve IN (SELECT cve FROM cve_news {some})",  # noqa: S608 - bound
            args,
        ).fetchall()
    )
    out = []
    for r in con.execute(f"SELECT * FROM kev {some}", args):  # noqa: S608 - bound
        kev = (r["vendor"] or "", r["product"] or "")
        # CISA knows the vendor where ENISA does not. ENISA knows the products where CISA says "Multiple Products".
        names = [(v or kev[0], p) for v, p in theirs.pop(r["cve"], [])]
        if not names or not re.search(r"\bmultiple\b", kev[1], re.IGNORECASE):
            names.insert(0, kev)
        out.append({**dict(r), "why": "kev", "chance": chance.get(r["cve"]), "names": names})
    for cve, names in theirs.items():
        if (chance.get(cve) or 0) >= epss.HIGH:
            out.append({"cve": cve, "why": "epss", "chance": chance[cve], "names": names})
    return out


# ---------- the user's list ----------
def add(con, vendor: str, product: str) -> tuple[int, bool]:
    """(id, is it new on the list)"""
    vendor, product = " ".join(vendor.split())[:200], " ".join(product.split())[:300]
    if not vendor_words(vendor):
        raise ValueError("Enter a vendor, for example Microsoft.")
    for why in _LISTED:  # lists from before this feature existed
        remember(con, why)
    new = con.execute(
        "INSERT OR IGNORE INTO my_product(vendor, product, added) VALUES(?,?,?)", (vendor, product, db.now())
    ).rowcount
    row = con.execute("SELECT id FROM my_product WHERE vendor=? AND product=?", (vendor, product)).fetchone()
    return row[0], bool(new)


def remove(con, product_id: int) -> None:
    con.execute("DELETE FROM my_product WHERE id=?", (product_id,))


def checked(con, cves: list[str]) -> None:
    con.executemany("UPDATE cve_news SET seen=1 WHERE cve=?", [(c,) for c in cves])


def label(product: dict) -> str:
    return f"{product['vendor']} {product['product']}".strip()


def matches(con, cves: list[str] | None = None) -> list[dict]:
    """The user's products, each with its CVEs: news first, then exact before possible, then exploited before likely."""
    mine = [dict(r) for r in con.execute("SELECT * FROM my_product ORDER BY vendor, product")]
    if not mine:
        return []
    unseen = {(r[0], r[1]): r[2] for r in con.execute("SELECT cve, why, ts FROM cve_news WHERE seen=0")}
    known = _known(con, cves)
    for m in mine:
        m["cves"] = []
        for c in known:
            if hit := match(m["vendor"], m["product"], c["names"]):
                new = unseen.get((c["cve"], c["why"]), 0) >= m["added"] - LOOK_BACK
                m["cves"].append({**c, "level": hit[0], "listed": hit[1], "new": new})
        m["cves"].sort(key=lambda c: (c.get("date_added") or "", c["chance"] or 0, c["cve"]), reverse=True)
        m["cves"].sort(key=lambda c: (not c["new"], c["level"] != "exact", c["why"] != "kev"))
    return mine


def news(con) -> list[dict]:
    """New CVEs for what the user runs, each once, with the products it matches."""
    oldest = con.execute("SELECT min(added) FROM my_product").fetchone()[0]
    if oldest is None:
        return []
    recent = [
        r[0] for r in con.execute("SELECT DISTINCT cve FROM cve_news WHERE seen=0 AND ts>=?", (oldest - LOOK_BACK,))
    ]
    out: dict[str, dict] = {}
    for start in range(0, len(recent), 500):
        for m in matches(con, recent[start : start + 500]):
            for c in m["cves"]:
                if c["new"]:
                    out.setdefault(c["cve"], {**c, "products": []})["products"].append(label(m))
    return sorted(out.values(), key=lambda c: (c["why"] != "kev", c["level"] != "exact", c["cve"]))


def running(con, cves: list[str]) -> dict[str, dict]:
    """{cve: {"level", "products"}} for those of these CVEs that match the user's list."""
    out: dict[str, dict] = {}
    for m in matches(con, cves):
        for c in m["cves"]:
            hit = out.setdefault(c["cve"], {"level": c["level"], "products": []})
            hit["products"].append(label(m))
            if c["level"] == "exact":
                hit["level"] = "exact"
    return out


def vendors(con) -> list[str]:
    """Vendor names in use, for the suggestions; of several spellings, CISA's."""
    best: dict[str, str] = {}
    for (name,) in con.execute("SELECT DISTINCT vendor FROM kev UNION ALL SELECT DISTINCT vendor FROM cve_product"):
        if name and name.casefold() != "n/a":
            best.setdefault("".join(vendor_words(name)), name)
    return sorted(best.values(), key=str.casefold)


def products_of(con, vendor: str) -> list[str]:
    """Product names in use for this vendor, without the vendor's own name, for the suggestions."""
    best: dict[tuple, str] = {}
    if not vendor_words(vendor):
        return []
    for v, p in con.execute("SELECT vendor, product FROM kev UNION ALL SELECT vendor, product FROM cve_product"):
        if p and v and same_vendor(vendor, v) and not re.search(r"\bmultiple\b", p, re.IGNORECASE):
            short = p[len(v) :].strip() if p.casefold().startswith(f"{v} ".casefold()) else p
            best.setdefault(_product(v, p), short)
    return sorted(best.values(), key=str.casefold)


def closest(names: list[str], name: str, n: int = 8) -> list[str]:
    """The names that look most like this one, to hint at a typing error."""
    like = {x: SequenceMatcher(None, x.casefold(), name.casefold()).ratio() for x in names}
    return sorted(names, key=lambda x: -like[x])[:n]


def unnamed(con) -> tuple[int, int]:
    """Of the high-EPSS CVEs that CISA does not list: how many have no product name, and how many there are."""
    r = con.execute(
        "SELECT count(DISTINCT CASE WHEN product='' THEN cve END), count(DISTINCT cve) FROM cve_product "
        "WHERE cve IN (SELECT cve FROM cve_news WHERE why='epss') AND cve NOT IN (SELECT cve FROM kev)"
    ).fetchone()
    return r[0], r[1]
