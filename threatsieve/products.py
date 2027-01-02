""" "What I run": the user's vendors and products, matched against exploited CVEs and CVEs with a high EPSS score.

Everything here happens on this computer. CISA KEV brings a vendor and product for each entry, ENISA and NVD more
exact ones with versions (euvd.py, nvd.py), and they are compared with the user's list locally: no service is asked
about a product.

Names differ between sources, so a match is "exact" or "possible"; the user can settle a possible one. If the user
states a version, it is compared with the affected ones (versions.py). Only a clear "not affected" ends an alert, and
only after NVD was asked too, because ENISA's ranges can miss a branch: a wrong "not affected" would be worse than one
alert too many.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from difflib import SequenceMatcher
from functools import lru_cache
from typing import NamedTuple

from . import db, epss, versions
from .euvd import same_vendor, vendor_words

LOOK_BACK = 14 * 86400  # a product that is added today also gets the news of the last two weeks
_VERSION = re.compile(r"v?\d.*|versions?|prior|before")
_LISTED = {  # what counts as news, and since when it has been so
    "kev": "SELECT cve, CAST(strftime('%s', date_added) AS INTEGER) FROM kev",
    "epss": f"SELECT cve, 0 FROM epss WHERE chance >= {epss.HIGH}",  # noqa: S608 - a constant
}


_NAMES = "SELECT vendor, product, '' AS source FROM kev UNION ALL SELECT vendor, product, source FROM cve_product"


# ---------- comparing names ----------
@lru_cache(maxsize=50_000)
def _product(vendor: str, name: str) -> tuple[str, ...]:
    """The words of a product name without its vendor: "Cisco IOS XE Software" -> ios, xe."""
    words = tuple(
        w for w in re.findall(r"[^\W_]+", name.casefold()) if w not in ("firmware", "software", "the", "version")
    )
    for prefix in (tuple(re.findall(r"[^\W_]+", vendor.casefold())), vendor_words(vendor)):
        if prefix and words[: len(prefix)] == prefix:
            words = words[len(prefix) :]
            break
    return () if words == ("kernel",) and vendor_words(vendor) == ("linux",) else words  # "Linux" is the kernel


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


class Name(NamedTuple):
    """One of the names a CVE goes by, with the affected versions its source states."""

    vendor: str
    product: str
    source: str = "kev"
    versions: str = "[]"  # JSON, read only when the name matches


def _begins(name: str, vendor: str) -> bool:
    own = vendor_words(vendor)
    return bool(own) and vendor_words(name)[: len(own)] == own


def _label(vendor: str, product: str) -> str:
    return product if not vendor or _begins(product, vendor) else f"{vendor} {product}"


def _level(vendor: str, product: str, n: Name) -> str | None:
    if same_vendor(vendor, n.vendor):
        return _compare(vendor, product, n.product) if product else "exact"
    if not n.vendor:  # not known: only a product name that says it, or the very same product name, will do
        if _begins(n.product, vendor):
            return _compare(vendor, product, n.product) if product else "exact"
        return "possible" if product and _product(vendor, product) == _product(vendor, n.product) != () else None
    # Brands that changed hands: VMware vCenter is also "Broadcom" "VMware vCenter", and NetScaler ADC "Citrix".
    brand = vendor if _begins(n.product, vendor) else n.vendor if _begins(product, n.vendor) else ""
    same = brand and product and _compare(brand, product, n.product) == "exact"
    return "exact" if same and _product(brand, product) else None


def _too_wide(vendor: str, product: str, n: Name, names: list[Name]) -> bool:
    """CISA says "Windows", the user runs "Windows 10 Version 22H2", and the other sources list the affected Windows
    versions by name without this one."""
    mine, wide = _product(vendor, product), _product(vendor, n.product)
    return len(wide) < len(mine) and any(
        len(other) > len(wide) and other[: len(wide)] == wide
        for other in (_product(vendor, x.product) for x in names if same_vendor(vendor, x.vendor))
    )


def match(vendor: str, product: str, names: list[Name], answers: dict[str, bool] | None = None):
    """("exact" or "possible", the name that matched, all names that matched as well), or None.

    product "" = everything by this vendor. answers = what the user said about similar names: {name: the same?}.
    """
    hits: dict[str, list[Name]] = {"exact": [], "possible": []}
    for n in names:
        level = _level(vendor, product, n)
        if level == "possible":
            same = (answers or {}).get(_label(n.vendor, n.product).casefold())
            if same is not None:
                level = "exact" if same else None
            elif _too_wide(vendor, product, n, names):
                level = None
        if level:
            hits[level].append(n)
    if product and hits["exact"]:  # the same product under another spelling of the vendor: WhatsApp by "whatsapp"
        known = [n for found in hits.values() for n in found]
        hits["exact"] += [n for n in names if n not in known and _product("", product) == _product("", n.product)]
    for level, found in hits.items():
        if found:
            return level, _label(found[0].vendor, found[0].product), found
    return None


def affected(version: str, names: list[Name]) -> bool | None:
    """Is this version affected? Of several versions, any. Each source is asked by itself, because one of them can
    miss a branch: a yes counts, a no only if the other source does not speak against it."""
    enisa, nvd = (
        [(n.product, t) for n in names if n.source == source for t in json.loads(n.versions)]
        for source in ("enisa", "nvd")
    )
    answers = []
    for v in filter(None, map(str.strip, version.split(","))):
        said = versions.affected(v, enisa, nvd), versions.affected(v, nvd, enisa)
        answers.append(True if True in said else False if False in said else None)
    return True if True in answers else False if answers and None not in answers else None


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
    theirs, asked = defaultdict(list), set()
    for cve, *name in con.execute(
        f"SELECT cve, vendor, product, source, versions FROM cve_product {some} ORDER BY cve, source",  # noqa: S608 - bound
        args,
    ):
        if name[1]:
            theirs[cve].append(Name(*name))
        if name[2] == "nvd":  # also if it had no answer
            asked.add(cve)
    chance = dict(
        con.execute(
            f"SELECT cve, chance FROM epss WHERE cve IN (SELECT cve FROM cve_news {some})",  # noqa: S608 - bound
            args,
        ).fetchall()
    )
    out = []
    for r in con.execute(f"SELECT * FROM kev {some}", args):  # noqa: S608 - bound
        kev = Name(r["vendor"] or "", r["product"] or "")
        # CISA knows the vendor where ENISA does not. The others know the products where CISA says "Multiple Products".
        names = [n if n.vendor else n._replace(vendor=kev.vendor) for n in theirs.pop(r["cve"], [])]
        if not names or not re.search(r"\bmultiple\b", kev.product, re.IGNORECASE):
            names.insert(0, kev)
        out.append(
            {**dict(r), "why": "kev", "chance": chance.get(r["cve"]), "names": names, "asked": r["cve"] in asked}
        )
    for cve, names in theirs.items():
        if (chance.get(cve) or 0) >= epss.HIGH:
            out.append({"cve": cve, "why": "epss", "chance": chance[cve], "names": names, "asked": cve in asked})
    return out


# ---------- the user's list ----------
def add(con, vendor: str, product: str, version: str = "") -> tuple[int, bool]:
    """(id, is it new on the list)"""
    vendor, product = " ".join(vendor.split())[:200], " ".join(product.split())[:300]
    if not vendor_words(vendor):
        raise ValueError("Enter a vendor, for example Microsoft.")
    version = check_version(version)
    for why in _LISTED:  # lists from before this feature existed
        remember(con, why)
    new = con.execute(
        "INSERT OR IGNORE INTO my_product(vendor, product, added) VALUES(?,?,?)", (vendor, product, db.now())
    ).rowcount
    row = con.execute("SELECT id FROM my_product WHERE vendor=? AND product=?", (vendor, product)).fetchone()
    if version:
        set_version(con, row[0], version)
    return row[0], bool(new)


def check_version(text: str) -> str:
    """Tidy a version, or several with commas. ValueError if it can't be compared with anything."""
    parts = [" ".join(p.split()) for p in text[:200].split(",") if p.strip()]
    for p in parts:
        if not versions.parse(p):
            raise ValueError(
                f"{p[:40]} is not a version number. Enter it as the product shows it, for example 10.2.7-h3."
            )
    return ", ".join(parts)


def set_version(con, product_id: int, version: str) -> None:
    con.execute("UPDATE my_product SET version=? WHERE id=? AND product<>''", (check_version(version), product_id))


def remove(con, product_id: int) -> None:
    con.execute("DELETE FROM my_product WHERE id=?", (product_id,))


def answer(con, product_id: int, name: str, same: bool | None) -> None:
    """The user says whether a similar name is their product. None takes the answer back."""
    con.execute("DELETE FROM my_product_name WHERE product_id=? AND name=?", (product_id, name))
    if same is not None:
        con.execute(
            "INSERT INTO my_product_name(product_id, name, same) SELECT id, ?, ? FROM my_product WHERE id=?",
            (name[:500], int(same), product_id),
        )


def checked(con, cves: list[str]) -> None:
    con.executemany("UPDATE cve_news SET seen=1 WHERE cve=?", [(c,) for c in cves])


def label(product: dict) -> str:
    return f"{product['vendor']} {product['product']} {product['version']}".replace("  ", " ").strip()


def matches(con, cves: list[str] | None = None) -> list[dict]:
    """The user's products, each with its CVEs: news first, then affected versions, then exact before possible names,
    then exploited before likely."""
    mine = [dict(r) for r in con.execute("SELECT * FROM my_product ORDER BY vendor, product")]
    if not mine:
        return []
    for m in mine:
        rows = con.execute("SELECT name, same FROM my_product_name WHERE product_id=? ORDER BY name", (m["id"],))
        m["answers"] = {r[0]: bool(r[1]) for r in rows}
    unseen = {(r[0], r[1]): r[2] for r in con.execute("SELECT cve, why, ts FROM cve_news WHERE seen=0")}
    known = _known(con, cves)
    for m in mine:
        m["cves"] = []
        answers = {name.casefold(): same for name, same in m["answers"].items()}
        for c in known:
            if hit := match(m["vendor"], m["product"], c["names"], answers):
                level, listed, names = hit
                hurt = affected(m["version"], names)
                if hurt is False and not c["asked"]:
                    hurt = None
                new = unseen.get((c["cve"], c["why"]), 0) >= m["added"] - LOOK_BACK and hurt is not False
                m["cves"].append({**c, "names": names, "level": level, "listed": listed, "affected": hurt, "new": new})
        m["cves"].sort(key=lambda c: (c.get("date_added") or "", c["chance"] or 0, c["cve"]), reverse=True)
        m["cves"].sort(
            key=lambda c: (
                not c["new"],
                {True: 0, None: 1, False: 2}[c["affected"]],
                c["level"] != "exact",
                c["why"] != "kev",
            )
        )
    return mine


def stated(names: list[Name], version: str = "", limit: int = 3) -> str:
    """The affected versions in words, for the page. ENISA's if it has any, otherwise NVD's."""
    for source in ("enisa", "nvd"):
        texts = dict.fromkeys(versions.show(t) for n in names if n.source == source for t in json.loads(n.versions))
        texts.pop("", None)
        if texts:
            break
    more = len(texts) - limit
    return ", ".join(versions.nearest_first(version, list(texts))[:limit]) + (f" and {more} more" if more > 0 else "")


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
                    one = out.setdefault(c["cve"], {**c, "products": [], "version": m["version"]})
                    one["products"].append(label(m))
                    one["affected"] = one["affected"] or c["affected"]
    return sorted(out.values(), key=lambda c: (not c["affected"], c["why"] != "kev", c["level"] != "exact", c["cve"]))


def running(con, cves: list[str]) -> dict[str, dict]:
    """{cve: {"level", "affected", "products"}} for those of these CVEs that match the user's list."""
    out: dict[str, dict] = {}
    for m in matches(con, cves):
        for c in m["cves"]:
            hit = out.setdefault(c["cve"], {"level": c["level"], "affected": c["affected"], "products": []})
            hit["products"].append(label(m))
            if c["level"] == "exact":
                hit["level"] = "exact"
            if hit["affected"] is not True and c["affected"] is not False:
                hit["affected"] = c["affected"]
    return out


def vendors(con) -> list[str]:
    """Vendor names in use, for the suggestions; of several spellings, CISA's, then ENISA's (NVD's are lower case)."""
    best: dict[str, str] = {}
    for name, _ in con.execute(f"SELECT DISTINCT vendor, source FROM ({_NAMES}) ORDER BY source='nvd', source"):  # noqa: S608 - a constant
        if name and name.casefold() != "n/a":
            best.setdefault("".join(vendor_words(name)), name)
    return sorted(best.values(), key=str.casefold)


def products_of(con, vendor: str) -> list[str]:
    """Product names in use for this vendor, without the vendor's own name, for the suggestions."""
    best: dict[tuple, str] = {}
    if not vendor_words(vendor):
        return []
    for v, p in con.execute(f"SELECT vendor, product FROM ({_NAMES}) ORDER BY source='nvd', source"):  # noqa: S608 - a constant
        if p and v and same_vendor(vendor, v) and not re.search(r"\bmultiple\b", p, re.IGNORECASE):
            short = p[len(v) :].strip() if p.casefold().startswith(f"{v} ".casefold()) else p
            best.setdefault(_product(v, p), short)
    return sorted(best.values(), key=str.casefold)


def closest(names: list[str], name: str, n: int = 8) -> list[str]:
    """The names that look most like this one, to hint at a typing error."""
    like = {x: SequenceMatcher(None, x.casefold(), name.casefold()).ratio() for x in names}
    return sorted(names, key=lambda x: -like[x])[:n]


def unnamed(con) -> dict[str, int]:
    """High-EPSS CVEs that CISA does not list: all, those without a product name, those NVD was not asked about yet."""
    r = con.execute(
        """SELECT count(*), sum(names IS NULL), sum(names IS NULL AND NOT asked) FROM (
             SELECT (SELECT 1 FROM cve_product p WHERE p.cve=n.cve AND product<>'' LIMIT 1) names,
                    EXISTS (SELECT 1 FROM cve_product p WHERE p.cve=n.cve AND source='nvd') asked
             FROM cve_news n WHERE why='epss' AND cve NOT IN (SELECT cve FROM kev))"""
    ).fetchone()
    return {"all": r[0], "nameless": r[1] or 0, "waiting": r[2] or 0}
