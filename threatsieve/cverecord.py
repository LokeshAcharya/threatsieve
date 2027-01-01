"""What a CVE page shows of a CVE record: description, severity, affected products, CISA's assessment, links.

CIRCL's Vulnerability-Lookup serves the official CVE records (format 5, https://github.com/CVEProject/cve-schema).
The publisher of a CVE (the "CNA": a vendor or a coordinator) writes the main part and often leaves something
out; CISA adds a severity score, an assessment and sometimes the products. Checked against real answers on
2027-01-01.
"""

from __future__ import annotations

import re

CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")
MAX_TEXT = 6000
MAX_PRODUCTS = 100  # one Siemens part of a record lists 226
MAX_VERSIONS = 200  # Cisco lists each version: 186 for CVE-2023-20198
MAX_LINKS = 8
_UNSTATED = {"", "n/a", "unspecified", "unknown", "-"}
_START = {"0", "*", "0.0", "0.0.0", *_UNSTATED}  # a range from the first version on
_CVSS = ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0")  # newest first
_USEFUL = ("patch", "vendor-advisory", "mitigation", "third-party-advisory")  # link kinds, best first
LINK_KIND = {
    "patch": "fix",
    "vendor-advisory": "vendor advisory",
    "mitigation": "workaround",
    "third-party-advisory": "advisory",
    "exploit": "exploit",
}


# The record comes from outside, so a part with an unexpected type counts as missing.
def _dict(x) -> dict:
    return x if isinstance(x, dict) else {}


def _dicts(x) -> list[dict]:
    return [i for i in x if isinstance(i, dict)] if isinstance(x, list) else []


def _text(x) -> str:
    return str(x).strip() if isinstance(x, (str, int, float)) and not isinstance(x, bool) else ""


def _english(entries) -> str:
    texts = [(_text(e.get("lang")).lower(), _text(e.get("value"))) for e in _dicts(entries)]
    return next((v for lang, v in texts if v and lang.startswith("en")), next((v for _, v in texts if v), ""))


def _who(container: dict) -> str:
    return _text(_dict(container.get("providerMetadata")).get("shortName"))


def label(score: float) -> str:
    """CVSS 3 and 4 name the same five steps."""
    return (
        "Critical" if score >= 9 else "High" if score >= 7 else "Medium" if score >= 4 else "Low" if score else "None"
    )


def _score(container: dict, by: str) -> dict | None:
    """The newest CVSS version in this part of the record; the highest score if it has several (one per scenario)."""
    for name in _CVSS:
        found = []
        for m in _dicts(container.get("metrics")):
            c = _dict(m.get(name))
            score = c.get("baseScore")
            if isinstance(score, (int, float)) and not isinstance(score, bool) and 0 <= score <= 10:
                found.append((float(score), _text(c.get("vectorString"))[:200]))
        if found:
            score, vector = max(found)
            version = name[5:].replace("_", ".")
            named = "" if version == "2.0" else label(score)  # version 2 has no names of its own
            return {"score": score, "label": named, "version": version, "vector": vector, "by": by}
    return None


def _range(v: dict) -> str:
    """One version entry in the words CVE descriptions use: "10.2.0 before 10.2.9-h1", "through 23.9.7"."""
    start, below, last = _text(v.get("version")), _text(v.get("lessThan")), _text(v.get("lessThanOrEqual"))
    first = start.lower() in _START
    end = below or last
    if end == "*" or ("*" in below and not below[0].isdigit()):  # open end; Log4j writes "log4j-core*"
        text = "all versions" if first else f"{start} and later"
    elif below:
        text = f"before {below}" if first else f"{start} before {below}"
    elif last and last != start:
        text = f"through {last}" if first else f"{start} through {last}"
    elif start == "*":
        text = "all versions"
    else:
        text = "" if start.lower() in _UNSTATED else start
    changes = [
        ("fixed in " if c.get("status") == "unaffected" else "affected again from ") + _text(c.get("at"))
        for c in _dicts(v.get("changes"))
        if _text(c.get("at")) not in ("", below) and c.get("status") in ("affected", "unaffected")
    ]
    return f"{text} ({'; '.join(changes)})" if text and changes else text


def _products(entries) -> list[dict]:
    """[{vendor, product, versions, except}]. With "except", every version is affected but those."""
    out: dict[tuple, dict] = {}
    for a in _dicts(entries):
        vendor, product = _text(a.get("vendor")), _text(a.get("product")) or _text(a.get("packageName"))
        if product.lower() in _UNSTATED:
            continue
        versions = _dicts(a.get("versions"))
        by_default = a.get("defaultStatus") == "affected"
        if not by_default and not any(v.get("status") == "affected" for v in versions):
            continue  # listed to say that it is not affected
        row = out.setdefault(
            (vendor, product),
            {
                "vendor": "" if vendor.lower() in _UNSTATED else vendor[:200],
                "product": product[:300],
                "versions": [],
                "except": [],
                "commits": 0,
            },
        )
        for v in versions:
            if v.get("versionType") == "git":
                row["commits"] += v.get("status") == "affected"
            elif v.get("status") == ("unaffected" if by_default else "affected") and (text := _range(v)):
                row["except" if by_default else "versions"].append(text[:500])
        if by_default and not row["except"] and not row["commits"]:
            row["versions"] = ["all versions"]
    for row in out.values():
        for k in ("versions", "except"):
            row[k] = list(dict.fromkeys(row[k]))[:MAX_VERSIONS]
    return list(out.values())


def _ssvc(container: dict) -> dict | None:
    """CISA's assessment (SSVC): is it exploited, can an attack be automated, how much does it give the attacker."""
    for m in _dicts(container.get("metrics")):
        other = _dict(m.get("other"))
        content = _dict(other.get("content"))
        if other.get("type") == "ssvc":
            o = {k: _text(v).lower() for x in _dicts(content.get("options")) for k, v in x.items()}
            if o.get("Exploitation"):
                return {
                    "exploitation": o["Exploitation"],
                    "automatable": o.get("Automatable", ""),
                    "impact": o.get("Technical Impact", ""),
                    "date": _text(content.get("timestamp"))[:10],
                }
    return None


def _weaknesses(*containers: dict) -> list[str]:
    out = {}
    for c in containers:
        for p in _dicts(c.get("problemTypes")):
            for d in _dicts(p.get("descriptions")):
                cwe = _text(d.get("cweId"))
                if re.fullmatch(r"CWE-\d+", cwe):
                    name = _text(d.get("description")).removeprefix(cwe).strip(" :-")
                    out.setdefault(cwe, f"{cwe} {name}".strip()[:200])
    return list(out.values())[:6]


def _links(*containers: dict) -> list[dict]:
    """The first link of the record (mostly the publisher's own page), then fixes and advisories, then the rest."""
    found: dict[str, list[str]] = {}
    for c in containers:
        for r in _dicts(c.get("references")):
            url, tags = _text(r.get("url")), r.get("tags")
            if (
                re.match(r"https?://", url)
                and len(url) <= 500
                and "/known-exploited-vulnerabilities-catalog" not in url
            ):
                found.setdefault(url, []).extend(t for t in (tags if isinstance(tags, list) else []) if t in LINK_KIND)
    first = next(iter(found), "")
    ranked = sorted(
        found, key=lambda u: -1 if u == first else min([_USEFUL.index(t) for t in found[u] if t in _USEFUL], default=9)
    )
    return [{"url": u, "kind": ", ".join(LINK_KIND[t] for t in dict.fromkeys(found[u]))} for u in ranked[:MAX_LINKS]]


def summary(record: dict, cve: str) -> dict:
    """The parts of the record the page needs. {} if CIRCL has no record; ValueError if the answer is something else."""
    if record == {}:
        return {}
    record = _dict(record)
    meta, parts = _dict(record.get("cveMetadata")), _dict(record.get("containers"))
    cna = _dict(parts.get("cna"))
    if meta.get("cveId") != cve or not cna:
        raise ValueError("the answer is not the CVE record that was asked for")
    extra = _dicts(parts.get("adp"))
    cisa = next((c for c in extra if _who(c) == "CISA-ADP"), {})
    publisher = (_text(meta.get("assignerShortName")) or _who(cna)).replace("_", " ")
    products, products_by = _products(cna.get("affected")), publisher
    if not products:
        products, products_by = _products(cisa.get("affected")), "CISA"
    suppliers = {
        _who(c).removesuffix("-SADP"): n
        for c in extra
        if _who(c) not in ("", "CVE", "CISA-ADP") and (n := len(_products(c.get("affected"))))
    }
    rejected = meta.get("state") == "REJECTED"
    withdrawn = (_english(cna.get("rejectedReasons")) or "No reason given.") if rejected else ""
    return {
        "withdrawn": withdrawn[:MAX_TEXT],
        "title": _text(cna.get("title"))[:300],
        "description": _english(cna.get("descriptions"))[:MAX_TEXT],
        "publisher": publisher[:100],
        "published": _text(meta.get("datePublished"))[:10],
        "updated": _text(meta.get("dateUpdated"))[:10],
        "scores": [s for s in (_score(cna, publisher), _score(cisa, "CISA")) if s],
        "products": products[:MAX_PRODUCTS],
        "products_total": len(products),
        "products_by": products_by,
        "suppliers": suppliers,
        "assessment": _ssvc(cisa),
        "weaknesses": _weaknesses(cna, cisa),
        "links": _links(cna, cisa),
    }
