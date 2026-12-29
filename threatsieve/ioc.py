"""Detect, refang, normalise and extract indicators (IP, CIDR, domain, URL, hash, CVE, ASN, email)."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

TYPES = ("ip", "cidr", "domain", "url", "md5", "sha1", "sha256", "cve", "asn", "email")
TYPE_LABELS = {
    "ip": "IP address",
    "cidr": "Network",
    "domain": "Domain",
    "url": "URL",
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha256": "SHA-256",
    "cve": "CVE",
    "asn": "ASN",
    "email": "Email",
}

_REFANG = [
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.IGNORECASE), "."),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[/\]"), "/"),
    (re.compile(r"\[@\]|\[at\]|\(at\)", re.IGNORECASE), "@"),
    # Only as a URL scheme: "fxpro.com" and "hxxp-test.com" are real names, not defanged ones.
    (re.compile(r"\bhxxp(?=s?://)", re.IGNORECASE), "http"),
    (re.compile(r"\bh\[tt\]p", re.IGNORECASE), "http"),
    (re.compile(r"\bfxp(?=s?://)", re.IGNORECASE), "ftp"),
]

_HEX = re.compile(r"^[0-9a-fA-F]+$")
_DOMAIN = re.compile(r"^(?=.{1,253}$)(?:(?!-)[a-z0-9_-]{1,63}(?<!-)\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_ASN = re.compile(r"^AS(\d{1,10})$", re.IGNORECASE)
_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,63})$")
# File extensions that look like TLDs in free text; skipped by the text extractor.
_FILE_EXT = {
    "exe",
    "dll",
    "zip",
    "rar",
    "doc",
    "docx",
    "xls",
    "xlsx",
    "pdf",
    "js",
    "ps1",
    "bat",
    "sh",
    "py",
    "txt",
    "log",
    "png",
    "jpg",
    "jpeg",
    "gif",
    "html",
    "htm",
    "php",
    "json",
    "xml",
    "csv",
    "bin",
    "dat",
    "tmp",
    "lnk",
    "vbs",
    "jar",
    "iso",
    "img",
    "msi",
    "md",
    "yaml",
    "yml",
    "conf",
    "cfg",
}


def refang(text: str) -> str:
    for rx, rep in _REFANG:
        text = rx.sub(rep, text)
    return text


def defang(value: str) -> str:
    return value.replace("http", "hxxp", 1).replace(".", "[.]")


def detect(raw: str) -> tuple[str, str] | None:
    """Return (type, normalised value) or None if not a recognised indicator."""
    v = refang(raw.strip().strip("<>\"'`,;"))
    if not v:
        return None
    if _CVE.match(v):
        return "cve", v.upper()
    m = _ASN.match(v)
    if m:
        return "asn", f"AS{int(m.group(1))}"
    if "://" in v:
        u = norm_url(v)
        return ("url", u) if u else None
    try:
        ip = ipaddress.ip_address(v)
        return "ip", str(ip)
    except ValueError:
        pass
    if "/" in v:
        try:
            net = ipaddress.ip_network(v, strict=False)
            if net.num_addresses == 1:
                return "ip", str(net.network_address)
            return "cidr", str(net)
        except ValueError:
            pass
    if _HEX.match(v):
        n = len(v)
        if n == 32:
            return "md5", v.lower()
        if n == 40:
            return "sha1", v.lower()
        if n == 64:
            return "sha256", v.lower()
    m = _EMAIL.match(v)
    if m:
        return "email", v.lower()
    d = norm_domain(v)
    if d:
        return "domain", d
    if "/" in v and "." in v.split("/")[0]:  # URL without scheme
        u = norm_url("http://" + v)
        return ("url", u) if u else None
    return None


def norm_domain(v: str) -> str | None:
    d = v.strip().rstrip(".").lower()
    d = d.removeprefix("*.")
    try:
        d = d.encode("idna").decode("ascii") if any(ord(c) > 127 for c in d) else d
    except UnicodeError:
        return None
    return d if _DOMAIN.match(d) else None


def norm_url(v: str) -> str | None:
    try:
        p = urlsplit(v.strip())
    except ValueError:
        return None
    if not p.scheme or not p.netloc:
        return None
    host = (p.hostname or "").rstrip(".").lower()
    if not host:
        return None
    if host.replace(".", "").isdigit():  # looks like an IPv4 address: must be a valid one
        try:
            ipaddress.IPv4Address(host)
        except ValueError:
            return None
    if ":" in host:  # IPv6: one spelling per address, and the brackets stay ("[2001:db8::1]:8080")
        try:
            host = f"[{ipaddress.IPv6Address(host)}]"
        except ValueError:
            return None
    try:
        port = p.port  # urlsplit validates the port lazily
    except ValueError:  # e.g. a "http://host:PORT/" placeholder in a report
        return None
    netloc = host if port is None else f"{host}:{port}"
    if p.username:
        netloc = f"{p.username}@{netloc}"
    return urlunsplit((p.scheme.lower(), netloc, p.path or "/", p.query, ""))


def url_host(url: str) -> str | None:
    try:
        return (urlsplit(url).hostname or "").rstrip(".").lower() or None
    except ValueError:
        return None


def web_link(url: str | None) -> str:
    """The address if it is a plain web link, else "". Feeds may send "javascript:"; escaping keeps it."""
    try:
        p = urlsplit((url or "").strip())
    except ValueError:
        return ""
    return p.geturl() if p.scheme in ("http", "https") and p.hostname else ""


def is_public_ip(v: str) -> bool:
    try:
        return ipaddress.ip_address(v).is_global
    except ValueError:
        return False


def is_public_net(v: str) -> bool:
    try:
        net = ipaddress.ip_network(v, strict=False)
    except ValueError:
        return False
    # Reject bogons/private/reserved blocks (FireHOL level1 includes them on purpose).
    return net.is_global and not net.is_multicast


def v4_range(type_: str, value: str) -> tuple[int | None, int | None]:
    """Integer start/end for IPv4 ips and networks (used for 'which networks contain this IP')."""
    try:
        if type_ == "ip":
            ip = ipaddress.ip_address(value)
            return (int(ip), int(ip)) if ip.version == 4 else (None, None)
        if type_ == "cidr":
            net = ipaddress.ip_network(value, strict=False)
            if net.version == 4:
                return int(net.network_address), int(net.broadcast_address)
    except ValueError:
        pass
    return None, None


# ---------- free-text extraction ----------
# Every repeat below is bounded, and a run too long to be a domain (253 characters) is skipped whole.
# Without that, one long unbroken run costs quadratic time and, as `re` holds the GIL, stops every thread.
_TOKEN = re.compile(
    r"(?:(?:https?|hxxps?|ftp|fxp)\[?:\]?//[^\s\"'<>()]+)"  # URLs (brackets allowed: defanged [.])
    r"|(?:[A-Za-z0-9._%+-]{254,}+)"  # no indicator is this long: consume it, detect() refuses it
    r"|(?:CVE-\d{4}-\d{4,})"  # CVEs
    r"|(?:\b[0-9a-fA-F]{64}\b|\b[0-9a-fA-F]{40}\b|\b[0-9a-fA-F]{32}\b)"  # hashes
    r"|(?:\b(?:\d{1,3}(?:\[?\.\]?|\(\.\)))\d{1,3}(?:\[?\.\]?|\(\.\))\d{1,3}(?:\[?\.\]?|\(\.\))\d{1,3}(?:/\d{1,2})?\b)"
    r"|(?:\b[0-9a-fA-F:]{2,39}:[0-9a-fA-F:]{1,39}(?:/\d{1,3})?)"  # IPv6 candidates
    r"|(?:(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}(?:@|\[at\]|\[@\])[A-Za-z0-9.-]{1,253}(?:\.|\[\.\])[A-Za-z]{2,63})"
    r"|(?:\bAS\d{1,10}\b)"
    r"|(?:\b(?:[A-Za-z0-9_-]{1,63}(?:\.|\[\.\]|\(\.\))){1,126}[A-Za-z]{2,63}\b)",
    re.IGNORECASE,
)


_TLDS: set[str] | None = None


def tlds() -> set[str]:
    """IANA root-zone TLDs: var/tlds.txt (refreshed weekly by the 'iana-tlds' feed) or the bundled copy."""
    global _TLDS
    if _TLDS is None:
        from . import config

        for f in (config.VAR / "tlds.txt", Path(__file__).parent / "data" / "tlds.txt"):
            try:
                words = {w.strip().lower() for w in f.read_text().splitlines() if w and not w.startswith("#")}
            except OSError:
                continue
            if len(words) > 500:
                _TLDS = words
                break
        else:
            _TLDS = set()
    return _TLDS


def reload_tlds() -> None:
    global _TLDS
    _TLDS = None


def real_tld(host: str) -> bool:
    """True if host ends in a delegated TLD (or the list is unavailable). IP hosts pass."""
    known = tlds()
    if not known or not host:
        return True
    last = host.rstrip(".").rsplit(".", 1)[-1].lower()
    return last.isdigit() or last in known or last.startswith("xn--") and last in known


def extract(text: str, limit: int = 2000) -> list[tuple[str, str]]:
    """All distinct indicators in a block of text, in order of appearance.
    Free text is noisy, so domains and URL hosts must end in a real (IANA) TLD."""
    seen, out = set(), []
    for m in _TOKEN.finditer(text):
        tok = m.group(0).rstrip(".,;:)]}")
        if m.group(0)[len(tok) :].startswith("]") and tok.count("[") > tok.count("]"):
            tok += "]"  # it closed an IPv6 address: http://[2001:db8::1]
        res = detect(tok)
        if not res:
            continue
        t, v = res
        if t == "domain" and (v.rsplit(".", 1)[-1] in _FILE_EXT or not real_tld(v)):
            continue
        if t == "url":
            h = url_host(v)
            if h and ":" not in h and not real_tld(h):
                continue
        if t == "ip" and ":" in v and v.count(":") < 2:
            continue
        if res not in seen:
            seen.add(res)
            out.append(res)
            if len(out) >= limit:
                break
    return out
