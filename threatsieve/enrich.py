"""On-demand lookups ("enrichers") with caching and quota tracking.

Endpoints were probed on 2026-12-21. Each provider returns a
normalised "card" for the GUI, and optionally a score contribution stored as a virtual sighting
(feed "enrich:<provider>") so lookups feed into the verdict.
"""

from __future__ import annotations

import base64
import json
import logging
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

import httpx

from . import USER_AGENT, USER_AGENT_CONTACT, config, cverecord, db, ioc, scoring, store
from .feeds import FEEDS_BY_ID

log = logging.getLogger("threatsieve.enrich")
HOUR = 3600


@dataclass
class Provider:
    id: str
    label: str
    types: tuple
    key: str  # "required" | "optional" | "none"
    limit: int  # requests per period (conservative; from provider docs)
    period: str  # day | week | month
    ttl: int  # cache seconds
    homepage: str
    limit_nokey: int | None = None  # lower limit when used without a key
    period_nokey: str | None = None  # its period, if different
    per_minute: int | None = None  # burst limit (VirusTotal public API: 4/min)


PROVIDERS = [
    Provider(
        "internetdb", "Shodan InternetDB", ("ip",), "none", 20000, "day", 24 * HOUR, "https://internetdb.shodan.io/"
    ),
    Provider("abuseipdb", "AbuseIPDB", ("ip",), "required", 1000, "day", 12 * HOUR, "https://www.abuseipdb.com/"),
    Provider(
        "greynoise",
        "GreyNoise",
        ("ip",),
        "optional",
        50,
        "week",
        24 * HOUR,
        "https://viz.greynoise.io/",
        limit_nokey=10,
        period_nokey="day",
    ),
    Provider("crowdsec", "CrowdSec CTI", ("ip",), "required", 120, "month", 24 * HOUR, "https://app.crowdsec.net/cti"),
    Provider(
        "otx",
        "AlienVault OTX",
        ("ip", "domain", "url", "md5", "sha1", "sha256", "cve"),
        "optional",
        5000,
        "day",
        12 * HOUR,
        "https://otx.alienvault.com/",
    ),
    Provider(
        "virustotal",
        "VirusTotal",
        ("ip", "domain", "url", "md5", "sha1", "sha256"),
        "required",
        500,
        "day",
        24 * HOUR,
        "https://www.virustotal.com/",
        per_minute=4,
    ),
    Provider(
        "urlscan", "urlscan.io", ("ip", "domain", "url"), "optional", 1000, "day", 12 * HOUR, "https://urlscan.io/"
    ),
    Provider(
        "pulsedive",
        "Pulsedive",
        ("ip", "domain", "url"),
        "optional",
        50,
        "day",
        24 * HOUR,
        "https://pulsedive.com/",
        10,
        per_minute=60,
    ),
    Provider(
        "threatfox",
        "ThreatFox",
        ("ip", "domain", "url", "md5", "sha1", "sha256"),
        "required",
        2000,
        "day",
        6 * HOUR,
        "https://threatfox.abuse.ch/",
    ),
    Provider(
        "urlhaus",
        "URLhaus",
        ("ip", "domain", "url", "md5", "sha256"),
        "required",
        2000,
        "day",
        6 * HOUR,
        "https://urlhaus.abuse.ch/",
    ),
    Provider(
        "malwarebazaar",
        "MalwareBazaar",
        ("md5", "sha1", "sha256"),
        "required",
        2000,
        "day",
        24 * HOUR,
        "https://bazaar.abuse.ch/",
    ),
    # Shown as its own panel on CVE pages, not as a card. CIRCL allows 20 a minute; the daily limit is ours.
    Provider(
        "circl",
        "CIRCL",
        ("cve",),
        "none",
        2000,
        "day",
        24 * HOUR,
        "https://vulnerability.circl.lu/",
        per_minute=20,
    ),
]
BY_ID = {p.id: p for p in PROVIDERS}
# Looked up automatically when an indicator page opens (generous quotas only). The others
# (GreyNoise 50/week, CrowdSec, VirusTotal 4/min, urlscan, Pulsedive) run when you click.
AUTO = {"internetdb", "otx", "abuseipdb", "threatfox", "urlhaus", "malwarebazaar", "circl"}
KEY_NAME = {"threatfox": "abusech", "urlhaus": "abusech", "malwarebazaar": "abusech"}


OTX_PAGE_TYPES = {"ip", "domain", "url", "cve"}  # other types use the /file/ page


def key_for(p: Provider) -> str:
    return config.api_key(KEY_NAME.get(p.id, p.id))


def applicable(type_: str) -> list[Provider]:
    return [p for p in PROVIDERS if type_ in p.types]


# ---------- quota ----------
def _period_key(period: str) -> str:
    d = datetime.now(UTC).date()
    if period == "week":
        y, w, _ = d.isocalendar()
        return f"{y}-W{w:02d}"
    if period == "month":
        return d.strftime("%Y-%m")
    return d.isoformat()


def _limits(p: Provider) -> tuple[int, str]:
    if p.limit_nokey is not None and not key_for(p):
        return p.limit_nokey, p.period_nokey or p.period
    return p.limit, p.period


def quota_left(con, p: Provider) -> int:
    limit, period = _limits(p)
    row = con.execute("SELECT used FROM quota WHERE provider=? AND day=?", (p.id, _period_key(period))).fetchone()
    return max(0, limit - (row[0] if row else 0))


def quota_period(p: Provider) -> str:
    return _limits(p)[1]


def _spend(con, p: Provider) -> None:
    with con:
        con.execute(
            """INSERT INTO quota(provider,day,used) VALUES(?,?,1)
                       ON CONFLICT(provider,day) DO UPDATE SET used=used+1""",
            (p.id, _period_key(_limits(p)[1])),
        )


_recent: dict[str, list[float]] = {}
_recent_lock = threading.Lock()


def _burst_wait(p: Provider) -> int:
    """Seconds until another call is allowed under the per-minute limit (0 = go). Records the call."""
    if not p.per_minute:
        return 0
    now = time.monotonic()
    with _recent_lock:
        calls = [t for t in _recent.get(p.id, []) if now - t < 60]
        if len(calls) >= p.per_minute:
            _recent[p.id] = calls
            return int(60 - (now - calls[0])) + 1
        calls.append(now)
        _recent[p.id] = calls
    return 0


# ---------- failed lookups ----------
# Kept in memory, for minutes: opening a page three times must not spend three lookups on the same error.
# Not in the enrichment table, where an error would overwrite an older good answer.
FAILED_FOR = 5 * 60
MAX_WAIT = 24 * HOUR
_failed: dict[tuple, tuple[float, dict]] = {}  # (provider, type, value) -> until, result
_paused: dict[str, float] = {}  # provider -> until (it answered 429 or 503 with Retry-After)


def forget_failures() -> None:
    """After a settings change: a new key may work."""
    _failed.clear()
    _paused.clear()


def _retry_after(value: str | None, default: int = FAILED_FOR) -> int:
    """Seconds from a Retry-After header, which holds seconds or an HTTP date (RFC 9110, 10.2.3)."""
    text = (value or "").strip()
    if text.isdigit():
        secs = int(text)
    else:
        try:
            secs = int(parsedate_to_datetime(text).timestamp() - time.time())
        except (TypeError, ValueError):
            secs = default
    return max(30, min(secs, MAX_WAIT))


def _remember_failure(p: Provider, type_: str, value: str, result: dict) -> dict:
    now = time.monotonic()
    for k in [k for k, (until, _) in _failed.items() if until <= now]:
        del _failed[k]
    _failed[(p.id, type_, value)] = (now + FAILED_FOR, result)
    return result


# ---------- cache ----------
def cached(con, p: Provider, type_: str, value: str) -> dict | None:
    row = con.execute(
        "SELECT fetched_at, ok, data FROM enrichment WHERE provider=? AND type=? AND value=?", (p.id, type_, value)
    ).fetchone()
    if not row:
        return None
    return {"fetched_at": row[0], "ok": bool(row[1]), "data": db.loads(row[2], {}), "fresh": db.now() - row[0] < p.ttl}


def _save(con, p: Provider, type_: str, value: str, ok: bool, data: dict) -> None:
    with con:
        con.execute(
            """INSERT INTO enrichment(provider,type,value,fetched_at,ok,data) VALUES(?,?,?,?,?,?)
                       ON CONFLICT(provider,type,value) DO UPDATE SET fetched_at=excluded.fetched_at,
                       ok=excluded.ok, data=excluded.data""",
            (p.id, type_, value, db.now(), int(ok), json.dumps(data)),
        )


# ---------- HTTP calls per provider ----------
def _otx_section(type_: str) -> str:
    return {
        "ip": "IPv4",
        "domain": "domain",
        "url": "url",
        "md5": "file",
        "sha1": "file",
        "sha256": "file",
        "cve": "cve",
    }[type_]


def _is_hostname(d: str) -> bool:
    """OTX separates registered domains from hostnames. Rough split: 3+ labels is a hostname unless
    it looks like name.co.uk / name.com.au (short second-level label before a 2-letter TLD)."""
    parts = d.split(".")
    if len(parts) <= 2:
        return False
    return not (len(parts) == 3 and len(parts[-1]) == 2 and len(parts[-2]) <= 3)


def _call(p: Provider, type_: str, value: str, key: str, client: httpx.Client) -> tuple[int, dict]:
    """Return (http_status, json). 404 'not found' answers are valid results for several providers."""
    if p.id == "internetdb":
        r = client.get(f"https://internetdb.shodan.io/{value}")
    elif p.id == "abuseipdb":
        r = client.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": value, "maxAgeInDays": 90},
            headers={"Key": key, "Accept": "application/json"},
        )
    elif p.id == "greynoise":
        r = client.get(f"https://api.greynoise.io/v3/community/{value}", headers={"key": key} if key else {})
    elif p.id == "crowdsec":
        r = client.get(f"https://cti.api.crowdsec.net/v2/smoke/{value}", headers={"x-api-key": key})
    elif p.id == "otx":
        ip_type = "IPv6" if (type_ == "ip" and ":" in value) else _otx_section(type_)
        if type_ == "domain" and _is_hostname(value):
            ip_type = "hostname"
        r = client.get(
            f"https://otx.alienvault.com/api/v1/indicators/{ip_type}/{value}/general",
            headers={"X-OTX-API-KEY": key} if key else {},
        )
    elif p.id == "virustotal":
        path = {"ip": "ip_addresses", "domain": "domains", "md5": "files", "sha1": "files", "sha256": "files"}.get(
            type_
        )
        ident = value
        if type_ == "url":
            path, ident = "urls", base64.urlsafe_b64encode(value.encode()).decode().strip("=")
        r = client.get(f"https://www.virustotal.com/api/v3/{path}/{ident}", headers={"x-apikey": key})
    elif p.id == "urlscan":
        esc = value.replace("\\", "\\\\").replace('"', '\\"')
        q = {
            "ip": f'page.ip:"{esc}"',
            "domain": f'page.domain:"{esc}"',
            "url": f'task.url.keyword:"{esc}" OR page.url.keyword:"{esc}"',
        }[type_]
        r = client.get(
            "https://urlscan.io/api/v1/search/", params={"q": q, "size": 10}, headers={"API-Key": key} if key else {}
        )
    elif p.id == "pulsedive":
        params = {"indicator": value}
        if key:
            params["key"] = key
        r = client.get("https://pulsedive.com/api/indicator.php", params=params)
    elif p.id == "threatfox":
        return _threatfox(type_, value, key, client)
    elif p.id == "urlhaus":
        if type_ == "url":
            r = client.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": value}, headers={"Auth-Key": key})
        elif type_ in ("md5", "sha256"):
            r = client.post(
                "https://urlhaus-api.abuse.ch/v1/payload/", data={f"{type_}_hash": value}, headers={"Auth-Key": key}
            )
        else:
            r = client.post("https://urlhaus-api.abuse.ch/v1/host/", data={"host": value}, headers={"Auth-Key": key})
    elif p.id == "malwarebazaar":
        r = client.post(
            "https://mb-api.abuse.ch/api/v1/", data={"query": "get_info", "hash": value}, headers={"Auth-Key": key}
        )
    elif p.id == "circl":
        return _circl(value, client)
    else:
        raise ValueError(p.id)
    try:
        data = r.json()
    except ValueError:
        data = {"_text": r.text[:300]}
    return r.status_code, data if isinstance(data, dict) else {"_list": data}


def _circl(cve: str, client: httpx.Client) -> tuple[int, dict]:
    """Only the parts the page shows are kept. An unknown CVE is answered with 200 and {}."""
    if not cverecord.CVE_ID.fullmatch(cve):  # it becomes part of the address
        return 404, {}
    # CIRCL's API policy asks for a contact address: https://vulnerability.circl.lu/.well-known/api-policy.json
    r = client.get(
        f"https://vulnerability.circl.lu/api/vulnerability/{cve}", headers={"User-Agent": USER_AGENT_CONTACT}
    )
    if r.status_code != 200:
        return r.status_code, {}
    try:
        record = cverecord.summary(r.json(), cve)
    except ValueError:
        return 502, {"_error": "CIRCL sent something that is not a CVE record."}
    return (200, record) if record else (404, {})


TF_API = "https://threatfox-api.abuse.ch/api/v1/"
# ThreatFox threat types → categories, as in the bulk feed (collectors._TF_CATEGORY)
TF_CATEGORY = {"botnet_cc": "c2", "payload_delivery": "malware", "payload": "malware"}


def _tf_post(body: dict, key: str, client: httpx.Client) -> tuple[int, dict]:
    r = client.post(TF_API, json=body, headers={"Auth-Key": key})
    try:
        data = r.json()
    except ValueError:
        data = {"_text": r.text[:300]}
    return r.status_code, data if isinstance(data, dict) else {"_list": data}


def _tf_address(ioc: str, ioc_type: str) -> str:
    return ioc.rsplit(":", 1)[0].strip("[]") if ioc_type == "ip:port" else ioc


def _threatfox(type_: str, value: str, key: str, client: httpx.Client) -> tuple[int, dict]:
    """Behaviour checked against real responses on 2026-12-26:
    - IPs are stored as "ip:port". An exact search for the bare IP finds nothing; the default
      (wildcard) search does, and did not match a longer address (".24" did not find ".240:8787").
      To be safe, only records whose address is exactly this IP are kept.
    - Hashes listed as IOCs are found by search_ioc, not search_hash. search_hash finds IOCs that a
      malware sample is linked to; it is asked only when the hash itself is not listed.
    """
    if type_ == "ip":
        status, data = _tf_post({"query": "search_ioc", "search_term": value, "exact_match": False}, key, client)
        if status == 200 and isinstance(data.get("data"), list):
            data["data"] = [
                x for x in data["data"] if _tf_address(str(x.get("ioc", "")), str(x.get("ioc_type", ""))) == value
            ]
            if not data["data"]:
                data = {"query_status": "no_result", "data": "Your search did not yield any results"}
        return status, data
    status, data = _tf_post({"query": "search_ioc", "search_term": value, "exact_match": True}, key, client)
    if status == 200 and data.get("query_status") == "no_result" and type_ in ("md5", "sha256"):
        status, data = _tf_post({"query": "search_hash", "hash": value}, key, client)
        if data.get("query_status") == "ok":
            data["_via"] = "sample"
    return status, data


NOT_FOUND_OK = {"circl", "internetdb", "greynoise", "crowdsec", "pulsedive", "virustotal", "otx"}


def lookup(p: Provider, type_: str, value: str, force: bool = False) -> dict:
    """Return {'state': ok|notfound|error|nokey|quota, 'data':…, 'fetched_at':…} using the cache when fresh."""
    if config.DEMO:
        return {"state": "error", "data": {"_error": config.DEMO_OFF}, "fetched_at": None}
    if type_ == "ip" and not ioc.is_public_ip(value):
        # Private, loopback and documentation addresses stay on this machine: asking outside services
        # would leak internal addressing and their answers are meaningless (AbuseIPDB keeps hundreds of
        # reports against 10.0.0.1 from misconfigured reporters).
        return {"state": "local", "data": {}, "fetched_at": None}
    con = db.connect()
    try:
        c = cached(con, p, type_, value)
        if c and c["fresh"] and not force:
            return {"state": c["data"].get("_state", "ok" if c["ok"] else "error"), **c}
        key = key_for(p)
        if p.key == "required" and not key:
            return {"state": "nokey", "data": {}, "fetched_at": None}
        # A click on "Refresh" (force) may repeat a failed lookup, but not one the provider told us to hold back.
        pause = _paused.get(p.id, 0) - time.monotonic()
        if pause > 0:
            text = f"{p.label} asked us to wait. Try again in {max(1, round(pause / 60))} min."
            return {"state": "error", "data": {"_error": text}, "fetched_at": None}
        until, failure = _failed.get((p.id, type_, value), (0, {}))
        if until > time.monotonic() and not force:
            return failure
        if quota_left(con, p) <= 0:
            if c:
                return {"state": c["data"].get("_state", "ok"), **c, "stale_quota": True}
            return {"state": "quota", "data": {}, "fetched_at": None}
        wait = _burst_wait(p)
        if wait:
            return {
                "state": "error",
                "data": {"_error": f"{p.label} allows {p.per_minute} lookups a minute. Try again in {wait} s."},
                "fetched_at": None,
            }
        _spend(con, p)
        try:
            answers: list[httpx.Response] = []
            hooks = {"response": [answers.append]}
            with httpx.Client(
                timeout=20, headers={"User-Agent": USER_AGENT}, follow_redirects=True, event_hooks=hooks
            ) as client:
                status, data = _call(p, type_, value, key, client)
        except httpx.HTTPError as exc:
            text = f"{type(exc).__name__}: {exc}"[:200]
            return _remember_failure(p, type_, value, {"state": "error", "data": {"_error": text}, "fetched_at": None})
        wait_header = answers[-1].headers.get("retry-after") if answers else None
        if status == 429 or (status == 503 and wait_header):
            _paused[p.id] = time.monotonic() + _retry_after(wait_header)
        if status == 200:
            state = "ok"
            if p.id in ("threatfox", "urlhaus", "malwarebazaar") and data.get("query_status") not in ("ok",):
                state = (
                    "notfound"
                    if data.get("query_status") in ("no_result", "no_results", "hash_not_found", "illegal_search_term")
                    else "error"
                )
        elif status == 404 and p.id in NOT_FOUND_OK:
            state = "notfound"
        elif status in (401, 403):
            state = "error"
            data = {"_error": "The API key was rejected (check it in Settings).", **data}
        elif status == 429:
            state = "error"
            data = {"_error": "Rate limited by the provider. Try again later.", **data}
        else:
            state = "error"
            data = {"_error": f"HTTP {status}", **data}
        data["_state"] = state
        if state in ("ok", "notfound"):
            _save(con, p, type_, value, True, data)
            _apply_score(con, p, type_, value, data, state)
        result = {"state": state, "data": data, "fetched_at": db.now(), "fresh": True}
        if state == "error":
            return _remember_failure(p, type_, value, result)
        _failed.pop((p.id, type_, value), None)
        return result
    finally:
        con.close()


# ---------- score contributions ----------
def _otx_benign(d: dict) -> list[str]:
    """OTX 'validation' (whitelist, Alexa/Akamai/Majestic popularity) or false_positive entries."""
    out = [
        v.get("message") or v.get("name") or v.get("source")
        for v in d.get("validation") or []
        if isinstance(v, dict) and v.get("source") in ("whitelist", "majestic", "alexa", "akamai", "false_positive")
    ]
    out += [
        f.get("assessment") or "reported false positive" for f in d.get("false_positive") or [] if isinstance(f, dict)
    ]
    return [x for x in out if x]


def _contribution(p: Provider, data: dict, state: str) -> tuple[str, int] | None:
    if state != "ok":
        return None
    if p.id == "abuseipdb":
        s = int((data.get("data") or {}).get("abuseConfidenceScore") or 0)
        return ("attack", round(s * 0.85)) if s >= 25 else None
    if p.id == "greynoise" and data.get("classification") == "malicious":
        return "scanner", 60
    if p.id == "crowdsec":
        rep = data.get("reputation")
        return {"malicious": ("attack", 75), "suspicious": ("attack", 45)}.get(rep)
    if p.id == "virustotal":
        st = ((data.get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {}
        mal = int(st.get("malicious") or 0)
        if mal >= 5:
            return "malware", 85
        if mal >= 2:
            return "malware", 55
        return None
    if p.id == "otx":
        if _otx_benign(data):  # popular/whitelisted: pulses often just mention it
            return None
        n = int((data.get("pulse_info") or {}).get("count") or 0)
        return ("attack", min(60, 20 + 10 * n)) if n >= 2 else None
    if p.id == "pulsedive":
        return {"critical": ("attack", 80), "high": ("attack", 65), "medium": ("attack", 40)}.get(data.get("risk"))
    if p.id == "threatfox":
        items = [x for x in data.get("data") or [] if isinstance(x, dict)]
        if not items:
            return None
        if data.get("_via") == "sample":  # the file is a sample linked to listed IOCs
            return "malware", 80
        best = max(items, key=lambda x: int(x.get("confidence_level") or 0))
        cat = TF_CATEGORY.get(best.get("threat_type"), "malware")
        if int(best.get("confidence_level") or 0) < scoring.THREATFOX_VETTED:
            return cat, scoring.THREATFOX_UNVETTED_WEIGHT
        return cat, 85 if cat == "c2" else 80
    if p.id == "urlhaus":
        # "offline" = no longer serving malware (URLhaus docs); still evidence, but weaker.
        if "url_status" in data:  # a URL
            return "malware", 80 if data["url_status"] != "offline" else 55
        if "host" in data:  # a host: the newest URLs on it (up to 100)
            urls = data.get("urls") or []
            return "malware", 80 if any(u.get("url_status") == "online" for u in urls) else 55
        return "malware", 80  # a payload
    if p.id == "malwarebazaar":
        return "malware", 90
    return None


def _apply_score(con, p: Provider, type_: str, value: str, data: dict, state: str) -> None:
    contrib = _contribution(p, data, state)
    row = con.execute("SELECT id FROM indicator WHERE type=? AND value=?", (type_, value)).fetchone()
    feed = f"enrich:{p.id}"
    with con:
        if contrib:
            t = db.now()
            iid = row[0] if row else store.upsert_indicator(con, type_, value, t)
            store.upsert_sighting(con, iid, feed, contrib[0], t, {"weight": contrib[1], "label": p.label})
            store.rescore(con, [iid])
        elif row:
            con.execute("DELETE FROM sighting WHERE indicator_id=? AND feed=?", (row[0], feed))
            store.rescore(con, [row[0]])


# ---------- normalised card for the GUI ----------
def card(p: Provider, type_: str, value: str, res: dict) -> dict:
    d = res.get("data") or {}
    out = {
        "provider": p,
        "state": res["state"],
        "fields": [],
        "lists": [],
        "verdict": None,
        "link": link(p, type_, value),
        "fetched_at": res.get("fetched_at"),
        "error": d.get("_error"),
    }
    f, L = out["fields"], out["lists"]
    if res["state"] != "ok":
        return out
    if p.id == "internetdb":
        f += [("Open ports", ", ".join(map(str, d.get("ports", []))) or "none")]
        if d.get("tags"):
            f.append(("Tags", ", ".join(d["tags"])))
        if d.get("hostnames"):
            L.append(("Hostnames", d["hostnames"][:10]))
        if d.get("vulns"):
            L.append(("Known CVEs on exposed services", d["vulns"][:25]))
            out["verdict"] = ("warn", f"{len(d['vulns'])} CVEs")
        if d.get("cpes"):
            L.append(("Software", d["cpes"][:10]))
    elif p.id == "abuseipdb":
        a = d.get("data") or {}
        s = a.get("abuseConfidenceScore", 0)
        out["verdict"] = ("bad" if s >= 75 else "warn" if s >= 25 else "ok", f"{s}% confidence")
        if a.get("isWhitelisted"):
            # AbuseIPDB keeps reports against well-known services (8.8.8.8 has hundreds) but pins them to 0.
            f.append(("Allowlisted", "yes, by AbuseIPDB (reports against it are not counted)"))
        f += [
            ("Reports", f"{a.get('totalReports', 0)} from {a.get('numDistinctUsers', 0)} users"),
            ("Last reported", (a.get("lastReportedAt") or "never")[:10]),
            ("ISP", a.get("isp")),
            ("Usage", a.get("usageType")),
            ("Domain", a.get("domain")),
            ("Country", a.get("countryCode")),
            ("Tor", "yes" if a.get("isTor") else "no"),
        ]
        if a.get("hostnames"):
            L.append(("Hostnames", a["hostnames"][:10]))
    elif p.id == "greynoise":
        cls = d.get("classification") or ("not observed" if not d.get("noise") else "unknown")
        out["verdict"] = ({"malicious": "bad", "benign": "ok"}.get(cls, "neutral"), cls)
        f += [
            ("Scanning the internet", "yes" if d.get("noise") else "no"),
            ("Known business service (RIOT)", "yes" if d.get("riot") else "no"),
            ("Name", d.get("name")),
            ("Last seen", d.get("last_seen")),
            ("Message", d.get("message")),
        ]
    elif p.id == "crowdsec":
        rep = d.get("reputation", "unknown")
        out["verdict"] = (
            {"malicious": "bad", "suspicious": "warn", "safe": "ok", "known": "neutral"}.get(rep, "neutral"),
            rep,
        )
        sc = (d.get("scores") or {}).get("overall") or {}
        f += [
            ("Overall score", f"{sc.get('total', '–')}/5"),
            ("AS", d.get("as_name")),
            ("Country", (d.get("location") or {}).get("country")),
            ("First seen", ((d.get("history") or {}).get("first_seen") or "")[:10]),
            ("Last seen", ((d.get("history") or {}).get("last_seen") or "")[:10]),
        ]
        beh = [b.get("label") or b.get("name") for b in d.get("behaviors") or []]
        if beh:
            L.append(("Behaviours", beh[:12]))
        cl = [c.get("label") or c.get("name") for c in ((d.get("classifications") or {}).get("classifications") or [])]
        if cl:
            L.append(("Classifications", cl[:12]))
    elif p.id == "otx":
        pi = d.get("pulse_info") or {}
        n = pi.get("count", 0)
        benign = _otx_benign(d)
        out["verdict"] = (
            ("ok", f"known good ({benign[0]}); {n} pulses mention it")
            if benign
            else ("bad" if n >= 5 else "warn" if n >= 2 else "neutral", f"{n} pulses")
        )
        if benign:
            L.append(("Why OTX treats it as known good", benign[:6]))
        f += [("Reputation", d.get("reputation")), ("Country", d.get("country_name")), ("ASN", d.get("asn"))]
        pulses = pi.get("pulses") or []
        if pulses:
            L.append(("Pulses", [x.get("name", "") for x in pulses[:10]]))
        fams = sorted(
            {
                m.get("display_name") or m.get("id")
                for x in pulses
                for m in (x.get("malware_families") or [])
                if isinstance(m, dict)
            }
        )
        if fams:
            L.append(("Malware families", fams[:15]))
    elif p.id == "virustotal":
        a = (d.get("data") or {}).get("attributes") or {}
        st = a.get("last_analysis_stats") or {}
        mal, sus = st.get("malicious", 0), st.get("suspicious", 0)
        total = sum(v for v in st.values() if isinstance(v, int))
        out["verdict"] = ("bad" if mal >= 5 else "warn" if mal + sus >= 1 else "ok", f"{mal}/{total} engines")
        f += [
            ("Reputation", a.get("reputation")),
            ("AS owner", a.get("as_owner")),
            ("Country", a.get("country")),
            ("File type", a.get("type_description")),
            ("Name", a.get("meaningful_name")),
            ("Threat label", ((a.get("popular_threat_classification") or {}).get("suggested_threat_label"))),
        ]
        if a.get("tags"):
            L.append(("Tags", a["tags"][:15]))
    elif p.id == "urlscan":
        res_ = d.get("results") or []
        out["verdict"] = ("neutral", f"{d.get('total', len(res_))} scans")
        L.append(
            (
                "Recent scans",
                [
                    f"{(x.get('task') or {}).get('time', '')[:10]}  {(x.get('page') or {}).get('url', '')}"
                    for x in res_[:8]
                ],
            )
        )
    elif p.id == "pulsedive":
        risk = d.get("risk", "unknown")
        out["verdict"] = (
            {"critical": "bad", "high": "bad", "medium": "warn", "low": "neutral", "none": "ok", "very low": "ok"}.get(
                risk, "neutral"
            ),
            risk,
        )
        f += [("Last seen", d.get("stamp_seen")), ("Recommended risk", d.get("risk_recommended"))]
        th = [t.get("name") for t in d.get("threats") or []]
        if th:
            L.append(("Threats", th[:10]))
        fe = [x.get("name") for x in d.get("feeds") or []]
        if fe:
            L.append(("Listed in feeds", fe[:10]))
        rf = [x.get("description") for x in d.get("riskfactors") or []]
        if rf:
            L.append(("Risk factors", rf[:10]))
    elif p.id == "threatfox":
        items = [x for x in d.get("data") or [] if isinstance(x, dict)]
        via = d.get("_via") == "sample"
        out["verdict"] = ("bad", f"sample linked to {len(items)} IOCs" if via else f"{len(items)} IOC records")
        L.append(
            (
                "IOCs this sample is linked to" if via else "Matches",
                [
                    f"{x.get('ioc', '')} · {x.get('malware_printable', '?')}"
                    f" · {x.get('threat_type_desc') or x.get('threat_type', '')}"
                    f" · confidence {x.get('confidence_level', '?')} · first seen {(x.get('first_seen') or '')[:10]}"
                    for x in items[:10]
                ],
            )
        )
    elif p.id == "urlhaus":
        if "url_status" in d:
            out["verdict"] = ("bad" if d["url_status"] != "offline" else "warn", d["url_status"])
        elif "host" in d:
            urls = d.get("urls") or []
            online = sum(u.get("url_status") == "online" for u in urls)
            hosted = f"{int(d.get('url_count') or 0):,} malware URLs hosted here"
            out["verdict"] = ("bad" if online else "warn", f"{hosted} · {online} of the newest {len(urls)} online")
        else:
            out["verdict"] = ("bad", d.get("signature") or d.get("file_type") or "known payload")
        if d.get("urls"):
            L.append(
                (
                    "Malware URLs",
                    [f"{u.get('url_status', '')} · {u.get('threat', '')} · {u.get('url', '')}" for u in d["urls"][:10]],
                )
            )
        f += [
            ("Threat", d.get("threat")),
            ("Status", d.get("url_status")),
            ("Added", d.get("date_added")),
            ("First seen", d.get("firstseen")),
            (
                "Spamhaus DBL",
                (d.get("blacklists") or {}).get("spamhaus_dbl")
                if (d.get("blacklists") or {}).get("spamhaus_dbl") not in (None, "not listed")
                else None,
            ),
            ("File type", d.get("file_type")),
            ("Signature", d.get("signature")),
        ]
        if d.get("tags"):
            L.append(("Tags", d["tags"][:10]))
    elif p.id == "malwarebazaar":
        items = d.get("data") or []
        x = items[0] if items else {}
        out["verdict"] = ("bad", x.get("signature") or "known malware")
        f += [
            ("File name", x.get("file_name")),
            ("Type", x.get("file_type")),
            ("Signature", x.get("signature")),
            ("First seen", x.get("first_seen")),
            ("Delivery", x.get("delivery_method")),
        ]
        if x.get("tags"):
            L.append(("Tags", x["tags"][:15]))
    out["fields"] = [(k, v) for k, v in f if v not in (None, "", [])]
    return out


def link(p: Provider, type_: str, value: str) -> str | None:
    from urllib.parse import quote

    v = quote(value, safe="")
    return {
        "internetdb": f"https://www.shodan.io/host/{v}" if type_ == "ip" else None,
        "abuseipdb": f"https://www.abuseipdb.com/check/{v}",
        "greynoise": f"https://viz.greynoise.io/ip/{v}",
        "crowdsec": f"https://app.crowdsec.net/cti/{v}",
        "otx": f"https://otx.alienvault.com/indicator/{type_ if type_ in OTX_PAGE_TYPES else 'file'}/{v}",
        "virustotal": f"https://www.virustotal.com/gui/search/{v}",
        "urlscan": f"https://urlscan.io/search/#{v}",
        "pulsedive": f"https://pulsedive.com/indicator/?ioc={base64.b64encode(value.encode()).decode()}",
        "threatfox": f"https://threatfox.abuse.ch/browse.php?search=ioc%3A{v}",
        "urlhaus": f"https://urlhaus.abuse.ch/browse.php?search={v}",
        "circl": f"https://vulnerability.circl.lu/vuln/{v}",
        "malwarebazaar": f"https://bazaar.abuse.ch/browse.php?search=sha256%3A{v}"
        if type_ == "sha256"
        else f"https://bazaar.abuse.ch/browse.php?search={v}",
    }.get(p.id)


def feed_label(fid: str) -> str:
    """The name of whatever reported a sighting: a feed, a lookup or the certificate watch."""
    if fid == "ct-watch":
        return "Certificate watch (your keywords)"
    if fid.startswith("enrich:"):
        p = BY_ID.get(fid.split(":", 1)[1])
        return f"{p.label} (lookup)" if p else fid
    f = FEEDS_BY_ID.get(fid)
    return f.name if f else fid


def ago(ts: int | None) -> str:
    if not ts:
        return "never"
    s = db.now() - ts
    if s < 60:
        return "just now"
    if s < 3600:
        return f"{s // 60} min ago"
    if s < 86400:
        return f"{s // 3600} h ago"
    return f"{s // 86400} d ago"


def utc(ts: int | None) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%d %H:%M UTC") if ts else "–"
