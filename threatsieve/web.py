"""FastAPI web GUI (server-rendered Jinja2 + htmx, works offline, listens on 127.0.0.1 only)."""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import signal
import threading
import time
from collections import Counter
from pathlib import Path
from typing import Annotated
from urllib.parse import quote

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import (
    __version__,
    aggregator,
    cases,
    collectors,
    config,
    db,
    demo,
    enrich,
    epss,
    exports,
    graph,
    health,
    ioc,
    misp,
    nvd,
    products,
    reports,
    scoring,
    store,
    warninglists,
    webguard,
)
from .feeds import CATEGORY_LABELS, FEEDS, FEEDS_BY_ID

log = logging.getLogger("threatsieve.web")

HERE = Path(__file__).parent
app = FastAPI(title="threatsieve", docs_url=None, redoc_url=None, openapi_url=None, max_body_size=webguard.MAX_BODY)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=webguard.ALLOWED_HOSTS, www_redirect=False)
app.add_middleware(webguard.RequestGuard)  # added last, so it runs first and its headers are on every answer
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
tpl = Jinja2Templates(directory=HERE / "templates")
STARTED = time.time()

VERDICT_ORDER = ["malicious", "suspicious", "low", "scanner", "context", "allowlisted", "unknown"]


# ---------- template helpers ----------
def _feed_label(fid: str) -> str:
    if fid == "ct-watch":
        return "Certificate watch (your keywords)"
    if fid.startswith("enrich:"):
        p = enrich.BY_ID.get(fid.split(":", 1)[1])
        return f"{p.label} (lookup)" if p else fid
    f = FEEDS_BY_ID.get(fid)
    return f.name if f else fid


def _num(n) -> str:
    try:
        return f"{int(n):,}"
    except (TypeError, ValueError):
        return "–"


def ind_url(type_: str, value: str) -> str:
    return f"/i/{type_}/{quote(value, safe='')}"


tpl.env.globals.update(
    ago=enrich.ago,
    utc=enrich.utc,
    num=_num,
    feed_label=_feed_label,
    ind_url=ind_url,
    type_labels=ioc.TYPE_LABELS,
    verdict_labels=scoring.VERDICT_LABELS,
    cat_labels=CATEGORY_LABELS,
    version=__version__,
    defang=ioc.defang,
    epss_chance=epss.chance,
    epss_rank=epss.rank,
)
tpl.env.filters["fromjson"] = lambda s: json.loads(s) if isinstance(s, str) else (s or [])
tpl.env.filters["weblink"] = ioc.web_link  # for every href that comes from a feed or a provider
tpl.env.globals["qperiod"] = enrich.quota_period


def page(request: Request, name: str, **ctx) -> HTMLResponse:
    ctx.setdefault("nav", name.split(".")[0])
    ctx["watch_hits"] = _watch_hit_count()
    ctx["new_cves"] = _new_cves()
    ctx["demo"] = config.DEMO
    with db.session() as con:
        ctx["open_case_count"] = con.execute("SELECT count(*) FROM case_file WHERE status='open'").fetchone()[0]
    return tpl.TemplateResponse(request, name, ctx)


@app.exception_handler(OverflowError)
def number_too_large(request: Request, exc: OverflowError):
    """SQLite integers have 64 bits; a longer one in the address (page_no, days, a case number) is a bad request."""
    return PlainTextResponse("number too large", status_code=400)


# ---------- health / shutdown ----------
@app.get("/health")
def health_check():
    return {"ok": True, "version": __version__, "uptime": int(time.time() - STARTED)}


@app.post("/shutdown")
def shutdown():
    # Respond first, then stop; threatsieve.sh notices the app exited and stops IntelMQ and Valkey.
    threading.Timer(0.8, lambda: os.kill(os.getpid(), signal.SIGTERM)).start()
    return HTMLResponse(
        '<div class="shutdown">Shutting down… all services are stopping. '
        "You can close this tab. Run <code>./threatsieve.sh</code> to start again.</div>"
    )


# ---------- dashboard ----------
_dash_cache: dict = {"t": 0.0, "data": None}


def _dashboard_data() -> dict:
    if time.monotonic() - _dash_cache["t"] < 30 and _dash_cache["data"]:
        return _dash_cache["data"]
    t = db.now()
    day = t - 86400
    active_since = t - 3 * 86400
    with db.session() as con:
        q = lambda s, *a: con.execute(s, a)
        total = q("SELECT count(*) FROM indicator WHERE last_seen>=?", active_since).fetchone()[0]
        verdicts = dict(
            q("SELECT verdict, count(*) FROM indicator WHERE last_seen>=? GROUP BY verdict", active_since).fetchall()
        )
        new24 = q("SELECT count(*) FROM indicator WHERE first_seen>=?", day).fetchone()[0]
        new_mal = [
            dict(r)
            for r in q(
                """SELECT type,value,score,verdict,tags,first_seen FROM indicator
                                         WHERE first_seen>=? AND verdict IN ('malicious','suspicious')
                                         ORDER BY score DESC, first_seen DESC LIMIT 12""",
                day,
            )
        ]
        cats = q(
            """SELECT category, count(DISTINCT indicator_id) FROM sighting
               WHERE last_seen>=? AND feed NOT LIKE 'enrich:%'
                    GROUP BY category ORDER BY 2 DESC""",
            active_since,
        ).fetchall()
        types = dict(
            q("SELECT type, count(*) FROM indicator WHERE last_seen>=? GROUP BY type", active_since).fetchall()
        )
        top_ips = [
            r[0]
            for r in q(
                """SELECT value FROM indicator WHERE type='ip' AND verdict='malicious'
                                      AND last_seen>=? ORDER BY score DESC LIMIT 3000""",
                active_since,
            )
        ]
        asn_counts: dict = {}
        for ip in top_ips:
            a = store.asn_for_ip(con, ip)
            if a:
                k = (a["asn"], a["name"], a["country"])
                asn_counts[k] = asn_counts.get(k, 0) + 1
        top_asn = sorted(asn_counts.items(), key=lambda kv: -kv[1])[:8]
        kev = [
            dict(r)
            for r in q(
                "SELECT cve,vendor,product,name,date_added,ransomware FROM kev "
                "ORDER BY date_added DESC, cve DESC LIMIT 6"
            )
        ]
        kev_total = q("SELECT count(*) FROM kev").fetchone()[0]
    data = {
        "total": total,
        "verdicts": verdicts,
        "new24": new24,
        "new_mal": new_mal,
        "cats": cats,
        "types": types,
        "top_asn": top_asn,
        "kev": kev,
        "kev_total": kev_total,
        "sample_size": len(top_ips),
    }
    _dash_cache.update(t=time.monotonic(), data=data)
    return data


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    d = _dashboard_data()
    feeds = health.feeds_overview()
    healthy = sum(1 for f in feeds if f["status"] == "ok")
    waiting = sum(1 for f in feeds if f["enabled"] and f["status"] == "nokey")  # not broken, just no key yet
    enabled = sum(1 for f in feeds if f["enabled"]) - waiting
    problems = [f for f in feeds if f["status"] in ("error", "stale", "unchanged")]
    pending = aggregator.pending_events()
    with db.session() as con:
        running = products.running(con, [k["cve"] for k in d["kev"]])
    return page(
        request,
        "dashboard.html",
        catchup=health.catch_up(feeds, pending),
        d=d,
        healthy=healthy,
        enabled=enabled,
        problems=problems,
        waiting=waiting,
        watch=_watch_matches(limit=5),
        running=running,
        pending=pending,
        verdict_order=VERDICT_ORDER,
    )


# ---------- search ----------
@app.get("/search", response_class=HTMLResponse)
def search(request: Request, q: str = ""):
    q = q.strip()
    if not q:
        return RedirectResponse("/", status_code=303)
    found = ioc.extract(q) if len(q) > 200 or "\n" in q or " " in q.strip() else []
    if not found:
        one = ioc.detect(q)
        if one:
            return RedirectResponse(ind_url(*one), status_code=303)
        # free-text search over stored values
        with db.session() as con:
            rows = [
                dict(r)
                for r in con.execute(
                    "SELECT type,value,score,verdict,last_seen FROM indicator "
                    "WHERE value LIKE ? ORDER BY score DESC LIMIT 100",
                    (f"%{q}%",),
                )
            ]
        return page(request, "search.html", q=q, rows=rows, mode="text", nav="search")
    if len(found) == 1:
        return RedirectResponse(ind_url(*found[0]), status_code=303)
    return page(request, "search.html", q=q, rows=_bulk(found), mode="bulk", nav="search")


@app.post("/search", response_class=HTMLResponse)
def search_post(request: Request, q: str = Form("")):
    found = ioc.extract(q)
    return page(request, "search.html", q=q, rows=_bulk(found), mode="bulk", nav="search")


def _bulk(found: list[tuple[str, str]]) -> list[dict]:
    out = []
    with db.session() as con:
        for t, v in found:
            r = con.execute(
                "SELECT score,verdict,last_seen,id FROM indicator WHERE type=? AND value=?", (t, v)
            ).fetchone()
            extra = ""
            score, verdict = (r["score"], r["verdict"]) if r else (0, "unknown")
            if t == "ip":
                nets = _containing_networks(con, v)
                if nets and verdict in ("unknown", "low", "context"):
                    extra = f"inside {nets[0]['value']} ({nets[0]['verdict']})"
            if t in ("domain", "url"):
                rank = store.allowlist_rank(con, v if t == "domain" else ioc.url_host(v))
                if rank:
                    extra = f"Top-{rank[0]:,} site ({rank[1]})"
            if t == "cve":
                k = con.execute("SELECT name FROM kev WHERE cve=?", (v,)).fetchone()
                if k:
                    verdict, extra = "malicious", f"In CISA KEV: {k[0]}"
                if e := epss.of(con, v):
                    extra = " · ".join(x for x in (extra, f"EPSS {epss.chance(e['chance'])}") if x)
            out.append(
                {
                    "type": t,
                    "value": v,
                    "score": score,
                    "verdict": verdict,
                    "extra": extra,
                    "last_seen": r["last_seen"] if r else None,
                    "feeds": _feeds_of(con, r["id"]) if r else [],
                }
            )
    return out


def _feeds_of(con, iid: int) -> list[str]:
    return [x[0] for x in con.execute("SELECT feed FROM sighting WHERE indicator_id=? ORDER BY last_seen DESC", (iid,))]


def _containing_networks(con, ip: str) -> list[dict]:
    start, _ = ioc.v4_range("ip", ip)
    rows = []
    if start is not None:
        rows = con.execute(
            """SELECT id,type,value,score,verdict FROM indicator WHERE type='cidr'
                              AND net_start<=? AND net_end>=? ORDER BY score DESC LIMIT 10""",
            (start, start),
        ).fetchall()
    else:
        try:
            addr = ipaddress.ip_address(ip)
            for r in con.execute(
                "SELECT id,type,value,score,verdict FROM indicator WHERE type='cidr' AND value LIKE '%:%'"
            ):
                if addr in ipaddress.ip_network(r["value"], strict=False):
                    rows.append(r)
        except ValueError:
            pass
    return [dict(r) for r in rows]


# ---------- indicator page ----------
@app.get("/i/{type_}/{value:path}", response_class=HTMLResponse)
def indicator(request: Request, type_: str, value: str):
    res = ioc.detect(value)
    if not res:
        return page(request, "error.html", message=f"“{value}” is not a recognised indicator.", nav="search")
    if res != (type_, value):
        return RedirectResponse(ind_url(*res), status_code=303)
    t = db.now()
    settings = config.load_settings()
    # Another website may link here, but its link must not start lookups: the user clicks "Look up" instead.
    auto_lookups = settings.get("auto_enrich", True) and not webguard.from_other_site(request.headers)
    with db.session() as con:
        row = con.execute("SELECT * FROM indicator WHERE type=? AND value=?", (type_, value)).fetchone()
        ind = dict(row) if row else None
        sightings = store.sightings_of(con, row["id"]) if row else []
        for s in sightings:
            s["detail"] = db.loads(s["detail"], {}) or {}
            s["current"] = scoring.is_current(s["feed"], s["last_seen"], t)
            s["weight"] = scoring.feed_weight(s["feed"], s["detail"])
            s["fresh"] = scoring.freshness(type_, s["feed"], s["last_seen"], t)
            s["counts"] = s["category"] not in scoring.CONTEXT_CATEGORIES
            s["contrib"] = round(s["weight"] * s["fresh"]) if s["counts"] else 0
            f = FEEDS_BY_ID.get(s["feed"])
            s["homepage"] = f.homepage if f else None
        for s, role in zip(sightings, scoring.roles(type_, sightings, t)):
            s["role"] = role
        sightings.sort(key=lambda s: (-s["contrib"], -s["last_seen"]))
        networks, asn_info, asn_ind, inherited = [], None, None, []
        if type_ == "ip":
            networks = _containing_networks(con, value)
            for n in networks:
                inherited += [dict(x, detail=x["detail"]) for x in store.sightings_of(con, n["id"])]
            asn_info = store.asn_for_ip(con, value)
            if asn_info:
                a = con.execute(
                    "SELECT * FROM indicator WHERE type='asn' AND value=?", (f"AS{asn_info['asn']}",)
                ).fetchone()
                if a:
                    asn_ind = dict(a)
                    inherited += store.sightings_of(con, a["id"])
        dom = value if type_ == "domain" else (ioc.url_host(value) if type_ == "url" else None)
        allow = store.allowlist_rank(con, dom) if dom else None
        user_allow = store.user_allowlisted(type_, value, dom, settings.get("allowlist_extra", []))
        benign = store.benign_scanner(con, type_, value, sightings)
        score, verdict, tags = scoring.score(
            type_,
            sightings,
            t,
            allowlisted=bool(allow),
            benign_scanner=benign,
            inherited=inherited,
            user_allowlisted=user_allow,
            strong_needed=store.strong_needed(type_, value),
        )
        related = []  # superseded by graph.neighbours (same data for list and graph views)
        kev = dict(con.execute("SELECT * FROM kev WHERE cve=?", (value,)).fetchone() or {}) if type_ == "cve" else None
        running = products.running(con, [value]).get(value) if type_ == "cve" else None
        forecast = epss.of(con, value) if type_ == "cve" else None
        epss_info = epss.info(con) if type_ == "cve" else {}
        kev_loaded = con.execute("SELECT 1 FROM kev LIMIT 1").fetchone() is not None
        # ATT&CK techniques named by the sources (reports, OTX pulses, CIRCL events) + reports mentioning it
        att_ids = {a.strip() for s in sightings for a in str((s.get("detail") or {}).get("attack") or "").split(",")}
        in_reports = [
            dict(r)
            for r in con.execute(
                """SELECT r.id, r.title, r.link, r.source, r.published
                   FROM report_ioc ri JOIN report r ON r.id=ri.report_id
               WHERE ri.type=? AND ri.value=? ORDER BY r.published DESC LIMIT 10""",
                (type_, value),
            )
        ]
        for r in in_reports:
            att_ids |= set(json.loads(con.execute("SELECT attack FROM report WHERE id=?", (r["id"],)).fetchone()[0]))
        techniques = reports.technique_names(con, att_ids)
        watched = con.execute("SELECT 1 FROM watch WHERE value=?", (value,)).fetchone() is not None
        history = store.history_of(con, row["id"]) if row else []
        timeline = _timeline(sightings, t)
        notes = cases.notes_of(con, type_, value)
        in_cases = cases.cases_with(con, type_, value)
        open_cases = cases.open_cases(con)
        rel_groups = graph.neighbours(con, type_, value)
        g = graph.layout(
            {
                "type": type_,
                "value": value,
                "verdict": verdict,
                "score": score,
                "label": value if len(value) <= 34 else value[:33] + "…",
            },
            rel_groups,
            ind_url,
        )
        history_since = db.get_meta(con, "history_since")
        providers = []
        record = _cve_record(con, value, auto=auto_lookups) if type_ == "cve" else None
        for p in enrich.applicable(type_):
            if p.id == "circl":
                continue  # has its own panel
            c = enrich.cached(con, p, type_, value)
            has_key = bool(enrich.key_for(p)) or p.key != "required"
            auto = (p.id in enrich.AUTO and has_key and auto_lookups) or bool(c and c["fresh"])
            providers.append({"p": p, "auto": auto, "has_key": has_key, "left": enrich.quota_left(con, p), "cached": c})
    host_ip = type_ in ("domain", "url")
    return page(
        request,
        "indicator.html",
        type_=type_,
        value=value,
        ind=ind,
        sightings=sightings,
        score=score,
        verdict=verdict,
        tags=tags,
        networks=networks,
        asn_info=asn_info,
        asn_ind=asn_ind,
        allow=allow,
        user_allow=user_allow,
        related=related,
        kev=kev,
        kev_loaded=kev_loaded,
        running=running,
        forecast=forecast,
        epss_info=epss_info,
        epss_low=epss.LOW,
        record=record,
        providers=providers,
        watched=watched,
        benign=benign,
        inherited=bool(inherited),
        host_ip=host_ip,
        dom=dom,
        nav="search",
        techniques=techniques,
        in_reports=in_reports,
        source_names=_source_names(),
        history=history,
        timeline=timeline,
        notes=notes,
        in_cases=in_cases,
        open_cases=open_cases,
        g=g,
        rel_groups=rel_groups,
        history_since=int(history_since) if history_since else None,
    )


def _timeline(sightings: list[dict], t: int) -> dict:
    """One bar per source from first to last listing (Silent Push-style feed timeline)."""
    if not sightings:
        return {"rows": [], "start": t, "days": 0}
    start = min(s["first_seen"] for s in sightings)
    start = max(start, t - 90 * 86400)
    span = max(t - start, 86400)
    rows = []
    for s in sorted(sightings, key=lambda x: x["first_seen"]):
        a = max(s["first_seen"], start)
        b = max(s["last_seen"], a)
        rows.append(
            {
                "feed": s["feed"],
                "category": s["category"],
                "current": s.get("current"),
                "first": s["first_seen"],
                "last": s["last_seen"],
                "left": round(100 * (a - start) / span, 2),
                "width": max(round(100 * (b - a) / span, 2), 0.8),
                "clipped": s["first_seen"] < start,
            }
        )
    ticks = []
    days = span / 86400
    step = 1 if days <= 10 else (7 if days <= 70 else 14)
    d = 0
    while d <= days:
        ticks.append({"left": round(100 * d * 86400 / span, 2), "ts": start + d * 86400})
        d += step
    return {"rows": rows, "start": start, "days": round(days, 1), "ticks": ticks}


def _source_names() -> dict:
    names = {s[0]: s[1] for s in reports.SOURCES}
    names[demo.SOURCE] = demo.SOURCE_NAME  # reports made up for the demo are never credited to a real publisher
    return names


def _sources() -> list:
    return [(demo.SOURCE, demo.SOURCE_NAME)] if config.DEMO else reports.SOURCES


@app.get("/reports", response_class=HTMLResponse)
def reports_page(request: Request, source: str = "", q: str = "", page_no: int = 1, show: str = "iocs"):
    page_no = max(1, page_no)
    per = 25
    where, args = [], []
    if show != "all":
        show = "iocs"
        where.append("ioc_count>0")
    if source:
        where.append("source=?")
        args.append(source)
    if q:
        where.append("title LIKE ?")
        args.append(f"%{q}%")
    w = ("WHERE " + " AND ".join(where)) if where else ""
    with db.session() as con:
        total = con.execute(f"SELECT count(*) FROM report {w}", args).fetchone()[0]  # noqa: S608 - bound params only
        rows = [
            dict(r)
            for r in con.execute(
                f"SELECT * FROM report {w} ORDER BY published DESC LIMIT ? OFFSET ?",  # noqa: S608 - bound params only
                (*args, per, (page_no - 1) * per),
            )
        ]
        for r in rows:
            r["techniques"] = reports.technique_names(con, json.loads(r["attack"]))
            r["iocs"] = [
                dict(x)
                for x in con.execute(
                    """SELECT ri.type, ri.value, i.score, i.verdict FROM report_ioc ri
                   LEFT JOIN indicator i ON i.type=ri.type AND i.value=ri.value
                   WHERE ri.report_id=? ORDER BY ri.type, ri.value""",
                    (r["id"],),
                )
            ]
        state = con.execute("SELECT last_ok, source_date FROM feed_state WHERE feed='blog-reports'").fetchone()
        all_total = con.execute("SELECT count(*) FROM report").fetchone()[0]
    return page(
        request,
        "reports.html",
        rows=rows,
        total=total,
        all_total=all_total,
        show=show,
        page_no=page_no,
        pages=max(1, -(-total // per)),
        source=source,
        q=q,
        sources=_sources(),
        source_names=_source_names(),
        state=state,
        nav="reports",
    )


def _related(con, type_, value, ind, asn_info) -> list[tuple[str, list[dict]]]:
    out = []
    if type_ == "ip" and ":" not in value:
        prefix = ".".join(value.split(".")[:3]) + "."
        rows = con.execute(
            """SELECT type,value,score,verdict FROM indicator WHERE type='ip' AND value LIKE ? AND value<>?
                              ORDER BY score DESC LIMIT 12""",
            (prefix + "%", value),
        ).fetchall()
        if rows:
            out.append((f"Same /24 ({prefix}0/24)", [dict(r) for r in rows]))
        if asn_info:
            # other listed IPs in the same ASN range block
            rng = con.execute(
                "SELECT start,end FROM asn_range WHERE start<=? ORDER BY start DESC LIMIT 1",
                (ioc.v4_range("ip", value)[0],),
            ).fetchone()
            if rng:
                rows = con.execute(
                    """SELECT type,value,score,verdict FROM indicator WHERE type='ip' AND net_start BETWEEN ? AND ?
                                      AND value<>? ORDER BY score DESC LIMIT 12""",
                    (rng[0], rng[1], value),
                ).fetchall()
                if rows:
                    out.append((f"Same network block of AS{asn_info['asn']}", [dict(r) for r in rows]))
    if type_ == "domain":
        rows = con.execute(
            """SELECT type,value,score,verdict FROM indicator WHERE type='url' AND (host=? OR host LIKE ?)
                              ORDER BY score DESC LIMIT 20""",
            (value, "%." + value),
        ).fetchall()
        if rows:
            out.append(("URLs on this domain", [dict(r) for r in rows]))
    if type_ == "url" and ind and ind.get("host"):
        rows = con.execute(
            """SELECT type,value,score,verdict FROM indicator WHERE type='url' AND host=? AND value<>?
                              ORDER BY score DESC LIMIT 20""",
            (ind["host"], value),
        ).fetchall()
        if rows:
            out.append((f"Other URLs on {ind['host']}", [dict(r) for r in rows]))
    if type_ == "asn":
        n = int(value[2:])
        rows = con.execute("SELECT start,end,country,name FROM asn_range WHERE asn=? LIMIT 2000", (n,)).fetchall()
        listed = []
        for r in rows[:400]:
            listed += [
                dict(x)
                for x in con.execute(
                    """SELECT type,value,score,verdict FROM indicator WHERE type='ip' AND net_start BETWEEN ? AND ?
                   ORDER BY score DESC LIMIT 5""",
                    (r[0], r[1]),
                )
            ]
            if len(listed) >= 20:
                break
        if listed:
            out.append(("Listed IPs in this ASN", sorted(listed, key=lambda x: -x["score"])[:20]))
    return out


# ---------- enrichment cards (htmx partials) ----------
def _cve_record(con, cve: str, res: dict | None = None, auto: bool = False) -> dict:
    """The CVE record panel: what is stored, and what the lookup that just ran said (res).
    When a new lookup fails, the older answer stays on the page."""
    p = enrich.BY_ID["circl"]
    c = enrich.cached(con, p, "cve", cve)
    problem = ""
    if config.DEMO and not c:
        problem = config.DEMO_OFF
    elif res and res["state"] not in ("ok", "notfound"):
        problem = res["data"].get("_error") or "Today's limit for this lookup is used up."
    return {
        "data": c["data"] if c else None,
        "fetched_at": c["fetched_at"] if c else None,
        "load": bool(auto and p.id in enrich.AUTO and not config.DEMO and not (c and c["fresh"])),
        "problem": problem,
        "link": enrich.link(p, "cve", cve),
    }


# POST only: a lookup spends quota and sends the value to a provider, which a link or image must never do.
@app.post("/enrich/{pid}/{type_}/{value:path}", response_class=HTMLResponse)
def enrich_card(request: Request, pid: str, type_: str, value: str, refresh: bool = False):
    p = enrich.BY_ID.get(pid)
    if not p or type_ not in p.types:
        return HTMLResponse("", status_code=404)
    res = enrich.lookup(p, type_, value, force=refresh)
    with db.session() as con:
        if p.id == "circl":
            return tpl.TemplateResponse(
                request, "_cve.html", {"record": _cve_record(con, value, res), "value": value, "demo": config.DEMO}
            )
        left = enrich.quota_left(con, p)
    resp = tpl.TemplateResponse(
        request, "_card.html", {"c": enrich.card(p, type_, value, res), "type_": type_, "value": value, "left": left}
    )
    if res["state"] == "ok" and refresh:
        resp.headers["HX-Trigger"] = "scoreChanged"
    return resp


# ---------- indicators list ----------
@app.get("/indicators", response_class=HTMLResponse)
def indicators(
    request: Request,
    type: str = "",
    verdict: str = "",
    feed: str = "",
    q: str = "",
    sort: str = "score",
    page_no: int = 1,
    current: int = 1,
):
    where, args = ["1=1"], []
    if type:
        where.append("i.type=?")
        args.append(type)
    if verdict:
        where.append("i.verdict=?")
        args.append(verdict)
    if q:
        where.append("i.value LIKE ?")
        args.append(f"%{q.strip()}%")
    if current:
        where.append("i.last_seen>=?")
        args.append(db.now() - 3 * 86400)
    if feed:
        where.append("i.id IN (SELECT indicator_id FROM sighting WHERE feed=?)")
        args.append(feed)
    order = {
        "score": "i.score DESC, i.last_seen DESC",
        "new": "i.first_seen DESC",
        "seen": "i.last_seen DESC",
        "value": "i.value",
    }.get(sort, "i.score DESC")
    per = 100
    page_no = max(1, page_no)
    with db.session() as con:
        total = con.execute(f"SELECT count(*) FROM indicator i WHERE {' AND '.join(where)}", args).fetchone()[0]  # noqa: S608 - bound params only
        rows = [
            dict(r)
            for r in con.execute(
                f"""SELECT i.*, (SELECT count(*) FROM sighting s WHERE s.indicator_id=i.id) AS nfeeds
                FROM indicator i WHERE {" AND ".join(where)} ORDER BY {order} LIMIT ? OFFSET ?""",  # noqa: S608 - bound params only
                (*args, per, (page_no - 1) * per),
            )
        ]
    pages = max(1, (total + per - 1) // per)
    params = {"type": type, "verdict": verdict, "feed": feed, "q": q, "sort": sort, "current": current}
    return page(
        request,
        "indicators.html",
        rows=rows,
        total=total,
        page_no=page_no,
        pages=pages,
        params=params,
        feeds=FEEDS,
        verdict_order=VERDICT_ORDER,
    )


# ---------- feeds ----------
@app.get("/feeds", response_class=HTMLResponse)
def feeds_page(request: Request, msg: str = ""):
    rows = health.feeds_overview()
    counts = {
        s: sum(1 for r in rows if r["status"] == s)
        for s in ("ok", "updating", "pending", "stale", "error", "partial", "unchanged", "nokey", "disabled")
    }
    return page(request, "feeds.html", rows=rows, counts=counts, msg=msg, pending=aggregator.pending_events())


@app.post("/feeds/{feed_id}/toggle")
def feed_toggle(feed_id: str):
    if feed_id in FEEDS_BY_ID and FEEDS_BY_ID[feed_id].enabled:
        on = not next(r["enabled"] for r in health.feeds_overview() if r["feed"].id == feed_id)
        health.set_enabled(feed_id, on)
        return RedirectResponse(
            f"/feeds?msg={quote(('Enabled ' if on else 'Disabled ') + FEEDS_BY_ID[feed_id].name)}", status_code=303
        )
    return RedirectResponse("/feeds", status_code=303)


@app.post("/feeds/{feed_id}/fetch")
def feed_fetch(feed_id: str):
    if feed_id in FEEDS_BY_ID:
        r = health.fetch_now(feed_id)
        return RedirectResponse(f"/feeds?msg={quote(FEEDS_BY_ID[feed_id].name + ': ' + str(r))}", status_code=303)
    return RedirectResponse("/feeds", status_code=303)


# ---------- KEV ----------
@app.get("/kev", response_class=HTMLResponse)
def kev_page(request: Request, q: str = "", ransomware: int = 0, sort: str = ""):
    # Fixed strings, chosen by name. SQLite puts a CVE without a score last here.
    order = {"epss": "e.chance DESC, date_added DESC, k.cve DESC"}.get(sort)
    where, args = ["1=1"], []
    if q:
        where.append("(k.cve LIKE ? OR vendor LIKE ? OR product LIKE ? OR name LIKE ?)")
        args += [f"%{q}%"] * 4
    if ransomware:
        where.append("ransomware='Known'")
    with db.session() as con:
        rows = [
            dict(r)
            for r in con.execute(
                f"""SELECT k.*, e.chance, e.percentile FROM kev k LEFT JOIN epss e ON e.cve=k.cve
                    WHERE {" AND ".join(where)} ORDER BY {order or "date_added DESC, k.cve DESC"} LIMIT 300""",  # noqa: S608 - fixed strings, bound params
                args,
            )
        ]
        total = con.execute("SELECT count(*) FROM kev").fetchone()[0]
        st = con.execute("SELECT source_date, last_ok FROM feed_state WHERE feed='cisa-kev'").fetchone()
        epss_info = epss.info(con)
    return page(
        request,
        "kev.html",
        rows=rows,
        q=q,
        ransomware=ransomware,
        sort="epss" if order else "",
        total=total,
        st=dict(st) if st else {},
        epss_info=epss_info,
    )


# ---------- exports ----------
@app.get("/exports", response_class=HTMLResponse)
def exports_page(request: Request, min_score: int = 70):
    counts = {}
    withheld = Counter()
    rows = exports.select(min_score=min_score, withheld=withheld)
    for r in rows:
        counts[r["type"]] = counts.get(r["type"], 0) + 1
    return page(
        request,
        "exports.html",
        formats=exports.FORMATS,
        counts=counts,
        withheld=withheld,
        no_scanner_lists=not config.DEMO and warninglists.networks_missing(),
        min_score=min_score,
        base=f"http://{config.HOST}:{config.PORT}",
    )


@app.get("/export/{fmt}")
def export(fmt: str, min_score: int = 70, types: str = "ip,cidr,domain,url", days: int = 3):
    if fmt not in exports.FORMATS:
        return PlainTextResponse("unknown format", status_code=404)
    tl = tuple(t for t in types.split(",") if t in ioc.TYPES) or ("ip", "cidr")
    body = exports.render(fmt, exports.select(min_score=max(0, min(100, min_score)), types=tl, current_days=days))
    ext = {"txt": "txt", "nft": "nft", "ipset": "ipset", "hosts": "txt", "csv": "csv", "stix": "json"}[fmt]
    return Response(
        body,
        media_type=exports.FORMATS[fmt][1],
        headers={"Content-Disposition": f'inline; filename="threatsieve-blocklist.{ext}"'},
    )


# ---------- notes ----------
@app.post("/notes/add")
def note_add(type_: str = Form(...), value: str = Form(...), text: str = Form("")):
    if ioc.detect(value) != (type_, value):
        return PlainTextResponse("bad indicator", status_code=400)
    with db.session() as con:
        cases.add_note(con, type_, value, text)
    return RedirectResponse(ind_url(type_, value) + "#notes", status_code=303)


@app.post("/notes/{note_id}/delete")
def note_delete(note_id: int, back: str = Form("/")):
    with db.session() as con:
        cases.delete_note(con, note_id)
    return RedirectResponse(_safe_back(back) + "#notes", status_code=303)


def _safe_back(back: str) -> str:
    """Only a path on this site: "//evil.example" and "/\\evil.example" mean another host to a browser."""
    return back if back.startswith("/") and back[1:2] not in ("/", "\\") else "/"


# ---------- cases ----------
@app.get("/cases", response_class=HTMLResponse)
def cases_page(request: Request, status: str = ""):
    with db.session() as con:
        rows = cases.all_cases(con, status if status in cases.STATUSES else "")
        counts = {r[0]: r[1] for r in con.execute("SELECT status, count(*) FROM case_file GROUP BY status")}
    return page(request, "cases.html", rows=rows, status=status, counts=counts, statuses=cases.STATUSES, nav="cases")


@app.post("/cases")
def case_create(title: str = Form(""), summary: str = Form(""), tlp: str = Form("amber"), items: str = Form("")):
    with db.session() as con:
        cid = cases.create(con, title, summary, tlp)
        if items.strip():
            cases.add_items(con, cid, items)
    return RedirectResponse(f"/cases/{cid}", status_code=303)


@app.get("/cases/{cid}", response_class=HTMLResponse)
def case_page(request: Request, cid: int, msg: str = ""):
    with db.session() as con:
        c = cases.get(con, cid)
        if not c:
            return page(request, "error.html", message="No such case.", nav="cases")
        its = cases.items(con, cid)
        evs = cases.events(con, cid)
    for i in its:
        i["tags"] = db.loads(i["tags"], []) or []
    return page(
        request,
        "case.html",
        c=c,
        items=its,
        events=evs,
        msg=msg,
        statuses=cases.STATUSES,
        tlps=cases.TLPS,
        counts=cases.summary_counts(its),
        nav="cases",
    )


@app.post("/cases/{cid}/items")
def case_items_add(cid: int, text: str = Form(""), comment: str = Form("")):
    with db.session() as con:
        if not cases.get(con, cid):
            return RedirectResponse("/cases", status_code=303)
        added, found = cases.add_items(con, cid, text, comment)
    msg = (
        f"Added {added} of {found} indicator{'s' if found != 1 else ''} found."
        if found
        else "No indicators found in that text."
    )
    return RedirectResponse(f"/cases/{cid}?msg=" + quote(msg), status_code=303)


@app.post("/cases/{cid}/items/remove")
def case_item_remove(cid: int, type_: str = Form(...), value: str = Form(...)):
    with db.session() as con:
        cases.remove_item(con, cid, type_, value)
    return RedirectResponse(f"/cases/{cid}", status_code=303)


@app.post("/cases/{cid}/note")
def case_note(cid: int, text: str = Form("")):
    with db.session() as con:
        if text.strip() and cases.get(con, cid):
            cases.log(con, cid, "note", text.strip())
    return RedirectResponse(f"/cases/{cid}#timeline", status_code=303)


@app.post("/cases/{cid}/status")
def case_status(cid: int, status: str = Form(...), note: str = Form("")):
    with db.session() as con:
        cases.set_status(con, cid, status, note)
    return RedirectResponse(f"/cases/{cid}", status_code=303)


@app.post("/cases/{cid}/edit")
def case_edit(cid: int, title: str = Form(""), summary: str = Form(""), tlp: str = Form("amber")):
    with db.session() as con:
        c = cases.get(con, cid)
        if c:
            con.execute(
                "UPDATE case_file SET title=?, summary=?, tlp=? WHERE id=?",
                (
                    title.strip()[:200] or c["title"],
                    summary.strip()[:5000],
                    tlp if tlp in cases.TLPS else c["tlp"],
                    cid,
                ),
            )
            cases.log(con, cid, "status", "Details edited")
    return RedirectResponse(f"/cases/{cid}", status_code=303)


@app.post("/cases/{cid}/delete")
def case_delete(cid: int):
    with db.session() as con:
        con.execute("DELETE FROM case_file WHERE id=?", (cid,))
    return RedirectResponse("/cases", status_code=303)


@app.post("/cases/add")
def case_add_indicator(type_: str = Form(...), value: str = Form(...), case_id: str = Form(""), title: str = Form("")):
    """From the indicator page: add to an open case, or start a new one with it."""
    if ioc.detect(value) != (type_, value):
        return PlainTextResponse("bad indicator", status_code=400)
    with db.session() as con:
        if case_id.isdigit() and cases.get(con, int(case_id)):
            cid = int(case_id)
        else:
            cid = cases.create(con, title or f"Investigation of {value[:80]}")
        cases.add_items(con, cid, value)
    return RedirectResponse(f"/cases/{cid}", status_code=303)


@app.get("/cases/{cid}/export/{fmt}")
def case_export(cid: int, fmt: str):
    with db.session() as con:
        c = cases.get(con, cid)
        if not c:
            return PlainTextResponse("no such case", status_code=404)
        rows = cases.export_rows(con, cid)
    slug = f"case-{cid}"
    if fmt == "misp":
        ev = misp.event(
            f"case|{c['uuid']}",
            c["title"],
            time.strftime("%Y-%m-%d", time.gmtime(c["created"])),
            rows,
            tlp=c["tlp"],
            threat_level=2,
            analysis=2 if c["status"] != "open" else 1,
            extra_tags=[f'threatsieve:case-status="{cases.STATUSES[c["status"]]}"'],
            comments={(r["type"], r["value"]): r["comment"] for r in rows if r["comment"]},
        )
        ev["Event"]["uuid"] = c["uuid"]
        return Response(
            json.dumps(ev, ensure_ascii=False, indent=1),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{slug}.misp.json"'},
        )
    if fmt not in ("csv", "stix", "txt"):
        return PlainTextResponse("unknown format", status_code=404)
    body = exports.render(fmt, rows)
    ext = {"csv": "csv", "stix": "json", "txt": "txt"}[fmt]
    return Response(
        body,
        media_type=exports.FORMATS[fmt][1],
        headers={"Content-Disposition": f'attachment; filename="{slug}.{ext}"'},
    )


# ---------- MISP feed (subscribe from MISP: Feeds → Add feed → "MISP Feed", URL http://<host>:8800/misp/70) ----------
_misp_cache: dict = {}


def _misp_index(min_score: int):
    key = ("index", min_score)
    hit = _misp_cache.get(key)
    if hit and time.monotonic() - hit[0] < 600:
        return hit[1]
    _misp_cache.clear()  # one snapshot at a time: events can be large
    with db.session() as con:
        val = misp.feed_snapshot(con, MISP_DAYS, min_score)
    _misp_cache[key] = (time.monotonic(), val)
    return val


MISP_DAYS = 14


@app.get("/misp/{min_score}/manifest.json")
def misp_manifest(min_score: int):
    return JSONResponse(_misp_index(max(0, min(100, min_score)))[0])


@app.get("/misp/{min_score}/hashes.csv")
def misp_hashes(min_score: int):
    return PlainTextResponse("\n".join(_misp_index(max(0, min(100, min_score)))[1]) + "\n", media_type="text/csv")


@app.get("/misp/{min_score}/{event_uuid}.json")
def misp_event(min_score: int, event_uuid: str):
    min_score = max(0, min(100, min_score))
    ev = _misp_index(min_score)[2].get(event_uuid)
    if not ev:
        return JSONResponse({"error": "unknown event"}, status_code=404)
    return JSONResponse(ev)


# ---------- watchlist ----------
def _watch_matches(limit: int | None = None) -> list[dict]:
    out = []
    with db.session() as con:
        for w in con.execute("SELECT * FROM watch ORDER BY added DESC").fetchall():
            hits = []
            if w["type"] == "ip":
                r = con.execute(
                    "SELECT type,value,score,verdict FROM indicator WHERE type='ip' AND value=? AND score>0",
                    (w["value"],),
                ).fetchall()
                hits = [dict(x) for x in r] + [n for n in _containing_networks(con, w["value"]) if n["score"] > 0]
            elif w["type"] == "cidr":
                s, e = ioc.v4_range("cidr", w["value"])
                if s is not None:
                    hits = [
                        dict(x)
                        for x in con.execute(
                            """SELECT type,value,score,verdict FROM indicator
                               WHERE type='ip' AND net_start BETWEEN ? AND ?
                           AND score>0 ORDER BY score DESC LIMIT 50""",
                            (s, e),
                        )
                    ]
            elif w["type"] in ("domain", "url"):
                d = w["value"] if w["type"] == "domain" else ioc.url_host(w["value"])
                hits = [
                    dict(x)
                    for x in con.execute(
                        """SELECT type,value,score,verdict FROM indicator WHERE score>0 AND
                       ((type='domain' AND (value=? OR value LIKE ?)) OR (type='url' AND (host=? OR host LIKE ?)))
                       ORDER BY score DESC LIMIT 50""",
                        (d, "%." + d, d, "%." + d),
                    )
                ]
            else:
                hits = [
                    dict(x)
                    for x in con.execute(
                        "SELECT type,value,score,verdict FROM indicator WHERE type=? AND value=? AND score>0",
                        (w["type"], w["value"]),
                    )
                ]
            if hits or limit is None:
                out.append({"w": dict(w), "hits": hits})
            if limit and len(out) >= limit:
                break
    return out


_watch_cache = {"t": 0.0, "n": 0}


def _watch_hit_count() -> int:
    if time.monotonic() - _watch_cache["t"] > 30:
        try:
            _watch_cache.update(t=time.monotonic(), n=sum(1 for m in _watch_matches() if m["hits"]))
        except Exception:  # the sidebar badge must never break a page; logged with its traceback
            log.warning("watchlist hit count failed", exc_info=True)
    return _watch_cache["n"]


@app.get("/watchlist", response_class=HTMLResponse)
def watchlist(request: Request, msg: str = ""):
    from . import certwatch

    with db.session() as con:
        ct = certwatch.recent(con)
    return page(
        request,
        "watchlist.html",
        items=_watch_matches(),
        msg=msg,
        s=config.load_settings(),
        ct=ct,
        ct_status=certwatch.status,
    )


@app.post("/certwatch")
async def certwatch_save(request: Request):
    if config.DEMO:
        return RedirectResponse("/watchlist?msg=" + quote(config.DEMO_OFF), status_code=303)
    form = await request.form()
    s = config.load_settings()
    s["certwatch_enabled"] = bool(form.get("enabled"))
    url = (form.get("url") or "").strip()
    if url and not url.startswith(("ws://", "wss://")):
        return RedirectResponse("/watchlist?msg=" + quote("The server address must start with ws:// or wss://"), 303)
    s["certwatch_url"] = url or "ws://127.0.0.1:8803/domains-only"
    words = [w.strip().lower() for w in (form.get("keywords") or "").replace(",", "\n").splitlines()]
    s["certwatch_keywords"] = sorted({w for w in words if len(w) >= 4})[:100]
    config.save_settings(s)
    short = [w for w in words if w and len(w) < 4]
    msg = "Certificate watch saved." + (f" Ignored words shorter than 4 letters: {', '.join(short)}" if short else "")
    return RedirectResponse("/watchlist?msg=" + quote(msg), status_code=303)


@app.post("/watchlist/add")
def watch_add(value: str = Form(...), note: str = Form(""), back: str = Form("")):
    added = []
    for t, v in ioc.extract(value) or ([ioc.detect(value)] if ioc.detect(value) else []):
        with db.session() as con:
            con.execute(
                "INSERT OR REPLACE INTO watch(value,type,note,added) VALUES(?,?,?,?)", (v, t, note[:200], db.now())
            )
        added.append(v)
    _watch_cache["t"] = 0
    msg = f"Watching {', '.join(added)}" if added else "Nothing recognised to watch"
    if back:
        return RedirectResponse(_safe_back(back), status_code=303)
    return RedirectResponse("/watchlist?msg=" + quote(msg), status_code=303)


@app.post("/watchlist/remove")
def watch_remove(value: str = Form(...)):
    with db.session() as con:
        con.execute("DELETE FROM watch WHERE value=?", (value,))
    _watch_cache["t"] = 0
    return RedirectResponse("/watchlist?msg=" + quote(f"Removed {value}"), status_code=303)


# ---------- what I run ----------
_news_cache: dict = {"t": 0.0, "cves": []}


def _new_cves() -> list[dict]:
    """New CVEs for the products the user runs: on the overview and as a number in the menu."""
    if time.monotonic() - _news_cache["t"] > 30:
        try:
            with db.session() as con:
                _news_cache.update(t=time.monotonic(), cves=products.news(con))
        except Exception:  # like the watchlist: never break a page because of this
            log.warning("matching the product list failed", exc_info=True)
    return _news_cache["cves"]


SHOWN = 5  # CVEs per product before "Show all"
SHOWN_ALL = 500


@app.get("/products", response_class=HTMLResponse)
def products_page(request: Request, msg: str = "", show: int = 0):
    with db.session() as con:
        mine = products.matches(con)
        for m in mine:
            new = sum(c["new"] for c in m["cves"])
            m["counts"] = {
                "new": new,
                "kev": sum(c["why"] == "kev" for c in m["cves"]),
                "epss": sum(c["why"] == "epss" for c in m["cves"]),
                "hurt": sum(c["affected"] is True for c in m["cves"]),
                "safe": sum(c["affected"] is False for c in m["cves"]),
            }
            # Names that are only similar, the most frequent first: the user can say whether they are meant
            similar = Counter(c["listed"] for c in m["cves"] if c["level"] != "exact")
            m["similar"] = [(n, k) for n, k in similar.most_common() if "multiple" not in n.casefold()]
            m["rows"] = m["cves"][: SHOWN_ALL if m["id"] == show else max(SHOWN, min(new, SHOWN_ALL))]
            m["suggest"] = [] if m["cves"] else products.closest(products.products_of(con, m["vendor"]), m["product"])
        unnamed = products.unnamed(con)
        vendors = products.vendors(con)
    return page(
        request,
        "products.html",
        mine=mine,
        msg=msg,
        show=show,
        unnamed=unnamed,
        stated=products.stated,
        nvd_notice=nvd.NOTICE,
        vendors=vendors,
        high=epss.HIGH,
    )


@app.get("/partials/products", response_class=HTMLResponse)
def product_names(request: Request, vendor: str = ""):
    """Product names in use for this vendor: the suggestions of the second field."""
    with db.session() as con:
        return tpl.TemplateResponse(request, "_names.html", {"names": products.products_of(con, vendor)})


@app.post("/products/add")
def product_add(vendor: str = Form(""), product: str = Form(""), version: str = Form("")):
    try:
        with db.session() as con:
            pid, new = products.add(con, vendor, product, version)
    except ValueError as exc:
        return RedirectResponse("/products?msg=" + quote(str(exc)), status_code=303)
    _news_cache["t"] = 0
    name = f"{vendor.strip()} {product.strip()}".strip()
    return RedirectResponse(
        "/products?msg=" + quote(f"Added {name}." if new else f"{name} is already on your list.") + f"#p{pid}",
        status_code=303,
    )


@app.post("/products/version")
def product_version(product_id: int = Form(...), version: str = Form("")):
    msg = "Version saved." if version.strip() else "Version removed."
    try:
        with db.session() as con:
            products.set_version(con, product_id, version)
    except ValueError as exc:
        msg = str(exc)
    _news_cache["t"] = 0
    return RedirectResponse(f"/products?msg={quote(msg)}#p{product_id}", status_code=303)


@app.post("/products/name")
def product_name(product_id: int = Form(...), name: str = Form(...), same: str = Form("")):
    """Is a similar name the user's product? same = yes, no, or empty to take the answer back."""
    with db.session() as con:
        products.answer(con, product_id, name, {"yes": True, "no": False}.get(same))
    _news_cache["t"] = 0
    return RedirectResponse(f"/products#p{product_id}", status_code=303)


@app.post("/products/remove")
def product_remove(product_id: int = Form(...)):
    with db.session() as con:
        products.remove(con, product_id)
    _news_cache["t"] = 0
    return RedirectResponse("/products?msg=" + quote("Removed."), status_code=303)


@app.post("/products/checked")
def product_checked(cve: Annotated[list[str], Form()]):
    """Only the CVEs that were on the page: one that arrived since then stays new."""
    with db.session() as con:
        products.checked(con, cve[:SHOWN_ALL])
    _news_cache["t"] = 0
    return RedirectResponse("/products", status_code=303)


# ---------- settings ----------
@app.get("/settings", response_class=HTMLResponse)
def settings_page(request: Request, msg: str = ""):
    s = config.load_settings()
    with db.session() as con:
        quotas = {p.id: enrich.quota_left(con, p) for p in enrich.PROVIDERS}
        periods = {p.id: enrich.quota_period(p) for p in enrich.PROVIDERS}
    feeds_by_key: dict = {}
    for f in FEEDS:
        if f.needs_key:
            feeds_by_key.setdefault(f.needs_key, []).append(f)
    states = {r["feed"].id: r for r in health.feeds_overview()}
    return page(
        request,
        "settings.html",
        s=s,
        services=config.SERVICES,
        enrichers=enrich.BY_ID,
        quotas=quotas,
        periods=periods,
        msg=msg,
        feeds_by_key=feeds_by_key,
        states=states,
    )


@app.post("/settings")
async def settings_save(request: Request):
    form = await request.form()
    s = config.load_settings()
    before, allow_before = dict(s["keys"]), s["allowlist_extra"]
    for k in config.PROVIDERS:
        v = (form.get(f"key_{k}") or "").strip()
        if form.get(f"clear_{k}"):
            s["keys"][k] = ""
        elif v and set(v) != {"•"}:
            s["keys"][k] = v
    s["allowlist_extra"] = [x.strip().lower() for x in (form.get("allowlist_extra") or "").splitlines() if x.strip()][
        :1000
    ]
    s["auto_enrich"] = bool(form.get("auto_enrich"))
    config.save_settings(s)
    changed = [k for k in config.PROVIDERS if s["keys"][k] != before.get(k)]
    if changed:
        # Feeds that use a new/changed key: fetch on the scheduler's next pass (within ~15 s).
        ids = [f.id for f in FEEDS if f.needs_key in changed]
        with db.session() as con:
            for fid in ids:
                con.execute(
                    """INSERT INTO feed_state(feed,last_fetch,last_error) VALUES(?,0,NULL)
                               ON CONFLICT(feed) DO UPDATE SET last_fetch=0, last_error=NULL""",
                    (fid,),
                )
                collectors.forget_version(con, fid)
        enrich.forget_failures()
    if s["allowlist_extra"] != allow_before:  # in a thread: other pages keep working meanwhile
        await run_in_threadpool(store.allowlist_changed, allow_before, s["allowlist_extra"])
    note = (
        " Feeds using the new key will download within a minute."
        if changed and any(f.needs_key in changed for f in FEEDS)
        else ""
    )
    return RedirectResponse("/settings?msg=" + quote("Saved." + note), status_code=303)


TEST_VALUES = {"ip": "8.8.8.8", "md5": "44d88612fea8a8f36de82e1278abb02f"}


@app.post("/settings/test/{pid}", response_class=HTMLResponse)
def settings_test(pid: str):
    p = enrich.BY_ID.get(pid)
    if not p:
        return HTMLResponse("unknown", status_code=404)
    t = "ip" if "ip" in p.types else "md5"
    if t not in p.types:
        return HTMLResponse("unknown", status_code=404)
    res = enrich.lookup(p, t, TEST_VALUES[t], force=True)
    st = res["state"]
    if st in ("ok", "notfound"):
        return HTMLResponse('<span class="pill v-allowlisted">Works</span>')
    if st == "nokey":
        return HTMLResponse('<span class="pill v-unknown">No key</span>')
    return HTMLResponse(f'<span class="pill v-malicious" title="{_esc(res["data"].get("_error", ""))}">Failed</span>')


def _esc(s: str) -> str:
    return (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


@app.post("/allowlist/add")
def allow_add(value: str = Form(...), back: str = Form("/")):
    s = config.load_settings()
    v, before = value.strip().lower(), list(s["allowlist_extra"])
    if v and v not in before:
        s["allowlist_extra"].append(v)
        config.save_settings(s)
        store.allowlist_changed(before, s["allowlist_extra"])
    return RedirectResponse(_safe_back(back), status_code=303)


# ---------- JSON API (used by the CLI) ----------
@app.get("/api/lookup")
def api_lookup(q: str):
    res = ioc.detect(q)
    if not res:
        return JSONResponse({"error": "not an indicator"}, status_code=400)
    t, v = res
    with db.session() as con:
        r = con.execute("SELECT * FROM indicator WHERE type=? AND value=?", (t, v)).fetchone()
        sightings = store.sightings_of(con, r["id"]) if r else []
        nets = _containing_networks(con, v) if t == "ip" else []
        asn = store.asn_for_ip(con, v) if t == "ip" else None
        cve = {}
        if t == "cve":
            cve = {
                # null: the list has not been downloaded yet, which is not the same as "not listed"
                "kev": None if (n := con.execute("SELECT sum(cve=?) FROM kev", (v,)).fetchone()[0]) is None else n > 0,
                "epss": epss.of(con, v),
            }
    return {
        "type": t,
        "value": v,
        "score": r["score"] if r else 0,
        "verdict": r["verdict"] if r else "unknown",
        "tags": json.loads(r["tags"]) if r else [],
        "networks": nets,
        "asn": asn,
        "sightings": [{**s, "detail": db.loads(s["detail"], {})} for s in sightings],
        **cve,
    }


@app.get("/partials/catchup", response_class=HTMLResponse)
def catchup_partial(request: Request, shown: int = 0):
    """Polled by the overview's catching-up banner; says "caught up" once, then stops polling."""
    return tpl.TemplateResponse(request, "_catchup.html", {"catchup": health.catch_up(), "shown": shown})


@app.get("/partials/status", response_class=HTMLResponse)
def status_partial(request: Request):
    rows = health.feeds_overview()
    bad = sum(1 for r in rows if r["status"] in ("error", "stale", "partial"))
    return tpl.TemplateResponse(
        request,
        "_status.html",
        {"bad": bad, "pending": aggregator.pending_events(), "bots": health.bot_status(), "demo": config.DEMO},
    )
