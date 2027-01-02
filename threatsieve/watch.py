"""The watchlist: the user's own addresses, networks and names, matched against the stored indicators."""

from __future__ import annotations

from . import ioc, store


def matches(con, limit: int | None = None) -> list[dict]:
    """Each watched entry with the indicators that hit it. With a limit: only entries with hits, at most so many."""
    out = []
    for w in con.execute("SELECT * FROM watch ORDER BY added DESC").fetchall():
        if w["type"] == "ip":
            hits = _find(con, "type='ip' AND value=?", w["value"])
            hits += [n for n in store.containing_networks(con, w["value"]) if n["score"] > 0]
        elif w["type"] == "cidr":
            start, end = ioc.v4_range("cidr", w["value"])
            hits = [] if start is None else _find(con, "type='ip' AND net_start BETWEEN ? AND ?", start, end)
        elif w["type"] in ("domain", "url"):
            d = w["value"] if w["type"] == "domain" else ioc.url_host(w["value"])
            where = "((type='domain' AND (value=? OR value LIKE ?)) OR (type='url' AND (host=? OR host LIKE ?)))"
            hits = _find(con, where, d, "%." + d, d, "%." + d)
        else:
            hits = _find(con, "type=? AND value=?", w["type"], w["value"])
        if hits or limit is None:
            out.append({"w": dict(w), "hits": hits})
        if limit and len(out) >= limit:
            break
    return out


def _find(con, where: str, *args) -> list[dict]:
    return [
        dict(r)
        for r in con.execute(
            f"""SELECT id,type,value,score,verdict FROM indicator WHERE {where} AND score>0
                ORDER BY score DESC LIMIT 50""",  # noqa: S608 - bound params only
            args,
        )
    ]
