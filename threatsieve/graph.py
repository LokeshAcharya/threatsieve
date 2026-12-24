"""Relations graph for one indicator (its 1-hop neighbourhood, plus indicators co-mentioned in reports).

Design notes (practitioner guidance on investigation graphs): keep it small to avoid a "hairball",
group neighbours by relationship, make every node a pivot, and keep a table/list as the default view.
So: a deterministic radial layout (no physics, the picture is stable between visits), at most
MAX_NODES nodes, one angular sector per relationship, verdict colour on every indicator node.
"""

from __future__ import annotations

import json
import math

from . import ioc, store

MAX_NODES = 30
PER_GROUP = 7
R1, R2 = 165, 275


def _ind(con, type_, value):
    r = con.execute(
        "SELECT type, value, score, verdict FROM indicator WHERE type=? AND value=?", (type_, value)
    ).fetchone()
    return dict(r) if r else {"type": type_, "value": value, "score": None, "verdict": "unknown"}


def neighbours(con, type_: str, value: str) -> list[dict]:
    """Groups: {"rel": label, "nodes": [ {type,value,score,verdict,kind, children:[...]} ]}."""
    groups: list[dict] = []

    def add(rel, nodes):
        nodes = [n for n in nodes if not (n.get("type") == type_ and n.get("value") == value)]
        if nodes:
            groups.append({"rel": rel, "nodes": nodes[:PER_GROUP], "more": max(0, len(nodes) - PER_GROUP)})

    row = con.execute("SELECT id, host FROM indicator WHERE type=? AND value=?", (type_, value)).fetchone()
    iid = row["id"] if row else None

    if type_ == "ip" and ":" not in value:
        info = store.asn_for_ip(con, value)
        if info:
            n = _ind(con, "asn", f"AS{info['asn']}")
            n["label"] = f"AS{info['asn']} {(info.get('name') or '')[:22]}"
            add("network owner", [n])
        lo = ioc.v4_range("ip", value)[0]
        nets = con.execute(
            """SELECT type, value, score, verdict FROM indicator WHERE type='cidr'
                              AND net_start<=? AND net_end>=? ORDER BY score DESC LIMIT 5""",
            (lo, lo),
        ).fetchall()
        add("listed network containing it", [dict(r) for r in nets])
        prefix = ".".join(value.split(".")[:3]) + "."
        same = con.execute(
            """SELECT type, value, score, verdict FROM indicator WHERE type='ip' AND value LIKE ?
                              AND value<>? ORDER BY score DESC LIMIT 12""",
            (prefix + "%", value),
        ).fetchall()
        add("same /24", [dict(r) for r in same])
    if type_ == "domain":
        urls = con.execute(
            """SELECT type, value, score, verdict FROM indicator WHERE type='url' AND (host=? OR host LIKE ?)
                              ORDER BY score DESC LIMIT 12""",
            (value, "%." + value),
        ).fetchall()
        add("URLs on this domain", [dict(r) for r in urls])
        parts = value.split(".")
        if len(parts) > 2:
            parent = ".".join(parts[-2:])
            add("parent domain", [_ind(con, "domain", parent)])
    if type_ == "url" and row and row["host"]:
        host = row["host"]
        htype = "ip" if ioc.detect(host) and ioc.detect(host)[0] == "ip" else "domain"
        add("host", [_ind(con, htype, host)])
        sib = con.execute(
            """SELECT type, value, score, verdict FROM indicator WHERE type='url' AND host=? AND value<>?
                             ORDER BY score DESC LIMIT 12""",
            (host, value),
        ).fetchall()
        add("other URLs on the host", [dict(r) for r in sib])
    if type_ == "asn":
        n = int(value[2:])
        listed = []
        for r in con.execute("SELECT start, end FROM asn_range WHERE asn=? LIMIT 300", (n,)).fetchall():
            listed += [
                dict(x)
                for x in con.execute(
                    """SELECT type, value, score, verdict FROM indicator WHERE type='ip' AND net_start BETWEEN ? AND ?
                   ORDER BY score DESC LIMIT 3""",
                    (r[0], r[1]),
                )
            ]
            if len(listed) >= 20:
                break
        add("listed IPs in this ASN", sorted(listed, key=lambda x: -(x["score"] or 0)))

    # same malware family (ThreatFox / URLhaus / MalwareBazaar / OTX name it in the sighting detail)
    if iid:
        fams = {
            json.loads(r[0]).get("malware")
            for r in con.execute("SELECT detail FROM sighting WHERE indicator_id=?", (iid,))
            if r[0] and r[0] != "{}"
        }
        for fam in [f for f in fams if f][:2]:
            sib = con.execute(
                """SELECT DISTINCT i.type, i.value, i.score, i.verdict
                   FROM sighting s JOIN indicator i ON i.id=s.indicator_id
                   WHERE json_extract(s.detail,'$.malware')=? AND i.id<>? ORDER BY i.score DESC LIMIT 10""",
                (fam, iid),
            ).fetchall()
            add(f"same malware: {fam}", [dict(r) for r in sib])

    # threat reports that mention it, and what else each report names (2nd hop)
    reps = con.execute(
        """SELECT r.id, r.title, r.link FROM report_ioc ri JOIN report r ON r.id=ri.report_id
                          WHERE ri.type=? AND ri.value=? ORDER BY r.published DESC LIMIT 4""",
        (type_, value),
    ).fetchall()
    rnodes = []
    for r in reps:
        kids = con.execute(
            """SELECT ri.type, ri.value, i.score, COALESCE(i.verdict,'unknown') AS verdict FROM report_ioc ri
                              LEFT JOIN indicator i ON i.type=ri.type AND i.value=ri.value
                              WHERE ri.report_id=? AND NOT (ri.type=? AND ri.value=?)
                              ORDER BY COALESCE(i.score,-1) DESC LIMIT 3""",
            (r["id"], type_, value),
        ).fetchall()
        rnodes.append(
            {
                "kind": "report",
                "label": r["title"],
                "href": r["link"],
                "verdict": "context",
                "children": [dict(k) for k in kids],
            }
        )
    add("threat reports", rnodes)

    # cases containing it
    cs = con.execute(
        """SELECT c.id, c.title FROM case_item i JOIN case_file c ON c.id=i.case_id
                        WHERE i.type=? AND i.value=? LIMIT 4""",
        (type_, value),
    ).fetchall()
    add("cases", [{"kind": "case", "label": c["title"], "href": f"/cases/{c['id']}", "verdict": "case"} for c in cs])
    return groups


def layout(center: dict, groups: list[dict], url_for) -> dict:
    """Assign x/y. Each group gets an angular sector sized by its node count."""
    budget = MAX_NODES
    trimmed = []
    for g in groups:
        take = g["nodes"][: max(1, min(len(g["nodes"]), budget))]
        budget -= len(take) + sum(len(n.get("children", [])) for n in take)
        trimmed.append(dict(g, nodes=take))
        if budget <= 0:
            break
    # sector size: its nodes, half-weight for 2nd-hop children, plus room for the group label
    weights = [len(g["nodes"]) + 0.5 * sum(len(n.get("children", [])) for n in g["nodes"]) + 1.2 for g in trimmed]
    total = sum(weights) or 1
    nodes, edges, labels = [], [], []
    cx = cy = 0.0
    nodes.append(dict(center, x=cx, y=cy, r=13, kind="center", label=center.get("label") or center["value"], href=None))
    a0 = -math.pi / 2
    for g, w in zip(trimmed, weights):
        span = 2 * math.pi * w / total
        n = len(g["nodes"])
        mid = a0 + span / 2
        c = math.cos(mid)
        labels.append(
            {
                "text": g["rel"] + (f" (+{g['more']})" if g.get("more") else ""),
                "x": round(c * (R1 - 58), 1),
                "y": round(math.sin(mid) * (R1 - 58) + 3, 1),
                "anchor": "start" if c > 0.35 else ("end" if c < -0.35 else "middle"),
            }
        )
        for i, node in enumerate(g["nodes"]):
            ang = a0 + span * (i + 1) / (n + 1)
            x, y = math.cos(ang) * R1, math.sin(ang) * R1
            kind = node.get("kind", "indicator")
            href = node.get("href") or url_for(node["type"], node["value"])
            label = node.get("label") or node["value"]
            nodes.append(
                {
                    "x": round(x, 1),
                    "y": round(y, 1),
                    "r": 8 if kind == "indicator" else 7,
                    "kind": kind,
                    "verdict": node.get("verdict") or "unknown",
                    "score": node.get("score"),
                    "label": label,
                    "short": _short(label),
                    "href": href,
                    "type": node.get("type", kind),
                    "anchor": "start" if math.cos(ang) > 0.2 else ("end" if math.cos(ang) < -0.2 else "middle"),
                    "dy": 0 if abs(math.cos(ang)) > 0.2 else (18 if math.sin(ang) > 0 else -12),
                }
            )
            edges.append({"x1": cx, "y1": cy, "x2": round(x, 1), "y2": round(y, 1), "hop": 1})
            kids = node.get("children", [])
            for j, k in enumerate(kids):
                ka = ang + (j - (len(kids) - 1) / 2) * min(0.16, span / max(len(kids) * (n + 1), 1))
                kx, ky = math.cos(ka) * R2, math.sin(ka) * R2
                nodes.append(
                    {
                        "x": round(kx, 1),
                        "y": round(ky, 1),
                        "r": 6,
                        "kind": "indicator",
                        "verdict": k.get("verdict") or "unknown",
                        "score": k.get("score"),
                        "label": k["value"],
                        "short": _short(k["value"], 22),
                        "href": url_for(k["type"], k["value"]),
                        "type": k["type"],
                        "anchor": "start" if math.cos(ka) > 0.2 else ("end" if math.cos(ka) < -0.2 else "middle"),
                        "dy": 0 if abs(math.cos(ka)) > 0.2 else (16 if math.sin(ka) > 0 else -11),
                    }
                )
                edges.append({"x1": round(x, 1), "y1": round(y, 1), "x2": round(kx, 1), "y2": round(ky, 1), "hop": 2})
        a0 += span
    xs = [n["x"] for n in nodes] or [0]
    ys = [n["y"] for n in nodes] or [0]
    pad_x, pad_y = 190, 40
    return {
        "nodes": nodes,
        "edges": edges,
        "labels": labels,
        "box": (min(xs) - pad_x, min(ys) - pad_y, max(xs) - min(xs) + 2 * pad_x, max(ys) - min(ys) + 2 * pad_y),
        "count": len(nodes) - 1,
    }


def _short(s: str, n: int = 28) -> str:
    return s if len(s) <= n else s[: n - 1] + "…"
