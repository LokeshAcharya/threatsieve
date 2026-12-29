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
                "href": ioc.web_link(r["link"]) or "/reports",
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


LABEL_CHAR_PX, LABEL_LINE_PX, LABEL_WRAP = 7.0, 12, 17  # .graph .grp: 10px uppercase, letter-spacing .06em
NODE_CHAR_PX = 6.4  # .graph .lbl: 11.5px IBM Plex Sans


def _stagger(nodes: list[dict]) -> None:
    """Labels above or below neighbouring dots share a line and can run into each other: move the later one
    outwards, a line at a time, until it is clear."""
    boxes = [node_label_box(n) for n in nodes]
    for i, n in enumerate(nodes):
        if n["anchor"] != "middle":
            continue
        step = 14 if n["dy"] > 0 else -14
        for _ in range(4):
            if not any(_overlap(boxes[i], b, margin=0) for j, b in enumerate(boxes) if j != i):
                break
            n["dy"] += step
            boxes[i] = node_label_box(n)


def node_label_box(n: dict) -> tuple[float, float, float, float]:
    """Box of a node's text label, matching where indicator.html draws it (12 px beside the dot)."""
    w = len(n["short"]) * NODE_CHAR_PX
    x = n["x"] + (12 if n["anchor"] == "start" else (-12 if n["anchor"] == "end" else 0))
    left = x if n["anchor"] == "start" else (x - w if n["anchor"] == "end" else x - w / 2)
    base = n["y"] + 4 + n["dy"]
    return (left, base - 11, left + w, base + 3)


def _key(node: dict) -> tuple:
    return (node.get("type") or node.get("kind"), node.get("href") or node.get("value"))


def _dedupe(center: dict, groups: list[dict]) -> list[dict]:
    """Draw every indicator once: a node already shown in an earlier group (or as a 2nd-hop child, or the
    centre itself) is left out of later groups. The list view still shows every relation."""
    seen = {(center.get("type"), center.get("value"))}
    out = []
    for g in groups:
        nodes = []
        for n in g["nodes"]:
            if _key(n) in seen:
                continue
            seen.add(_key(n))
            kids = [k for k in n.get("children", []) if _key(k) not in seen]
            seen.update(_key(k) for k in kids)
            nodes.append(dict(n, children=kids) if "children" in n else n)
        if nodes:
            out.append(dict(g, nodes=nodes))
    return out


def _wrap(text: str) -> list[str]:
    """One line, or two split at the space nearest the middle."""
    if len(text) <= LABEL_WRAP or " " not in text:
        return [text]
    mid = len(text) / 2
    cut = min((i for i, ch in enumerate(text) if ch == " "), key=lambda i: abs(i - mid))
    return [text[:cut], text[cut + 1 :]]


def label_box(x: float, y: float, anchor: str, lines: list[str]) -> tuple[float, float, float, float]:
    """(left, top, right, bottom) of a group label whose first baseline is at (x, y)."""
    w = max(len(line) for line in lines) * LABEL_CHAR_PX
    left = x if anchor == "start" else (x - w if anchor == "end" else x - w / 2)
    top = y - 9
    return (left, top, left + w, top + LABEL_LINE_PX * len(lines))


def _overlap(a, b, margin: float = 2) -> bool:
    return a[0] < b[2] + margin and b[0] < a[2] + margin and a[1] < b[3] + margin and b[1] < a[3] + margin


def _area(a, b) -> float:
    w = min(a[2], b[2]) - max(a[0], b[0])
    h = min(a[3], b[3]) - max(a[1], b[1])
    return max(0.0, w) * max(0.0, h)


def _place_label(lines, a0, span, taken, inner):
    """A spot inside the sector, inside the ring, that hits nothing already drawn; if every spot hits
    something, the one with the least overlap."""
    best, best_cost = None, None
    for d in (R1 - 58, R1 - 76, R1 - 42, R1 - 94, R1 - 30, R1 - 110, R1 - 124):
        for frac in (0.5, 0.35, 0.65, 0.2, 0.8, 0.08, 0.92):
            ang = a0 + span * frac
            c = math.cos(ang)
            x, y = c * d, math.sin(ang) * d + 3
            anchor = "start" if c > 0.35 else ("end" if c < -0.35 else "middle")
            box = label_box(x, y, anchor, lines)
            corners = [(box[0], box[1]), (box[2], box[1]), (box[0], box[3]), (box[2], box[3])]
            outside = sum(1 for cx, cy in corners if (cx * cx + cy * cy) ** 0.5 > inner)
            grown = (box[0] - 2, box[1] - 2, box[2] + 2, box[3] + 2)
            cost = sum(_area(grown, t) for t in taken) + 400 * outside
            if best_cost is None or cost < best_cost:
                best, best_cost = (round(x, 1), round(y, 1), anchor, box), cost
            if cost == 0:
                return best
    return best


def layout(center: dict, groups: list[dict], url_for) -> dict:
    """Assign x/y. Each group gets an angular sector sized by its node count."""
    groups = _dedupe(center, groups)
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
    nodes, edges, labels, sectors = [], [], [], []
    cx = cy = 0.0
    nodes.append(dict(center, x=cx, y=cy, r=13, kind="center", label=center.get("label") or center["value"], href=None))
    a0 = -math.pi / 2
    for g, w in zip(trimmed, weights):
        span = 2 * math.pi * w / total
        n = len(g["nodes"])
        sectors.append((g, a0, span))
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
            kids = node.get("children", [])
            if kids:  # its children sit further out along the same direction: label it underneath instead
                nodes[-1].update(anchor="middle", dy=20)
            edges.append({"x1": cx, "y1": cy, "x2": round(x, 1), "y2": round(y, 1), "hop": 1})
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
    _stagger(nodes[1:])
    # Group labels go last, so they can avoid every node, the centre and its label, and each other.
    center_label = nodes[0]["label"]
    taken = [(n["x"] - n["r"] - 2, n["y"] - n["r"] - 2, n["x"] + n["r"] + 2, n["y"] + n["r"] + 2) for n in nodes]
    taken += [node_label_box(n) for n in nodes[1:]]
    taken.append((-len(center_label) * 4.5, 16, len(center_label) * 4.5, 36))  # centre label, under the dot
    for g, start, span in sectors:
        text = g["rel"] + (f" (+{g['more']})" if g.get("more") else "")
        lines = _wrap(text)
        x, y, anchor, box = _place_label(lines, start, span, taken, R1 - 14)
        taken.append(box)
        labels.append({"text": text, "lines": lines, "x": x, "y": y, "anchor": anchor, "box": box})
    xs = [n["x"] for n in nodes] or [0]
    ys = [n["y"] for n in nodes] or [0]
    # room for the lowest and highest label: staggered ones sit further from their dot
    pad_x, pad_y = 190, max([40, *(abs(n["dy"]) + 12 for n in nodes[1:])])
    return {
        "nodes": nodes,
        "edges": edges,
        "labels": labels,
        "box": (min(xs) - pad_x, min(ys) - pad_y, max(xs) - min(xs) + 2 * pad_x, max(ys) - min(ys) + 2 * pad_y),
        "count": len(nodes) - 1,
    }


def _short(s: str, n: int = 28) -> str:
    return s if len(s) <= n else s[: n - 1] + "…"
