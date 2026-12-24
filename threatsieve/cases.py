"""Cases (investigations) and indicator notes.

Model follows TheHive's case: a case groups observables (indicators), keeps a timeline of analyst notes
and changes, and is closed with a resolution (resolved / false positive / duplicate). Items are stored by
(type, value), not by indicator id, so they survive when an indicator expires from the feeds.
"""

from __future__ import annotations

import json
import uuid

from . import ioc
from .db import now

STATUSES = {"open": "Open", "resolved": "Resolved", "false_positive": "False positive", "duplicate": "Duplicate"}
TLPS = ("clear", "green", "amber", "amber+strict", "red")
MAX_ITEMS = 5000


def create(con, title: str, summary: str = "", tlp: str = "amber") -> int:
    t = now()
    cur = con.execute(
        "INSERT INTO case_file(title, summary, tlp, created, updated, uuid) VALUES(?,?,?,?,?,?)",
        (
            title.strip()[:200] or "Untitled case",
            summary.strip()[:5000],
            tlp if tlp in TLPS else "amber",
            t,
            t,
            str(uuid.uuid4()),
        ),
    )
    cid = cur.lastrowid
    log(con, cid, "status", "Case opened")
    return cid


def log(con, cid: int, kind: str, text: str) -> None:
    t = now()
    con.execute("INSERT INTO case_event(case_id, ts, kind, text) VALUES(?,?,?,?)", (cid, t, kind, text[:10000]))
    con.execute("UPDATE case_file SET updated=? WHERE id=?", (t, cid))


def get(con, cid: int) -> dict | None:
    r = con.execute("SELECT * FROM case_file WHERE id=?", (cid,)).fetchone()
    return dict(r) if r else None


def all_cases(con, status: str = "") -> list[dict]:
    where, args = ("WHERE c.status=?", (status,)) if status else ("", ())
    return [
        dict(r)
        for r in con.execute(
            f"""SELECT c.*, (SELECT count(*) FROM case_item i WHERE i.case_id=c.id) AS n_items,
                   (SELECT count(*) FROM case_item i JOIN indicator d ON d.type=i.type AND d.value=i.value
                     WHERE i.case_id=c.id AND d.verdict='malicious') AS n_mal,
                   (SELECT count(*) FROM case_event e WHERE e.case_id=c.id AND e.kind='note') AS n_notes
            FROM case_file c {where} ORDER BY (c.status='open') DESC, c.updated DESC""",  # noqa: S608 - bound params only
            args,
        )
    ]


def items(con, cid: int) -> list[dict]:
    return [
        dict(r)
        for r in con.execute(
            """SELECT i.type, i.value, i.added, i.comment, d.score, d.verdict, d.tags, d.first_seen, d.last_seen,
                  (SELECT group_concat(s.feed, ' ') FROM sighting s WHERE s.indicator_id=d.id) AS feeds
           FROM case_item i LEFT JOIN indicator d ON d.type=i.type AND d.value=i.value
           WHERE i.case_id=? ORDER BY COALESCE(d.score, -1) DESC, i.added""",
            (cid,),
        )
    ]


def events(con, cid: int) -> list[dict]:
    return [
        dict(r)
        for r in con.execute(
            "SELECT id, ts, kind, text FROM case_event WHERE case_id=? ORDER BY ts DESC, id DESC", (cid,)
        )
    ]


def add_items(con, cid: int, text: str, comment: str = "") -> tuple[int, int]:
    """Extract every indicator from free text (one value, a list, or a pasted report). Returns (added, found)."""
    found = ioc.extract(text) if text.strip() else []
    single = ioc.detect(text.strip()) if text.strip() and "\n" not in text.strip() else None
    if single and single not in found:
        found.insert(0, single)
    have = con.execute("SELECT count(*) FROM case_item WHERE case_id=?", (cid,)).fetchone()[0]
    added = 0
    t = now()
    for type_, value in found[: max(0, MAX_ITEMS - have)]:
        cur = con.execute(
            "INSERT OR IGNORE INTO case_item(case_id, type, value, added, comment) VALUES(?,?,?,?,?)",
            (cid, type_, value, t, comment.strip()[:500]),
        )
        added += cur.rowcount
    if added:
        sample = ", ".join(v for _, v in found[:3]) + ("…" if len(found) > 3 else "")
        log(con, cid, "added", f"Added {added} indicator{'s' if added != 1 else ''}: {sample}")
    return added, len(found)


def remove_item(con, cid: int, type_: str, value: str) -> None:
    if con.execute("DELETE FROM case_item WHERE case_id=? AND type=? AND value=?", (cid, type_, value)).rowcount:
        log(con, cid, "removed", f"Removed {value}")


def set_status(con, cid: int, status: str, note: str = "") -> None:
    if status not in STATUSES:
        return
    old = get(con, cid)
    if not old or old["status"] == status:
        return
    con.execute("UPDATE case_file SET status=? WHERE id=?", (status, cid))
    msg = f"Status: {STATUSES[old['status']]} → {STATUSES[status]}"
    log(con, cid, "status", msg + (f". {note.strip()}" if note.strip() else ""))


def cases_with(con, type_: str, value: str) -> list[dict]:
    return [
        dict(r)
        for r in con.execute(
            """SELECT c.id, c.title, c.status FROM case_item i JOIN case_file c ON c.id=i.case_id
           WHERE i.type=? AND i.value=? ORDER BY c.updated DESC""",
            (type_, value),
        )
    ]


def open_cases(con) -> list[dict]:
    return [
        dict(r)
        for r in con.execute("SELECT id, title FROM case_file WHERE status='open' ORDER BY updated DESC LIMIT 50")
    ]


# ---------- indicator notes ----------
def notes_of(con, type_: str, value: str) -> list[dict]:
    return [
        dict(r)
        for r in con.execute("SELECT id, ts, text FROM note WHERE type=? AND value=? ORDER BY ts DESC", (type_, value))
    ]


def add_note(con, type_: str, value: str, text: str) -> None:
    if text.strip():
        con.execute(
            "INSERT INTO note(type, value, ts, text) VALUES(?,?,?,?)", (type_, value, now(), text.strip()[:10000])
        )


def delete_note(con, note_id: int) -> None:
    con.execute("DELETE FROM note WHERE id=?", (note_id,))


def export_rows(con, cid: int) -> list[dict]:
    """Rows for the existing exporters (score/verdict/tags may be missing for values not in any feed)."""
    out = []
    for r in items(con, cid):
        out.append(
            {
                "type": r["type"],
                "value": r["value"],
                "score": r["score"] or 0,
                "verdict": r["verdict"] or "unknown",
                "tags": r["tags"] or "[]",
                "first_seen": r["first_seen"] or r["added"],
                "last_seen": r["last_seen"] or r["added"],
                "comment": r["comment"],
                "feeds": r["feeds"] or "",
            }
        )
    return out


def summary_counts(rows: list[dict]) -> dict:
    out: dict = {}
    for r in rows:
        v = r.get("verdict") or "not in feeds"
        out[v] = out.get(v, 0) + 1
    return out


def dumps(x) -> str:
    return json.dumps(x, ensure_ascii=False)
