"""Tests for cases, notes, score history, the relations graph and the MISP feed (offline, temp data folder)."""

import hashlib
import json
import os
import tempfile
import time
import unittest

if "THREATSIEVE_VAR" not in os.environ:
    _TMP = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
    os.environ["THREATSIEVE_VAR"] = _TMP.name

from threatsieve import cases, config, db, graph, misp, store

assert "threatsieve-test-" in str(config.VAR), "tests must not run against the real var/ folder"
db.init()


def _seed(con, type_, value, feed="blocklistde-all", category="attack", t=None):
    t = t or int(time.time())
    iid = store.upsert_indicator(con, type_, value, t)
    store.upsert_sighting(con, iid, feed, category, t, {})
    store.rescore(con, [iid])
    return iid


class CaseTests(unittest.TestCase):
    def test_case_lifecycle(self):
        with db.session() as con:
            cid = cases.create(con, "Phish wave", "summary", "amber")
            added, found = cases.add_items(
                con, cid, "from hxxps://bad-login[.]com/x and 203.0.113.9, again 203.0.113.9"
            )
            self.assertEqual((added, found), (2, 2))
            self.assertEqual(cases.add_items(con, cid, "203.0.113.9")[0], 0)  # duplicates ignored
            cases.log(con, cid, "note", "checked proxy logs")
            cases.set_status(con, cid, "false_positive", "test traffic")
            c = cases.get(con, cid)
            self.assertEqual(c["status"], "false_positive")
            kinds = [e["kind"] for e in cases.events(con, cid)]
            self.assertEqual(kinds[0], "status")
            self.assertIn("note", kinds)
            self.assertEqual(
                {(r["type"], r["value"]) for r in cases.export_rows(con, cid)},
                {("url", "https://bad-login.com/x"), ("ip", "203.0.113.9")},
            )
            self.assertEqual(cases.cases_with(con, "ip", "203.0.113.9")[0]["id"], cid)
            cases.remove_item(con, cid, "ip", "203.0.113.9")
            self.assertEqual(len(cases.items(con, cid)), 1)

    def test_notes(self):
        with db.session() as con:
            cases.add_note(con, "ip", "198.51.100.7", "seen in auth.log")
            cases.add_note(con, "ip", "198.51.100.7", "   ")  # blank ignored
            notes = cases.notes_of(con, "ip", "198.51.100.7")
            self.assertEqual([n["text"] for n in notes], ["seen in auth.log"])
            cases.delete_note(con, notes[0]["id"])
            self.assertEqual(cases.notes_of(con, "ip", "198.51.100.7"), [])


class HistoryTests(unittest.TestCase):
    def test_verdict_change_is_recorded_once(self):
        with db.session() as con:
            iid = _seed(con, "ip", "192.0.2.77", feed="spamhaus-drop", category="bad-network")
            h = store.history_of(con, iid)
            self.assertEqual(len(h), 1)
            self.assertNotEqual(h[0]["verdict"], "unknown")
            store.rescore(con, [iid])  # nothing changed → no new row
            self.assertEqual(len(store.history_of(con, iid)), 1)


class GraphTests(unittest.TestCase):
    def test_neighbours_and_layout(self):
        with db.session() as con:
            for last in (10, 11, 12):
                _seed(con, "ip", f"198.51.100.{last}")
            groups = graph.neighbours(con, "ip", "198.51.100.10")
            same = [g for g in groups if g["rel"] == "same /24"]
            self.assertEqual({n["value"] for n in same[0]["nodes"]}, {"198.51.100.11", "198.51.100.12"})
            g = graph.layout(
                {"type": "ip", "value": "198.51.100.10", "verdict": "malicious", "score": 80},
                groups,
                lambda t, v: f"/i/{t}/{v}",
            )
            self.assertEqual(g["nodes"][0]["kind"], "center")
            self.assertEqual(g["count"], len(g["nodes"]) - 1)
            self.assertLessEqual(g["count"], graph.MAX_NODES)
            for n in g["nodes"][1:]:  # all on the first ring
                self.assertAlmostEqual((n["x"] ** 2 + n["y"] ** 2) ** 0.5, graph.R1, delta=1)

    def test_layout_caps_nodes(self):
        groups = [
            {
                "rel": f"g{i}",
                "more": 0,
                "nodes": [{"type": "ip", "value": f"10.0.{i}.{j}", "score": 1, "verdict": "low"} for j in range(7)],
            }
            for i in range(10)
        ]
        g = graph.layout({"type": "ip", "value": "10.9.9.9", "verdict": "low"}, groups, lambda t, v: "#")
        self.assertLessEqual(g["count"], graph.MAX_NODES + graph.PER_GROUP)

    def test_long_names_do_not_overlap(self):
        def hashes(count):
            return [
                {"type": "sha256", "value": f"{i:02x}" * 32, "score": 50, "verdict": "low"} for i in range(1, count + 1)
            ]

        report = {"kind": "report", "type": "report", "value": "r", "label": "Report", "children": hashes(3)}
        for count, nodes in [(1, [report])] + [(n, hashes(n)) for n in range(2, 25)]:
            groups = [{"rel": "same malware", "more": 0, "nodes": nodes}]
            g = graph.layout({"type": "ip", "value": "192.0.2.1", "verdict": "low"}, groups, lambda t, v: v)
            boxes = [graph.node_label_box(n) for n in g["nodes"][1:]]
            _, top, _, height = g["box"]
            with self.subTest(nodes=count):
                for i, a in enumerate(boxes):
                    self.assertFalse([b for b in boxes[i + 1 :] if graph._overlap(a, b, margin=0)])
                    self.assertGreaterEqual(a[1], top)
                    self.assertLessEqual(a[3], top + height)

    def test_each_indicator_is_drawn_once(self):
        def ip(v):
            return {"type": "ip", "value": v, "score": 80, "verdict": "malicious"}

        groups = [
            {"rel": "same /24", "more": 0, "nodes": [ip("198.51.100.24"), ip("198.51.100.25"), ip("198.51.100.9")]},
            {"rel": "same malware: demoloader", "more": 0, "nodes": [ip("198.51.100.24"), ip("198.51.100.25")]},
            {"rel": "listed IPs in this ASN", "more": 0, "nodes": [ip("198.51.100.23")]},  # the centre itself
        ]
        g = graph.layout({"type": "ip", "value": "198.51.100.23", "verdict": "malicious"}, groups, lambda t, v: v)
        hrefs = [n["href"] for n in g["nodes"][1:]]
        self.assertEqual(sorted(hrefs), ["198.51.100.24", "198.51.100.25", "198.51.100.9"])
        self.assertEqual([lab["text"] for lab in g["labels"]], ["same /24"])  # emptied groups are dropped

    def test_group_labels_do_not_overlap(self):
        names = [
            "network owner",
            "listed network containing it",
            "same /24",
            "listed IPs in this ASN",
            "same malware: demoloader",
            "threat reports",
            "cases",
            "other URLs on the host",
        ]
        groups = [
            {
                "rel": name,
                "more": 0,
                "nodes": [
                    {"type": "ip", "value": f"203.0.113.{i * 10 + j}", "score": 50, "verdict": "suspicious"}
                    for j in range(1 + i % 4)
                ],
            }
            for i, name in enumerate(names)
        ]
        g = graph.layout({"type": "ip", "value": "198.51.100.23", "verdict": "malicious"}, groups, lambda t, v: v)
        boxes = [lab["box"] for lab in g["labels"]]
        dots = [(n["x"] - n["r"], n["y"] - n["r"], n["x"] + n["r"], n["y"] + n["r"]) for n in g["nodes"]]
        for i, a in enumerate(boxes):
            for b in boxes[i + 1 :] + dots:
                with self.subTest(label=g["labels"][i]["text"], other=b):
                    self.assertFalse(graph._overlap(a, b, margin=0))


class MispTests(unittest.TestCase):
    """Field sets follow PyMISP MISPEvent/MISPAttribute._fields_for_feed and MISPEvent.manifest."""

    def test_event_shape_and_meta(self):
        rows = [
            {
                "type": "ip",
                "value": "203.0.113.5",
                "score": 90,
                "verdict": "malicious",
                "tags": '["bruteforce"]',
                "first_seen": 1_800_000_000,
                "last_seen": 1_800_000_500,
            },
            {
                "type": "ip",
                "value": "203.0.113.6",
                "score": 90,
                "verdict": "malicious",
                "tags": '["c2"]',
                "first_seen": 1_800_000_000,
                "last_seen": 1_800_000_600,
            },
            {
                "type": "cve",
                "value": "CVE-2024-3400",
                "score": 50,
                "verdict": "suspicious",
                "tags": "[]",
                "first_seen": 1_800_000_000,
                "last_seen": 1_800_000_000,
            },
        ]
        ev = misp.event("t", "test", "2027-01-15", rows)
        e = ev["Event"]
        self.assertEqual(
            set(e) - {"Orgc", "Tag", "Attribute"},
            {
                "uuid",
                "info",
                "threat_level_id",
                "analysis",
                "timestamp",
                "publish_timestamp",
                "published",
                "date",
                "extends_uuid",
                "protected",
            },
        )
        self.assertIsInstance(e["timestamp"], str)  # ints are strings in events
        self.assertEqual(e["timestamp"], "1800000600")
        types = {a["value"]: (a["type"], a["category"], a["to_ids"]) for a in e["Attribute"]}
        self.assertEqual(types["203.0.113.5"], ("ip-src", "Network activity", True))  # attacker
        self.assertEqual(types["203.0.113.6"], ("ip-dst", "Network activity", True))  # C2 infrastructure
        self.assertEqual(types["CVE-2024-3400"], ("vulnerability", "External analysis", False))
        self.assertNotIn("Tag", next(a for a in e["Attribute"] if a["value"] == "CVE-2024-3400"))
        m = misp.manifest_entry(ev)[e["uuid"]]
        self.assertEqual(set(m), {"Orgc", "Tag", "info", "date", "analysis", "threat_level_id", "timestamp"})
        self.assertIsInstance(m["timestamp"], int)  # ints in the manifest
        md5 = hashlib.md5(b"203.0.113.5", usedforsecurity=False).hexdigest()
        self.assertIn(f"{md5},{e['uuid']}", misp.hash_lines(ev))
        # stable ids: the same input gives the same uuids (MISP updates instead of duplicating)
        self.assertEqual(misp.event("t", "test", "2027-01-15", rows)["Event"]["uuid"], e["uuid"])

    def test_feed_snapshot_is_consistent(self):
        with db.session() as con:
            _seed(con, "ip", "192.0.2.200", feed="spamhaus-drop", category="bad-network")
            manifest, hashes, events = misp.feed_snapshot(con, 2, 0)
        self.assertEqual(set(manifest), set(events))
        self.assertEqual({h.split(",")[1] for h in hashes}, set(events))
        n_attr = sum(len(e["Event"]["Attribute"]) for e in events.values())
        self.assertEqual(len(hashes), n_attr)
        json.dumps(events)  # serialisable


if __name__ == "__main__":
    unittest.main()


class ReportFilterTests(unittest.TestCase):
    """Reference links and benign values in threat reports must not become indicators."""

    def _extract(self, text):
        from threatsieve import reports

        return reports.extract_iocs(text, "blog.example-vendor.com", lambda h: False)

    def test_reference_links_and_section_end(self):
        filler = "intro text\n" * 200
        text = (
            "The actor exploited CVE-2025-55182 in the web app.\n" + filler + "Indicators of compromise\n"
            "45.9.148.50\nhttps://evil-download.top/payload.bin\n"
            "https://github.com/someone/loader/archive/refs/heads/main.zip\n"
            "https://attack.mitre.org/techniques/T1059/001/\n"
            "References\n"
            "https://nvd.nist.gov/vuln/detail/CVE-2025-55182\n"
            "45.9.148.99 is cited here as a reference\n"
            "Sandbox run: hxxps://tria[.]ge/241201-abc\n"
        )
        got = {v for _, v in self._extract(text)}
        self.assertIn("45.9.148.50", got)
        self.assertIn("https://evil-download.top/payload.bin", got)
        self.assertIn("https://github.com/someone/loader/archive/refs/heads/main.zip", got)  # payload on a code host
        self.assertNotIn("https://attack.mitre.org/techniques/T1059/001/", got)  # reference site
        self.assertNotIn("https://nvd.nist.gov/vuln/detail/CVE-2025-55182", got)
        self.assertNotIn("45.9.148.99", got)  # after "References"
        self.assertFalse(any("tria.ge" in v for v in got))  # defanged reference
        self.assertIn("CVE-2025-55182", got)  # CVE ids are kept, shown apart from IOCs

    def test_benign_hashes_dropped(self):
        empty_md5 = "d41d8cd98f00b204e9800998ecf8427e"
        got = {v for _, v in self._extract(f"hash {empty_md5} and 0123456789abcdef0123456789abcdef")}
        self.assertNotIn(empty_md5, got)
        self.assertIn("0123456789abcdef0123456789abcdef", got)


class CertWatchBrandTests(unittest.TestCase):
    def test_brand_owned(self):
        from threatsieve import certwatch

        with db.session() as con:
            con.execute("INSERT OR REPLACE INTO allow_domain(domain, rank, list) VALUES('microsoft.com', 20, 'tranco')")
            con.execute("INSERT OR REPLACE INTO allow_domain(domain, rank, list) VALUES('github.io', 900, 'tranco')")
            self.assertTrue(certwatch.brand_owned(con, "zb0.fabric.microsoft.com"))
            self.assertFalse(certwatch.brand_owned(con, "microsoft-verify-login.com"))
            self.assertFalse(certwatch.brand_owned(con, "microsoft-login.github.io"))  # shared hosting (PSL)
            self.assertFalse(certwatch.record(con, "zb0.fabric.microsoft.com", "microsoft"))
