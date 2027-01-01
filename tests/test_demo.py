"""Demo data: only reserved documentation values, no real publishers, deterministic, isolated (offline)."""

import contextlib
import io
import ipaddress
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

if "THREATSIEVE_VAR" not in os.environ:
    _TMP = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
    os.environ["THREATSIEVE_VAR"] = _TMP.name

from threatsieve import cli, config, db, demo, enrich, ioc

assert "threatsieve-test-" in str(config.VAR), "tests must not run against the real var/ folder"

NOW = 1_798_000_000
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
DOC_DOMAINS = ("example.com", "example.net", "example.org")


def fresh_db(tmp: str):
    con = db.connect(Path(tmp) / "demo.db")
    con.executescript(db.SCHEMA)
    return con


def seeded(tmp: str):
    con = fresh_db(tmp)
    demo.seed(con, now=NOW)
    return con


def is_doc_name(host: str) -> bool:
    return any(host == d or host.endswith("." + d) for d in DOC_DOMAINS)


class DemoDataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.con = seeded(cls._tmp.name)

    @classmethod
    def tearDownClass(cls):
        cls.con.close()
        cls._tmp.cleanup()

    def test_only_reserved_documentation_values(self):
        hashes = {demo.demo_hash(n) for n in range(1, 100)}
        for t, v in self.con.execute("SELECT type, value FROM indicator"):
            with self.subTest(type=t, value=v):
                if t in ("ip", "cidr"):
                    net = ipaddress.ip_network(v, strict=False)
                    self.assertTrue(any(net.subnet_of(d) for d in DOC_NETS if d.version == net.version))
                elif t == "domain":
                    self.assertTrue(is_doc_name(v))
                elif t == "url":
                    self.assertTrue(is_doc_name(ioc.url_host(v)))
                elif t == "asn":
                    self.assertTrue(64496 <= int(v[2:]) <= 64511)
                elif t == "sha256":
                    self.assertIn(v, hashes)
                else:
                    self.fail(f"unexpected type {t}")

    def test_reports_are_never_credited_to_real_publishers(self):
        rows = self.con.execute("SELECT source, link FROM report").fetchall()
        self.assertTrue(rows)
        for source, link in rows:
            self.assertEqual(source, demo.SOURCE)
            self.assertTrue(is_doc_name(ioc.url_host(link)))
        for (detail,) in self.con.execute("SELECT detail FROM sighting WHERE feed='blog-reports'"):
            self.assertIn(demo.SOURCE_NAME, detail)

    def test_exploited_cves_are_complete(self):
        rows = self.con.execute("SELECT kev.*, chance FROM kev LEFT JOIN epss USING(cve)").fetchall()
        self.assertGreater(len(rows), 5)
        for r in rows:
            self.assertEqual([k for k in r.keys() if r[k] in (None, "")], [], r["cve"])  # noqa: SIM118 - sqlite3.Row
        records = self.con.execute(
            "SELECT value, data FROM enrichment WHERE provider='circl' AND type='cve'"
        ).fetchall()
        self.assertEqual({r["value"] for r in records}, {r["cve"] for r in rows})
        for r in records:
            data = json.loads(r["data"])
            self.assertTrue(data["description"] and data["scores"] and data["_state"] == "ok", r["value"])

    def test_the_story_scores_as_intended(self):
        v = dict(self.con.execute("SELECT value, verdict FROM indicator").fetchall())
        self.assertEqual(v["login-northwind.example.com"], "malicious")
        self.assertEqual(v["198.51.100.23"], "malicious")
        self.assertEqual(v["www.example.com"], "allowlisted")  # top site capped
        self.assertNotEqual(v["198.51.100.77"], "malicious")  # retired C2 faded
        statuses = {r[0] for r in self.con.execute("SELECT status FROM case_file")}
        self.assertEqual(statuses, {"open", "resolved", "false_positive"})

    def test_scores_do_not_depend_on_todays_date(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch("threatsieve.store._now", lambda: NOW + 60 * 86400):
            later = seeded(tmp)
            q = "SELECT type, value, score, verdict FROM indicator ORDER BY type, value"
            self.assertEqual([tuple(r) for r in later.execute(q)], [tuple(r) for r in self.con.execute(q)])
            later.close()

    def test_deterministic(self):
        with tempfile.TemporaryDirectory() as tmp:
            other = seeded(tmp)
            q = "SELECT type, value, score, verdict FROM indicator ORDER BY type, value"
            self.assertEqual(other.execute(q).fetchall(), self.con.execute(q).fetchall())
            other.close()

    def test_refuses_a_database_that_has_data(self):
        with self.assertRaises(RuntimeError):
            demo.seed(self.con, now=NOW)

    def test_demo_graph_labels_are_clear(self):
        """The README screenshot's graph: no group label on top of a node, a node label or another label."""
        from threatsieve import graph

        groups = graph.neighbours(self.con, "ip", "198.51.100.23")
        g = graph.layout({"type": "ip", "value": "198.51.100.23", "verdict": "malicious"}, groups, lambda t, v: v)
        hrefs = [n["href"] for n in g["nodes"][1:]]
        self.assertEqual(len(hrefs), len(set(hrefs)))
        names = [graph.node_label_box(n) for n in g["nodes"][1:]]
        for i, a in enumerate(names):  # nor one node's name on another's
            self.assertFalse([b for b in names[i + 1 :] if graph._overlap(a, b, margin=0)])
        things = [(n["x"] - n["r"], n["y"] - n["r"], n["x"] + n["r"], n["y"] + n["r"]) for n in g["nodes"]]
        things += [graph.node_label_box(n) for n in g["nodes"][1:]]
        boxes = [lab["box"] for lab in g["labels"]]
        for i, a in enumerate(boxes):
            for b in boxes[i + 1 :] + things:
                with self.subTest(label=g["labels"][i]["text"], other=b):
                    self.assertFalse(graph._overlap(a, b, margin=0))


class DemoModeTests(unittest.TestCase):
    def test_lookups_are_off(self):
        with mock.patch.object(config, "DEMO", True):
            res = enrich.lookup(enrich.BY_ID["internetdb"], "ip", "198.51.100.23", force=True)
        self.assertEqual(res["state"], "error")
        self.assertIn("demo mode", res["data"]["_error"])

    def test_seed_command_refuses_the_real_data_folder(self):
        with (
            tempfile.TemporaryDirectory() as root,
            mock.patch.object(config, "ROOT", Path(root)),
            mock.patch.object(config, "VAR", Path(root) / "var"),
        ):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(cli.cmd_demo_seed(), 2)
            self.assertIn("Refusing", out.getvalue())
            self.assertFalse((Path(root) / "var").exists())  # refused before creating anything


if __name__ == "__main__":
    unittest.main()
