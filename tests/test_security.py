"""Security tests: hostile input must not change SQL queries or exploit the XML parser (offline, temp data)."""

import os
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET

if "THREATSIEVE_VAR" not in os.environ:
    _TMP = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
    os.environ["THREATSIEVE_VAR"] = _TMP.name

from fastapi.testclient import TestClient

from threatsieve import config, db, reports, store, web

assert "threatsieve-test-" in str(config.VAR), "tests must not run against the real var/ folder"
db.init()

SEEDED = "203.0.113.50"
# Classic payloads: each would widen or break the query if it were pasted into the SQL text.
INJECTIONS = [
    "ip' OR '1'='1",
    "' OR 1=1 --",
    "x'); DROP TABLE indicator; --",
    "' UNION SELECT name, sql, 1, 1, 1, 1, 1 FROM sqlite_master --",
]


class SqlInjectionTests(unittest.TestCase):
    """The list pages build WHERE clauses from request parameters; values must only ever be bound."""

    @classmethod
    def setUpClass(cls):
        with db.session() as con:
            t = int(time.time())
            iid = store.upsert_indicator(con, "ip", SEEDED, t)
            store.upsert_sighting(con, iid, "blocklistde-all", "attack", t, {})
            store.rescore(con, [iid])
        cls.client = TestClient(web.app, base_url="http://127.0.0.1:8800")

    def count(self):
        with db.session() as con:
            return con.execute("SELECT count(*) FROM indicator").fetchone()[0]

    def test_control_the_seeded_value_is_listed(self):
        r = self.client.get("/indicators", params={"type": "ip"})
        self.assertEqual(r.status_code, 200)
        self.assertIn(SEEDED, r.text)

    def test_filters_are_bound_not_interpolated(self):
        before = self.count()
        for payload in INJECTIONS:
            for params in ({"type": payload}, {"verdict": payload}, {"feed": payload}, {"q": payload}):
                with self.subTest(params=params):
                    r = self.client.get("/indicators", params=params)
                    self.assertEqual(r.status_code, 200)
                    # a widened query ("OR 1=1") would list the seeded indicator
                    self.assertNotIn(SEEDED, r.text)
        self.assertEqual(self.count(), before)  # nothing dropped

    def test_sort_only_accepts_known_columns(self):
        for payload in INJECTIONS + ["i.value; DELETE FROM indicator"]:
            with self.subTest(sort=payload):
                r = self.client.get("/indicators", params={"sort": payload})
                self.assertEqual(r.status_code, 200)
                self.assertIn(SEEDED, r.text)  # unknown sort falls back to the default order

    def test_report_and_kev_filters(self):
        before = self.count()
        for payload in INJECTIONS:
            for path, params in (
                ("/reports", {"source": payload}),
                ("/reports", {"q": payload}),
                ("/kev", {"q": payload}),
                ("/search", {"q": payload}),
            ):
                with self.subTest(path=path, params=params):
                    self.assertIn(self.client.get(path, params=params).status_code, (200, 303))
        self.assertEqual(self.count(), before)


class XmlParsingTests(unittest.TestCase):
    """RSS comes from the internet: entity declarations (billion laughs, XXE) are refused."""

    def test_normal_feed_parses(self):
        root = reports.parse_xml(
            b'<rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/"><channel><item>'
            b"<title>Hi &amp; bye &#x5b;x&#x5d;</title><dc:creator>A</dc:creator></item></channel></rss>"
        )
        self.assertEqual(root.find(".//title").text, "Hi & bye [x]")
        self.assertEqual(root.find(".//{http://purl.org/dc/elements/1.1/}creator").text, "A")

    def test_entity_expansion_is_refused(self):
        bomb = (
            b'<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaaaaaaaa">'
            b'<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;"><!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]>'
            b"<rss><channel><item><title>&c;</title></item></channel></rss>"
        )
        with self.assertRaises(ET.ParseError):
            reports.parse_xml(bomb)

    def test_external_entity_is_refused(self):
        xxe = (
            b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
            b"<rss><channel><item><title>&x;</title></item></channel></rss>"
        )
        with self.assertRaises(ET.ParseError):
            reports.parse_xml(xxe)


if __name__ == "__main__":
    unittest.main()
