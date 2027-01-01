"""CVE records from CIRCL: reading them, showing them, and staying useful when CIRCL does not answer (offline).

tests/fixtures/circl.json holds real answers of /api/vulnerability/<CVE> fetched on 2027-01-01, cut down to fewer
links, products and shorter texts. The licence of CVE records is in the file.
"""

import copy
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

if "THREATSIEVE_VAR" not in os.environ:
    _TMP = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
    os.environ["THREATSIEVE_VAR"] = _TMP.name

from fastapi.testclient import TestClient

from threatsieve import config, cverecord, db, enrich, web

assert "threatsieve-test-" in str(config.VAR), "tests must not run against the real var/ folder"
db.init()

FX = json.loads((Path(__file__).parent / "fixtures" / "circl.json").read_text())
PANOS, LOG4J, MOVEIT, LINUX, WITHDRAWN = (c for c in FX if c.startswith("CVE-"))
CIRCL = enrich.BY_ID["circl"]


def read(cve):
    return cverecord.summary(copy.deepcopy(FX[cve]), cve)


def record(**cna):
    """A record with one vendor part, for the cases the saved answers do not have."""
    return {
        "cveMetadata": {"cveId": "CVE-2099-0001", "state": "PUBLISHED", "assignerShortName": "example"},
        "containers": {"cna": cna},
    }


def versions(default=None, *entries):
    product = {"vendor": "Example", "product": "App", "versions": list(entries)}
    if default:
        product["defaultStatus"] = default
    return cverecord.summary(record(affected=[product]), "CVE-2099-0001")["products"]


class ReadTests(unittest.TestCase):
    def test_a_complete_record(self):
        r = read(PANOS)
        self.assertEqual(r["title"][:6], "PAN-OS")
        self.assertTrue(r["description"].startswith("A command injection"))
        self.assertEqual((r["publisher"], r["published"]), ("palo alto", "2024-04-12"))
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
        self.assertEqual(
            r["scores"], [{"score": 10.0, "label": "Critical", "version": "3.1", "vector": vector, "by": "palo alto"}]
        )
        self.assertEqual(
            r["products"][0]["versions"],
            ["10.2.0 before 10.2.9-h1", "11.0.0 before 11.0.4-h1", "11.1.0 before 11.1.2-h3"],
        )
        self.assertEqual(
            r["assessment"],
            {"exploitation": "active", "automatable": "yes", "impact": "total", "date": "2024-04-17"},
        )
        self.assertEqual(
            r["links"][0], {"url": "https://security.paloaltonetworks.com/CVE-2024-3400", "kind": "vendor advisory"}
        )
        self.assertNotIn("known-exploited", json.dumps(r["links"]))  # CISA's list has its own panel

    def test_cisa_fills_what_the_publisher_left_out(self):
        self.assertEqual([(s["score"], s["by"]) for s in read(LOG4J)["scores"]], [(10.0, "CISA")])
        r = read(LOG4J)["links"]  # its own page has no kind; the advisories of distributions do
        self.assertEqual(r[0], {"url": "https://logging.apache.org/log4j/2.x/security.html", "kind": ""})
        r = read(MOVEIT)  # the publisher wrote "n/a" for vendor, product and version
        self.assertEqual((r["products_by"], r["products"][0]["product"]), ("CISA", "moveit_transfer"))

    def test_a_range_with_fixes_in_between(self):
        text = read(LOG4J)["products"][0]["versions"][0]
        self.assertTrue(text.startswith("2.0-beta9 and later (fixed in 2.3.1; affected again from 2.4; fixed in"), text)

    def test_all_versions_but_some(self):
        """Linux names the versions that are safe. Showing only "4.14" as affected would be wrong."""
        r = read(LINUX)
        p = r["products"][0]
        self.assertEqual(p["versions"], [])
        self.assertEqual(p["except"][:2], ["before 4.14", "5.10.254 through 5.10.*"])
        self.assertEqual(p["except"][-1], "7.0 and later")
        self.assertEqual(set(r["suppliers"]), {"siemens", "redhat"})

    def test_withdrawn_and_unknown(self):
        r = read(WITHDRAWN)
        self.assertIn("duplicate of CVE-2023-4206", r["withdrawn"])
        self.assertEqual((r["description"], r["scores"], r["products"]), ("", [], []))
        self.assertEqual(cverecord.summary({}, "CVE-2099-0001"), {})

    def test_version_wording(self):
        hit = {"status": "affected"}
        for entry, text in (
            ({"version": "1.2"}, ["1.2"]),
            ({"version": "0", "lessThan": "2.0"}, ["before 2.0"]),
            ({"version": "0", "lessThanOrEqual": "2.0"}, ["through 2.0"]),
            ({"version": "1.0", "lessThanOrEqual": "2.0"}, ["1.0 through 2.0"]),
            ({"version": "1.0", "lessThanOrEqual": "1.0"}, ["1.0"]),
            ({"version": "1.0", "lessThan": "*"}, ["1.0 and later"]),
            ({"version": "0", "lessThan": "*"}, ["all versions"]),
            ({"version": "*"}, ["all versions"]),
            ({"version": "n/a"}, []),
        ):
            self.assertEqual(versions("unaffected", {**entry, **hit})[0]["versions"], text, entry)
        self.assertEqual(versions("affected")[0]["versions"], ["all versions"])
        self.assertEqual(versions("unaffected"), [])  # listed to say that it is not affected
        self.assertEqual(versions("unaffected", {"version": "9", "status": "unaffected"}), [])

    def test_the_newest_cvss_version_and_the_worst_case_count(self):
        v2, v3 = {"baseScore": 7.5}, {"baseScore": 6.1, "vectorString": "a"}
        r = cverecord.summary(
            record(metrics=[{"cvssV2_0": v2}, {"cvssV3_1": {"baseScore": 3.9}}, {"cvssV3_1": v3}]), "CVE-2099-0001"
        )
        self.assertEqual([(s["score"], s["label"], s["version"]) for s in r["scores"]], [(6.1, "Medium", "3.1")])
        r = cverecord.summary(record(metrics=[{"cvssV2_0": v2}]), "CVE-2099-0001")
        self.assertEqual(r["scores"][0]["label"], "")  # version 2 has no names for its scores
        for score, name in ((0, "None"), (0.1, "Low"), (4, "Medium"), (7, "High"), (8.9, "High"), (9, "Critical")):
            self.assertEqual(cverecord.label(score), name)

    def test_parts_of_the_wrong_type_count_as_missing(self):
        for junk in (None, 7, "x", [], {}, [None], ["x"], [{}], [[1]], {"a": 1}):
            names = ("title", "descriptions", "affected", "metrics", "references", "problemTypes", "providerMetadata")
            bad = record(**dict.fromkeys(names, junk))
            bad["containers"]["adp"] = [junk, {"providerMetadata": {"shortName": "CISA-ADP"}, "metrics": junk}]
            with self.subTest(junk=junk):
                r = cverecord.summary(bad, "CVE-2099-0001")
                self.assertEqual((r["scores"], r["products"], r["links"]), ([], [], []))
        for wrong in ([], "x", {"message": "busy"}, FX[PANOS]):
            with self.subTest(wrong=str(wrong)[:20]), self.assertRaises(ValueError):
                cverecord.summary(wrong, "CVE-2099-0001")

    def test_only_web_links(self):
        refs = [{"url": u} for u in ("javascript:alert(1)", "ftp://example.com/", "https://example.com/a", 5, None)]
        r = cverecord.summary(record(references=refs), "CVE-2099-0001")
        self.assertEqual([x["url"] for x in r["links"]], ["https://example.com/a"])


class Base(unittest.TestCase):
    def setUp(self):
        self.clean()
        self.addCleanup(self.clean)
        self.client = TestClient(web.app, base_url="http://127.0.0.1:8800", headers={"Origin": "http://127.0.0.1:8800"})
        self.asked, self.answer = [], (200, {})

    def clean(self):
        enrich.forget_failures()
        enrich._recent.clear()
        with db.session() as con:
            for sql in ("DELETE FROM enrichment", "DELETE FROM quota", "DELETE FROM kev"):
                con.execute(sql)

    def post(self, cve, refresh=False):
        test = self

        class Client:
            def __init__(self, **kw): ...
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def get(self, url, **kw):
                test.asked.append((url, kw))
                status, body = test.answer

                class R:
                    status_code = status

                    def json(self):
                        if isinstance(body, str):
                            return json.loads(body)
                        return copy.deepcopy(body)

                return R()

        with mock.patch.object(enrich.httpx, "Client", Client):
            return self.client.post(f"/enrich/circl/cve/{cve}{'?refresh=1' if refresh else ''}")

    def page(self, cve):
        return self.client.get(f"/i/cve/{cve}").text


class PageTests(Base):
    def test_the_page_asks_once_and_then_shows_the_stored_record(self):
        self.assertIn('hx-post="/enrich/circl/cve/CVE-2024-3400" hx-trigger="load"', self.page(PANOS))
        self.answer = (200, FX[PANOS])
        part = self.post(PANOS).text
        url, sent = self.asked[0]
        self.assertEqual(url, "https://vulnerability.circl.lu/api/vulnerability/CVE-2024-3400")
        self.assertIn("(+https://github.com/LokeshAcharya/threatsieve)", sent["headers"]["User-Agent"])
        for html in (part, self.page(PANOS)):
            self.assertIn("10.0 Critical</span> CVSS 3.1 by palo alto", html)
            self.assertIn("10.2.0 before 10.2.9-h1, 11.0.0 before", html)
            self.assertIn("exploited; attacks can be automated; total technical impact", html)
            self.assertNotIn('hx-trigger="load" hx-swap="outerHTML">\n  <div class="panel-head"><h2>About', html)
        self.post(PANOS)
        self.assertEqual(len(self.asked), 1)
        self.assertNotIn('id="card-circl"', self.page(PANOS))

    def test_nothing_is_sent_when_automatic_lookups_are_off(self):
        with mock.patch.object(config, "load_settings", lambda: {**config.DEFAULT_SETTINGS, "auto_enrich": False}):
            page = self.page(PANOS)
        part = page[page.index('id="cve-record"') :][:1500]
        self.assertNotIn('hx-trigger="load"', part)
        self.assertIn("Getting them sends this CVE number there", part)

    def test_linux_withdrawn_and_unknown(self):
        self.answer = (200, FX[LINUX])
        self.assertIn("every version except: before 4.14, 5.10.254 through 5.10.*", self.post(LINUX).text)
        self.answer = (200, FX[WITHDRAWN])
        self.assertIn("This CVE was withdrawn.", self.post(WITHDRAWN).text)
        self.answer = (200, {})
        self.assertIn("CIRCL has no record of this number", self.post("CVE-2099-0001").text)
        self.assertIn("CIRCL has no record of this number", self.page("CVE-2099-0001"))

    def test_a_failure_keeps_the_older_answer(self):
        self.answer = (200, FX[PANOS])
        self.post(PANOS)
        for answer, text in (
            ((500, {}), "HTTP 500"),
            ((200, "<html>"), "not a CVE record"),
            ((200, FX[LOG4J]), "not a CVE record"),
            ((429, {}), "Rate limited"),
        ):
            self.answer = answer
            html = self.post(PANOS, refresh=True).text
            self.assertIn("Could not get it again: ", html)
            self.assertIn(text, html)
            self.assertIn("10.0 Critical", html)
        enrich.forget_failures()
        self.answer = (500, {})
        html = self.post("CVE-2099-0001").text
        self.assertIn("HTTP 500", html)
        self.assertNotIn("no record of this number", html)

    def test_only_a_cve_number_reaches_the_address(self):
        self.answer = (200, FX[PANOS])
        for value in ("../browse/vendors", "CVE-2024-3400/../x", "CVE-2024-3400%3Fx=1"):
            self.post(value)
        self.assertEqual(self.asked, [])

    def test_text_from_the_record_stays_text(self):
        bad = copy.deepcopy(FX[PANOS])
        cna = bad["containers"]["cna"]
        cna["title"] = cna["descriptions"][0]["value"] = cna["affected"][0]["product"] = "<script>alert(1)</script>"
        self.answer = (200, bad)
        html = self.post(PANOS).text
        self.assertNotIn("<script>alert", html)
        self.assertEqual(html.count("&lt;script&gt;alert(1)"), 3)

    def test_long_lists_are_folded(self):
        many = copy.deepcopy(FX[PANOS])
        one = {"status": "affected"}
        many["containers"]["cna"]["affected"] = [
            {
                "vendor": "Example",
                "product": f"App {n}",
                "versions": [{"version": f"{n}.{i}", **one} for i in range(20)],
            }
            for n in range(150)
        ]
        self.answer = (200, many)
        html = self.post(PANOS).text
        self.assertIn("1.6, 1.7<details><summary>12 more</summary>1.8, 1.9", html)
        self.assertIn("<summary>144 more products</summary>", html)
        self.assertIn("The first 100 are shown", html)
        self.assertEqual(len(re.findall(r"<b>App \d+</b>", html)), 100)

    def test_it_does_not_touch_the_verdict(self):
        before = self.client.get(f"/api/lookup?q={PANOS}").json()
        self.answer = (200, FX[PANOS])
        self.post(PANOS, refresh=True)
        self.assertEqual(self.client.get(f"/api/lookup?q={PANOS}").json(), before)


if __name__ == "__main__":
    unittest.main()
