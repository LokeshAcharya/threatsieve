"""EPSS: reading the daily file, keeping good data, not overstating the chance (offline, temp data)."""

import contextlib
import gzip
import io
import os
import re
import tempfile
import unittest
from unittest import mock

if "THREATSIEVE_VAR" not in os.environ:
    _TMP = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
    os.environ["THREATSIEVE_VAR"] = _TMP.name

from fastapi.testclient import TestClient

from threatsieve import cli, collectors, config, db, epss, web

assert "threatsieve-test-" in str(config.VAR), "tests must not run against the real var/ folder"
db.init()

# Lines of the file FIRST.org published on 2026-12-30. The third has a number in scientific notation.
SAVED = """#model_version:v2026.06.15,score_date:2026-12-30T12:00:20Z
cve,epss,percentile
CVE-1999-0001,0.04753,0.92386
CVE-2021-44168,0.00906,0.61786
CVE-2023-20914,0.0006,9e-05
CVE-2024-3400,0.99999,1.0
"""
KEV = [  # cve, vendor, product, name, date added
    ("CVE-2024-3400", "Palo Alto Networks", "PAN-OS", "PAN-OS Command Injection", "2024-04-12"),
    ("CVE-2021-44168", "Fortinet", "FortiOS", "FortiOS Arbitrary File Download", "2021-12-10"),
    ("CVE-2099-0001", "Example", "No score yet", "Newest entry", "2099-01-01"),
]


class Base(unittest.TestCase):
    def setUp(self):
        self.clean()
        self.addCleanup(self.clean)
        p = mock.patch.dict(collectors.FLOOR, {"epss": 3})
        p.start()
        self.addCleanup(p.stop)
        self.client = TestClient(web.app, base_url="http://127.0.0.1:8800")

    def clean(self):
        with db.session() as con:
            for sql in ("DELETE FROM epss", "DELETE FROM kev", "DELETE FROM meta WHERE key='epss'"):
                con.execute(sql)

    def load(self, text=SAVED, pack=gzip.compress):
        with db.session() as con:
            return collectors.PARSERS["epss"](con, pack(text.encode()))

    def stored(self):
        with db.session() as con:
            return {r[0]: (r[1], r[2]) for r in con.execute("SELECT * FROM epss")}, epss.info(con)

    def kev(self):
        with db.session() as con:
            con.executemany("INSERT INTO kev(cve, vendor, product, name, date_added) VALUES(?,?,?,?,?)", KEV)


class FileTests(Base):
    def test_the_saved_file(self):
        self.assertEqual(self.load(), (4, "2026-12-30"))
        rows, info = self.stored()
        self.assertEqual(rows["CVE-2023-20914"], (0.0006, 0.00009))
        self.assertEqual(rows["CVE-2024-3400"], (0.99999, 1.0))
        self.assertEqual(info, {"model": "v2026.06.15", "date": "2026-12-30"})

    def test_a_bad_file_changes_nothing(self):
        self.load()
        before = self.stored()
        whole = gzip.compress(SAVED.encode())
        head, columns, *lines = SAVED.splitlines()
        bad = {
            "cut off": whole[:-12],
            "not packed": SAVED.encode(),
            "other columns": gzip.compress("\n".join([head, "cve,percentile,epss", *lines]).encode()),
            "no first line": gzip.compress("\n".join([columns, *lines]).encode()),
            "too short": gzip.compress("\n".join([head, columns, *lines[:2]]).encode()),
            "out of range": gzip.compress(re.sub(r",0\.0", ",7.0", SAVED).encode()),
        }
        for name, body in bad.items():
            with self.subTest(name), self.assertRaises(ValueError), db.session() as con:
                collectors.PARSERS["epss"](con, body)
            self.assertEqual(self.stored(), before, name)

    def test_yesterdays_scores_survive_a_failure_halfway(self):
        self.load()
        before = self.stored()
        calls = []

        def breaks_when_writing(text, real=epss.rows):
            calls.append(1)
            for i, row in enumerate(real(text)):
                if len(calls) == 2 and i == 2:
                    raise RuntimeError("disk full")
                yield row

        with mock.patch.object(epss, "rows", breaks_when_writing), self.assertRaises(RuntimeError):
            self.load(SAVED.replace("0.04753", "0.5").replace("12-30", "12-31"))
        self.assertEqual(self.stored(), before)

    def test_lines_that_make_no_sense_are_left_out(self):
        junk = "CVE-2024-1,0.5,0.5\nCVE-2024-9999,nan,0.5\nCVE-2024-9998,x,0.5\nCVE-2024-9997,0.5\n<b>,0.5,0.5\n"
        self.assertEqual(self.load(SAVED + junk)[0], 4)


class WordingTests(unittest.TestCase):
    def test_chance_never_claims_certainty(self):
        for value, text in (
            (None, "–"),
            (0.0, "under 0.01%"),
            (0.0006, "0.06%"),
            (0.00906, "0.91%"),
            (0.04753, "4.8%"),
            (0.1, "10%"),
            (0.57, "57%"),
            (0.9949, "99%"),
            (0.99999, "over 99%"),
            (1.0, "over 99%"),
        ):
            self.assertEqual(epss.chance(value), text)

    def test_rank_is_rounded_down(self):
        for value, text in (
            (0.00009, "in the lowest 1%"),
            (0.29, "higher than 29%"),
            (0.61786, "higher than 61%"),
            (0.98999, "higher than 98%"),
            (0.99847, "higher than 99.8%"),
            (1.0, "higher than 99.9%"),
        ):
            self.assertEqual(epss.rank(value), text + " of all scored CVEs")


class PageTests(Base):
    def order(self, path):
        return re.findall(r'<a class="mono" href="/i/cve/(CVE-[\d-]+)"', self.client.get(path).text)

    def test_the_kev_list_sorts_by_chance_with_unknown_last(self):
        self.load()
        self.kev()
        newest = ["CVE-2099-0001", "CVE-2024-3400", "CVE-2021-44168"]
        self.assertEqual(self.order("/kev"), newest)
        self.assertEqual(self.order("/kev?sort=epss"), ["CVE-2024-3400", "CVE-2021-44168", "CVE-2099-0001"])
        self.assertEqual(self.order("/kev?sort=epss&q=FortiOS"), ["CVE-2021-44168"])
        self.assertEqual(self.order("/kev?sort=chance;DROP TABLE kev"), newest)
        page = self.client.get("/kev?sort=epss").text
        self.assertIn('title="higher than 61% of all scored CVEs">0.91%</td>', page)
        self.assertIn('<td class="right nowrap">–</td>', page)

    def test_a_low_forecast_does_not_play_down_an_exploited_cve(self):
        self.load()
        self.kev()
        page = self.client.get("/i/cve/CVE-2021-44168").text
        self.assertIn("<b>0.91%</b> in the next 30 days, higher than 61% of all scored CVEs.", page)
        self.assertIn("follow the CISA entry above", page)
        self.assertIn("scores of 2026-12-30, model v2026.06.15", page)
        for cve in ("CVE-2024-3400", "CVE-1999-0001"):  # exploited with a high forecast; low but not exploited
            self.assertNotIn("follow the CISA entry above", self.client.get(f"/i/cve/{cve}").text)

    def test_the_status_box_says_what_is_known(self):
        box = r'id="verdict">\s*<span class="lbl">([^<]+)<'
        self.assertEqual(re.findall(box, self.client.get("/i/cve/CVE-2024-3400").text), ["Not checked yet"])
        self.kev()
        for cve, label in (("CVE-2024-3400", "Exploited"), ("CVE-1999-0001", "Not in CISA KEV")):
            page = self.client.get(f"/i/cve/{cve}").text
            self.assertEqual(re.findall(box, page), [label])
            self.assertNotIn("/100", page)
            self.assertIn("No feed lists this CVE directly.", page)
        self.assertIn("/100", self.client.get("/i/ip/192.0.2.1").text)
        self.assertIn("No feed lists this IP address directly.", self.client.get("/i/ip/192.0.2.1").text)
        self.assertIn("No feed lists this network directly.", self.client.get("/i/cidr/192.0.2.0%2F24").text)

    def test_no_score_is_not_zero(self):
        self.assertIn("have not been downloaded yet", self.client.get("/i/cve/CVE-2024-3400").text)
        self.load()
        page = self.client.get("/i/cve/CVE-2099-0001").text
        self.assertIn("No score for this CVE yet", page)
        self.assertNotIn("in the next 30 days", page)
        self.assertNotIn("(EPSS)", self.client.get("/i/ip/192.0.2.1").text)

    def test_a_forecast_changes_no_verdict(self):
        before = self.client.get("/api/lookup?q=CVE-2024-3400").json()
        self.load()
        after = self.client.get("/api/lookup?q=CVE-2024-3400").json()
        self.assertEqual((before["epss"], before["kev"]), (None, None))
        self.kev()
        listed = [self.client.get(f"/api/lookup?q={cve}").json()["kev"] for cve in ("CVE-2024-3400", "CVE-1999-0001")]
        self.assertEqual(listed, [True, False])
        self.assertEqual(
            after["epss"], {"chance": 0.99999, "percentile": 1.0, "model": "v2026.06.15", "date": "2026-12-30"}
        )
        self.assertEqual((after["score"], after["verdict"]), (before["score"], before["verdict"]))
        self.assertNotIn("epss", self.client.get("/api/lookup?q=192.0.2.1").json())

    def test_search_and_terminal(self):
        self.load()
        self.kev()
        text = "CVE-2024-3400 and CVE-1999-0001 and CVE-2099-0001"
        page = self.client.post("/search", data={"q": text}, headers={"Origin": "http://127.0.0.1:8800"}).text
        self.assertIn("In CISA KEV: PAN-OS Command Injection · EPSS over 99%", page)
        self.assertIn("EPSS 4.8%", page)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            for cve in ("CVE-2024-3400", "CVE-1999-0001", "CVE-2099-0002"):
                cli.cmd_lookup(cve)
        self.assertIn("CISA KEV: exploited, added 2024-04-12: PAN-OS Command Injection", out.getvalue())
        self.assertIn("EPSS: 4.8% in 30 days, higher than 92% of all scored CVEs", out.getvalue())
        self.assertIn("CISA KEV: not listed\n  EPSS: no score", out.getvalue())


if __name__ == "__main__":
    unittest.main()
