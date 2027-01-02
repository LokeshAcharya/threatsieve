""" "What I run": comparing product names, what counts as news, and that the list stays here (offline, temp data)."""

import gzip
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

import httpx
from fastapi.testclient import TestClient

from threatsieve import collectors, config, db, epss, euvd, products, web

assert "threatsieve-test-" in str(config.VAR), "tests must not run against the real var/ folder"
db.init()

DAY = 86400
NOW = 1_798_880_000  # 2027-01-02
OWN = {"Origin": "http://127.0.0.1:8800"}
REAL_CLIENT = httpx.Client
SAVED = {
    k: v for k, v in json.loads((Path(__file__).parent / "fixtures" / "euvd.json").read_text()).items() if k[0] == "C"
}


def entry(cve, *names, vendors=()):
    return {
        "aliases": f"GHSA-x\n{cve}\n",
        "description": "",
        "references": "",
        "assigner": "",
        "enisaIdProduct": [{"product": {"name": p, "vendor": {"name": v}}} for v, p in names],
        "enisaIdVendor": [{"vendor": {"name": v}} for v in vendors or {v for v, _ in names}],
    }


class NameTests(unittest.TestCase):
    def test_the_vendor_list_of_the_entry_decides(self):
        """Real entries: ENISA files Apple's iOS under Cisco and Adobe Connect under Tanium."""
        for cve, expected in {
            "CVE-2021-30761": {("Apple", "IOS")},
            "CVE-2023-22232": {("Adobe", "Connect")},
            "CVE-2021-22204": {("ExifTool", "ExifTool")},  # the product has no vendor
            "CVE-2020-9484": {("Apache Software Foundation", "Apache Tomcat")},  # no vendor list, but the text agrees
            "CVE-2025-25249": {("Fortinet", "FortiOS"), ("Fortinet", "FortiSwitchManager")},
            "CVE-2011-3192": set(),  # "n/a"
        }.items():
            self.assertEqual(euvd.names(SAVED[cve]), (cve, expected))

    def test_a_vendor_that_nothing_confirms_is_dropped(self):
        guess = {**SAVED["CVE-2023-22232"], "enisaIdVendor": [{"vendor": {"name": "n/a"}}]}
        self.assertEqual(euvd.names(guess)[1], {("", "Connect")})
        both = {**SAVED["CVE-2023-22232"], "enisaIdVendor": [{"vendor": {"name": v}} for v in ("Adobe", "Other")]}
        self.assertEqual(euvd.names(both)[1], {("", "Connect")})

    def test_names_that_match(self):
        """Names as CISA and ENISA write them."""
        for mine, theirs, level in (
            (("Cisco", "IOS"), ("Cisco", "IOS, IOS XR, and IOS XE"), "exact"),
            (("Cisco", "IOS XE"), ("Cisco", "Cisco IOS XE Software"), "exact"),
            (("Cisco", "IOS"), ("Cisco", "IOS XR"), "possible"),
            (("Cisco", "IOS"), ("Cisco", "Adaptive Security Appliance (ASA) Software"), None),
            (("Cisco", "IOS"), ("Apple", "iOS"), None),
            (("Cisco", "IOS"), ("Fortinet", "FortiOS"), None),
            (("Fortinet", "Forti OS"), ("Fortinet", "FortiOS"), "exact"),
            (("Microsoft", "Windows"), ("Microsoft", "Windows 10 Version 1809"), "exact"),
            (("microsoft", "windows 10"), ("Microsoft", "Windows 10 Version 1809"), "exact"),
            (("Microsoft", "Windows"), ("Microsoft", "Windows Server 2019"), "possible"),
            (("Microsoft", "Windows Server 2019"), ("Microsoft", "Windows"), "possible"),
            (("Microsoft", "Windows Server"), ("Microsoft", "Exchange Server"), None),
            (("Microsoft", "Exchange Server"), ("Microsoft", "SQL Server and Server"), None),
            (("Microsoft", "Office"), ("Trend Micro", "OfficeScan"), None),
            (("Apache", "HTTP Server"), ("Apache Software Foundation", "Apache HTTP Server"), "exact"),
            (("Apache", "HTTP Server"), ("Oracle", "HTTP Server"), None),
            (("Ivanti", "Connect Secure"), ("Ivanti", "Pulse Connect Secure"), "possible"),
            (("Linux", "Kernel"), ("Linux", "Linux"), "possible"),
            (("WordPress", "WordPress"), ("WordPress Foundation", "WordPress"), "exact"),
            (("Mozilla", "Firefox"), ("Mozilla", "Multiple Products"), "possible"),
            (("Google", "Chrome"), ("Google", "Google Chrome prior to 57.0.2987.98 for Linux"), "exact"),
            (("Check Point", ""), ("checkpoint", "Quantum Security Gateway"), "exact"),
            (("SAP", ""), ("SAP SE", "SAP NetWeaver"), "exact"),
            (("Samsung", "Galaxy"), ("Samsung Mobile", "Galaxy"), "exact"),
            (("Cisco", ""), ("Citrix", "NetScaler"), None),
            (("VMware", "ESXi"), ("", "VMware ESXi"), "exact"),  # vendor unknown, but the product names it
            (("VMware", "Spring Framework"), ("", "Spring Framework"), "possible"),
            (("VMware", "ESXi"), ("", "Framework"), None),
            (("VMware", ""), ("", "Framework"), None),
            (("VMware", "VMware"), ("", "+"), None),
        ):
            with self.subTest(mine=mine, theirs=theirs):
                hit = products.match(*mine, [theirs])
                self.assertEqual(hit and hit[0], level)

    def test_the_best_of_several_names_wins(self):
        names = [("Google", "Chromium V8"), ("Google", "Chrome OS"), ("Google", "Chrome")]
        self.assertEqual(products.match("Google", "Chrome", names), ("exact", "Google Chrome"))
        self.assertEqual(products.match("Google", "Chrome", names[:2]), ("possible", "Google Chrome OS"))


class Base(unittest.TestCase):
    def setUp(self):
        self.t = NOW
        self.clean()
        self.addCleanup(self.clean)
        for p in (
            mock.patch.object(db, "now", lambda: self.t),
            mock.patch.dict(collectors.FLOOR, {"cisa-kev": 1, "epss": 1, "euvd": 1}),
        ):
            p.start()
            self.addCleanup(p.stop)
        self.client = TestClient(web.app, base_url="http://127.0.0.1:8800")

    def clean(self):
        with db.session() as con:
            for t in ("kev", "epss", "my_product", "cve_product", "cve_news", "feed_state"):
                con.execute(f"DELETE FROM {t}")  # noqa: S608 - fixed names
            con.execute("DELETE FROM meta WHERE key <> 'history_since'")
        web._news_cache["t"] = web._dash_cache["t"] = 0

    def kev(self, *rows):
        """Rows are (cve, vendor, product, date added)."""
        keys = ("cveID", "vendorProject", "product", "dateAdded")
        body = json.dumps({"vulnerabilities": [dict(zip(keys, r)) for r in rows]}).encode()
        with db.session() as con:
            collectors.PARSERS["cisa-kev"](con, body)
        web._news_cache["t"] = web._dash_cache["t"] = 0

    def epss(self, model="v1", **chances):
        rows = [f"{c.replace('_', '-')},{p},0.9" for c, p in chances.items()]
        text = "\n".join([f"#model_version:{model},score_date:2027-01-01T12:00:00Z", epss.HEADER.decode(), *rows])
        with db.session() as con:
            collectors.PARSERS["epss"](con, gzip.compress(text.encode()))
        web._news_cache["t"] = 0

    def names(self, *rows):
        with db.session() as con:
            con.executemany("INSERT INTO cve_product(cve, vendor, product) VALUES(?,?,?)", rows)
        web._news_cache["t"] = 0

    def add(self, vendor, product=""):
        return self.client.post("/products/add", data={"vendor": vendor, "product": product}, headers=OWN)

    def news(self):
        with db.session() as con:
            return [(c["cve"], c["why"]) for c in products.news(con)]

    def post(self, path, **data):
        r = self.client.post(path, data=data, headers=OWN)
        self.assertEqual(r.status_code, 200)
        return r.text


OLD = ("CVE-2020-0001", "Example", "Gateway", "2020-02-02")
RECENT = ("CVE-2026-0002", "Example", "Gateway", "2026-12-25")
LATE = ("CVE-2027-0003", "Example", "Gateway", "2027-01-05")
OTHER = ("CVE-2027-0004", "Another", "Gateway", "2027-01-05")


class NewsTests(Base):
    def test_a_new_exploited_cve_shows_on_the_overview_until_checked(self):
        self.kev(OLD)
        self.add("Example", "Gateway")
        self.assertNotIn("New for what you run", self.client.get("/").text)
        self.t += 3 * DAY
        self.kev(OLD, LATE, OTHER)
        page = self.client.get("/").text
        notice = re.search(r"<b>New for what you run\.</b>.*?</div>", page, re.DOTALL)[0]
        self.assertIn('href="/i/cve/CVE-2027-0003"', notice)
        self.assertNotIn("CVE-2027-0004", notice)
        self.assertEqual(page.count(">you run this</a>"), 2)  # both entries for this product, not the other vendor's
        self.assertIn('title="New CVEs for what you run">1</span>', page)
        self.assertIn("CVE-2027-0003", self.client.get("/products").text)
        self.post("/products/checked", cve="CVE-2027-0003")
        page = self.client.get("/").text
        self.assertNotIn("New for what you run", page)
        self.assertNotIn("New CVEs for what you run", page)
        page = self.client.get("/products").text
        self.assertIn("CVE-2027-0003", page)  # still listed there
        self.assertNotIn("Mark as checked", page)

    def test_adding_a_product_brings_the_news_of_two_weeks_not_of_years(self):
        self.kev(OLD, RECENT, ("CVE-2026-0005", "Example", "Gateway", "2026-12-10"))
        self.add("Example", "Gateway")
        self.assertEqual(self.news(), [("CVE-2026-0002", "kev")])
        self.assertEqual(self.client.get("/products").text.count('<a class="mono"'), 3)

    def test_the_first_download_is_not_news(self):
        self.add("Example", "Gateway")  # right after the installation, before any list is there
        self.names(("CVE-2019-0001", "Example", "Gateway"))
        self.kev(OLD)
        self.epss(CVE_2019_0001=0.9)
        self.assertEqual(self.news(), [])
        self.assertEqual(self.client.get("/products").text.count('<a class="mono"'), 2)

    def test_news_comes_first_whatever_its_date(self):
        rows = [(f"CVE-2026-{n}", "Example", "Gateway", "2026-11-11") for n in range(1000, 1006)]
        self.kev(*rows)
        self.add("Example", "Gateway")
        self.kev(*rows, OLD)
        page = self.client.get("/products").text
        self.assertEqual(re.findall(r'<a class="mono" href="/i/cve/([^"]+)"', page)[0], "CVE-2020-0001")

    def test_lists_from_before_this_feature_are_not_news(self):
        self.kev(OLD)
        self.epss(CVE_2019_0001=0.9)
        self.names(("CVE-2019-0001", "Example", "Gateway"))
        with db.session() as con:
            con.execute("DELETE FROM cve_news")  # an older version loaded the lists
            con.execute("DELETE FROM meta WHERE key LIKE 'news:%'")
        self.add("Example")
        self.assertEqual(self.news(), [])
        self.assertIn("CVE-2019-0001", self.client.get("/products").text)

    def test_a_score_that_becomes_high_is_news_and_exploitation_is_news_again(self):
        self.kev(OLD)
        self.epss(CVE_2026_0009=0.49)
        self.names(("CVE-2026-0009", "Example Inc.", "Example Gateway"))
        self.add("Example", "Gateway")
        self.assertEqual(self.news(), [])
        self.t += DAY
        self.epss(CVE_2026_0009=0.5)
        self.assertEqual(self.news(), [("CVE-2026-0009", "epss")])
        self.assertIn("likely to be exploited", self.client.get("/").text)
        self.post("/products/checked", cve="CVE-2026-0009")
        self.assertEqual(self.news(), [])
        self.epss(CVE_2026_0009=0.3)
        self.assertNotIn("CVE-2026-0009", self.client.get("/products").text)
        self.epss(CVE_2026_0009=0.6)
        self.assertEqual(self.news(), [])  # up and down around the limit is reported once
        self.kev(OLD, ("CVE-2026-0009", "Example", "Gateway", "2027-01-03"))
        self.assertEqual(self.news(), [("CVE-2026-0009", "kev")])

    def test_a_new_epss_model_is_not_news(self):
        self.kev(OLD)
        self.epss(CVE_2026_0009=0.1, CVE_2026_0010=0.9)
        self.names(("CVE-2026-0009", "Example", "Gateway"))
        self.add("Example", "Gateway")
        self.t += DAY
        self.epss(model="v2", CVE_2026_0009=0.9)
        self.assertEqual(self.news(), [])
        self.assertIn("CVE-2026-0009", self.client.get("/products").text)

    def test_only_what_was_on_the_page_is_marked_as_checked(self):
        self.kev(OLD)
        self.add("Example", "Gateway")
        self.t += DAY
        self.kev(OLD, LATE)
        page = self.client.get("/products").text
        form = re.search(r'action="/products/checked">.*?</form>', page, re.DOTALL)[0]
        shown = re.findall(r'name="cve" value="([^"]+)"', form)
        self.assertEqual(shown, ["CVE-2027-0003"])
        self.kev(OLD, LATE, ("CVE-2027-0006", "Example", "Gateway", "2027-01-05"))
        self.post("/products/checked", cve=shown)
        self.assertEqual(self.news(), [("CVE-2027-0006", "kev")])

    def test_names_that_arrive_later_still_raise_the_news(self):
        """CISA says "Chromium V8"; ENISA's "Chrome" comes hours later, after the user has looked."""
        self.kev(OLD)
        self.add("Example", "Browser")
        self.t += DAY
        self.kev(OLD, ("CVE-2027-0007", "Example", "V8", "2027-01-03"))
        self.assertEqual(self.news(), [])
        self.t += DAY
        self.names(("CVE-2027-0007", "Example", "Browser"))
        self.assertEqual(self.news(), [("CVE-2027-0007", "kev")])

    def test_one_cve_for_two_products_is_one_piece_of_news(self):
        self.kev(OLD, ("CVE-2026-0008", "Example", "Gateway, Client", "2026-12-30"))
        self.add("Example", "Gateway")
        self.add("Example", "Client")
        with db.session() as con:
            self.assertEqual([c["products"] for c in products.news(con)], [["Example Client", "Example Gateway"]])
            self.assertEqual(
                products.running(con, ["CVE-2026-0008", "CVE-2020-0001"]),
                {
                    "CVE-2026-0008": {"level": "exact", "products": ["Example Client", "Example Gateway"]},
                    "CVE-2020-0001": {"level": "exact", "products": ["Example Gateway"]},
                },
            )


class MatchingTests(Base):
    def listed(self, vendor, product):
        with db.session() as con:
            products.add(con, vendor, product)
            return {c["cve"]: (c["level"], c["listed"]) for c in products.matches(con)[0]["cves"]}

    def test_enisa_makes_loose_cisa_names_exact(self):
        self.kev(
            ("CVE-2026-0011", "Fortinet", "Multiple Products", "2026-01-01"),
            ("CVE-2026-0012", "Fortinet", "Multiple Products", "2026-01-01"),
            ("CVE-2026-0013", "Fortinet", "Multiple Products", "2026-01-01"),
            ("CVE-2026-0014", "Fortinet", "Firewall", "2026-01-01"),
        )
        self.names(
            ("CVE-2026-0011", "Fortinet", "FortiOS"),
            ("CVE-2026-0012", "Fortinet", "FortiMail"),
            ("CVE-2026-0014", "", "FortiOS"),  # CISA knows the vendor
        )
        self.assertEqual(
            self.listed("Fortinet", "FortiOS"),
            {
                "CVE-2026-0011": ("exact", "Fortinet FortiOS"),
                "CVE-2026-0013": ("possible", "Fortinet Multiple Products"),
                "CVE-2026-0014": ("exact", "Fortinet FortiOS"),
            },
        )

    def test_only_high_scores_count_outside_cisas_list(self):
        self.kev(OLD)
        self.epss(CVE_2026_0021=0.5, CVE_2026_0022=0.49)
        self.names(*((f"CVE-2026-002{n}", "Example", "Gateway") for n in (1, 2, 3)))
        self.assertEqual(set(self.listed("Example", "Gateway")), {"CVE-2020-0001", "CVE-2026-0021"})


class PageTests(Base):
    def test_the_list(self):
        self.assertIn("Nothing on your list yet", self.client.get("/products").text)
        self.assertIn("Added Example Gateway.", self.add("  Example ", "Gateway").text)
        self.assertIn("already on your list", self.add("EXAMPLE", "gateway").text)
        self.assertIn("The lists have not been downloaded yet", self.client.get("/products").text)
        for vendor in ("", "  ", "!!"):
            self.assertIn("Enter a vendor", self.add(vendor, "Gateway").text)
        page = self.client.get("/products").text
        ids = re.findall(r'name="product_id" value="(\d+)"', page)
        self.assertEqual(len(ids), 1)
        self.assertIn("Nothing on your list yet", self.post("/products/remove", product_id=ids[0]))

    def test_long_lists_are_cut_but_news_is_not(self):
        rows = [(f"CVE-2020-{n}", "Example", "Gateway", "2020-02-02") for n in range(1000, 1012)]
        self.kev(*rows)
        self.add("Example", "Gateway")
        page = self.client.get("/products").text
        self.assertEqual(page.count('<a class="mono"'), 5)
        link = re.search(r'href="(/products\?show=\d+)#p\d+">Show all 12<', page)[1]
        self.assertEqual(self.client.get(link).text.count('<a class="mono"'), 12)
        self.t += DAY
        self.kev(*rows, *((f"CVE-2027-{n}", "Example", "Gateway", "2027-01-03") for n in range(1000, 1008)))
        self.assertEqual(self.client.get("/products").text.count('<a class="mono"'), 8)

    def test_a_name_without_matches_says_why(self):
        self.kev(OLD)
        self.add("Example", "Gatewya")
        self.assertIn("Names in use for this vendor: Gateway.", self.client.get("/products").text)
        self.add("Exmaple", "Gateway")
        self.assertIn("CVE names this vendor", self.client.get("/products").text)

    def test_similar_names_are_marked(self):
        self.kev(("CVE-2026-0031", "Example", "Gateway Pro", "2026-12-30"))
        self.add("Example", "Gateway")
        self.assertIn("similar name</span>", self.client.get("/products").text)
        overview = self.client.get("/").text
        self.assertIn("(Example Gateway, similar name)", overview)
        self.assertIn(">you may run this</a>", overview)
        self.assertIn("You may run this: Example Gateway", self.client.get("/i/cve/CVE-2026-0031").text)

    def test_an_exact_name_outweighs_a_similar_one(self):
        self.kev(("CVE-2026-0032", "Example", "Gateway Pro", "2026-12-30"))
        self.add("Example", "Gateway")
        self.add("Example", "Gateway Pro")
        page = self.client.get("/i/cve/CVE-2026-0032").text
        self.assertIn("You run this: Example Gateway, Example Gateway Pro</a>", page)

    def test_the_cve_page_names_the_product(self):
        self.kev(OLD, OTHER)
        self.add("Example")
        self.assertIn("You run this: Example</a>", self.client.get("/i/cve/CVE-2020-0001").text)
        self.assertNotIn("run this", self.client.get("/i/cve/CVE-2027-0004").text)

    def test_suggestions(self):
        self.kev(OLD, ("CVE-2026-0041", "Example", "Multiple Products", "2026-01-01"), OTHER)
        self.names(
            ("CVE-2020-0001", "Example Corp.", "Example Corp. Gateway"), ("CVE-2026-0041", "Example", "Example X")
        )
        options = re.findall(r'value="([^"]*)"', self.client.get("/partials/products?vendor=example").text)
        self.assertEqual(options, ["Gateway", "X"])
        self.assertEqual(self.client.get("/partials/products?vendor=").text.strip(), "")
        vendors = re.search(r'<datalist id="vendors">(.*?)</datalist>', self.client.get("/products").text)[1]
        self.assertEqual(re.findall(r'value="([^"]*)"', vendors), ["Another", "Example"])

    def test_cves_without_a_product_name_are_counted(self):
        self.epss(CVE_2011_0001=0.9, CVE_2011_0002=0.9, CVE_2011_0003=0.9)
        self.names(("CVE-2011-0001", "", ""), ("CVE-2011-0002", "", ""), ("CVE-2011-0003", "Example", "Gateway"))
        self.assertIn(
            "2 of the 3 CVEs that are likely to be exploited name no product", self.client.get("/products").text
        )

    def test_names_are_text_not_markup(self):
        self.kev(("CVE-2026-0051", "<b>Ex</b>", "<i>G</i>", "2026-12-30"))
        self.add("<b>Ex</b>", "<i>G</i>")
        for path in ("/products", "/", "/i/cve/CVE-2026-0051", "/partials/products?vendor=<b>Ex</b>"):
            with self.subTest(path):
                page = self.client.get(path).text
                self.assertNotRegex(page, r"<i>G|<b>Ex")
                self.assertIn("&lt;i&gt;G", page)


class CollectorTests(Base):
    """ENISA is asked for every exploited and high-EPSS CVE, never for a product."""

    def setUp(self):
        super().setUp()
        self.asked, self.entries, self.status = [], dict(SAVED), 200

        def answer(request):
            q = dict(request.url.params)
            self.asked.append(q)
            if self.status != 200:
                return httpx.Response(self.status)
            if request.url.path.endswith("/enisaid"):
                e = self.entries.get(q["id"])
                return httpx.Response(200, json=e) if e else httpx.Response(404, json={"error": "EUVD not found"})
            rows = [e for e in self.entries.values() if "exploited" in q or e.get("epss", 0) >= float(q["fromEpss"])]
            at = int(q["page"]) * int(q["size"])
            return httpx.Response(200, json={"items": rows[at : at + int(q["size"])], "total": len(rows)})

        for p in (
            mock.patch.object(httpx, "Client", lambda **kw: REAL_CLIENT(transport=httpx.MockTransport(answer), **kw)),
            mock.patch.object(euvd.time, "sleep"),
            mock.patch.object(collectors, "log"),
        ):
            p.start()
            self.addCleanup(p.stop)

    def run_feed(self):
        self.asked.clear()
        return collectors.run("euvd")

    def stored(self):
        with db.session() as con:
            return {r[0] for r in con.execute("SELECT cve FROM cve_product")}

    def test_everything_once_then_only_what_is_new(self):
        self.add("Fortinet", "FortiOS")
        self.add("Secret Vendor", "Secret Product")
        self.kev(OLD)
        self.assertEqual(self.run_feed()["status"], "ok")
        self.assertEqual(self.asked, [
            {"exploited": "true", "size": "100", "page": "0"},
            {"fromEpss": "50", "toEpss": "100", "size": "100", "page": "0"},
        ])  # fmt: skip
        self.assertEqual(self.stored(), set(SAVED))
        self.run_feed()
        self.assertEqual(self.asked, [{"id": "CVE-2020-0001"}])  # ENISA did not have it yet
        self.entries["CVE-2020-0001"] = entry("CVE-2020-0001", ("Example", "Gateway"))
        self.run_feed()
        self.assertEqual(self.asked, [{"id": "CVE-2020-0001"}])
        self.assertIn("CVE-2020-0001", self.stored())
        self.run_feed()
        self.assertEqual(self.asked, [])
        self.epss(CVE_2011_3192=0.9, CVE_2026_0001=0.5, CVE_2026_0002=0.4)
        self.entries["CVE-2026-0001"] = entry("CVE-2026-0001")
        self.run_feed()
        self.assertEqual(self.asked, [{"id": "CVE-2026-0001"}])
        self.run_feed()
        self.assertEqual(self.asked, [])  # an entry without products is not asked for again
        self.t += 31 * DAY
        del self.entries["CVE-2023-22232"]
        self.run_feed()
        self.assertEqual(len(self.asked), 2)
        self.assertNotIn("CVE-2023-22232", self.stored())

    def test_all_pages_are_read(self):
        self.entries = {c: entry(c, ("Example", "Gateway")) for c in (f"CVE-2026-{n}" for n in range(1000, 1250))}
        self.run_feed()
        self.assertEqual(len(self.stored()), 250)
        self.assertEqual(sorted(q["page"] for q in self.asked if "exploited" in q), ["0", "1", "2"])

    def test_a_bad_answer_keeps_the_names(self):
        self.entries = {c: entry(c, ("Example", "Gateway")) for c in (f"CVE-2026-{n}" for n in range(1000, 1010))}
        self.run_feed()
        before = self.stored()
        good = dict(self.entries)
        for entries, status, error in (
            (good, 503, "503"),
            (good, 403, "403"),
            ({}, 200, "only 0 entries"),
            ({c: {"cve": c} for c in good}, 200, "only 0 entries"),
            (dict(list(good.items())[:3]), 200, "shrank from 10 to 3"),
        ):
            with self.subTest(error):
                self.entries, self.status = entries, status
                self.t += 31 * DAY
                self.assertIn(error, self.run_feed()["error"])
                self.assertEqual(self.stored(), before)

    def test_one_odd_entry_does_not_hold_up_the_others(self):
        self.run_feed()
        self.kev(OLD, RECENT)
        self.entries["CVE-2020-0001"] = {"id": "EUVD-1"}
        self.assertIn("another format", self.run_feed()["error"])
        self.entries["CVE-2026-0002"] = entry("CVE-2026-0002", ("Example", "Gateway"))
        self.assertEqual(self.run_feed()["status"], "ok")
        self.assertIn("CVE-2026-0002", self.stored())

    def test_an_ignored_filter_does_not_load_the_whole_database(self):
        with (
            mock.patch.object(euvd, "_get", return_value=httpx.Response(200, json={"items": [], "total": 500_000},
                              request=httpx.Request("GET", euvd.API))),
            self.assertRaisesRegex(ValueError, "500,000 entries"),
        ):  # fmt: skip
            euvd.everything(None)


if __name__ == "__main__":
    unittest.main()
