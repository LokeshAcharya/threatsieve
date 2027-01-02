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

from threatsieve import collectors, config, db, epss, euvd, nvd, products, web
from threatsieve.products import Name

assert "threatsieve-test-" in str(config.VAR), "tests must not run against the real var/ folder"
db.init()

DAY = 86400
NOW = 1_798_880_000  # 2027-01-02
OWN = {"Origin": "http://127.0.0.1:8800"}
REAL_CLIENT = httpx.Client
FIXTURES = Path(__file__).parent / "fixtures"
SAVED = {k: v for k, v in json.loads((FIXTURES / "euvd.json").read_text()).items() if k[0] == "C"}
NVD = {v["cve"]["id"]: v for v in json.loads((FIXTURES / "nvd.json").read_text())["vulnerabilities"]}


def entry(cve, *names, vendors=()):
    return {
        "aliases": f"GHSA-x\n{cve}\n",
        "description": "",
        "references": "",
        "assigner": "",
        "enisaIdProduct": [
            {"product": {"name": p, "vendor": {"name": v}}, "product_version": " ".join(version) or "n/a"}
            for v, p, *version in names
        ],
        "enisaIdVendor": [{"vendor": {"name": v}} for v in vendors or {n[0] for n in names}],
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
            self.assertEqual((euvd.names(SAVED[cve])[0], set(euvd.names(SAVED[cve])[1])), (cve, expected))
        self.assertIn("7.4.0 ≤7.4.7", euvd.names(SAVED["CVE-2025-25249"])[1]["Fortinet", "FortiOS"])

    def test_a_vendor_that_nothing_confirms_is_dropped(self):
        guess = {**SAVED["CVE-2023-22232"], "enisaIdVendor": [{"vendor": {"name": "n/a"}}]}
        self.assertEqual(set(euvd.names(guess)[1]), {("", "Connect")})
        both = {**SAVED["CVE-2023-22232"], "enisaIdVendor": [{"vendor": {"name": v}} for v in ("Adobe", "Other")]}
        self.assertEqual(set(euvd.names(both)[1]), {("", "Connect")})

    def test_nvd_names(self):
        self.assertEqual(
            nvd.names(NVD["CVE-2011-3192"]["cve"])["apache", "http server"], ["2.0.35 <2.0.65", "2.2.0 <2.2.20"]
        )
        # the platform the firmware runs on is not affected by itself, and "\\/" is a slash
        self.assertEqual(nvd.names(NVD["CVE-2023-1389"]["cve"]), {("tp-link", "archer ax21 firmware"): ["0 <1.1.4"]})
        self.assertIn(("tiki", "tikiwiki cms/groupware"), nvd.names(NVD["CVE-2005-1921"]["cve"]))
        self.assertEqual(nvd.names(NVD["CVE-2026-141170"]["cve"]), {})  # not analysed yet
        for criteria, limits, expected in (
            ("1.0:sp1", {}, "1.0 sp1"),
            ("1.0:*", {}, "1.0"),
            ("*:*", {"versionStartIncluding": "1.0", "versionEndIncluding": "1.5"}, "1.0 ≤1.5"),
            ("*:*", {"versionEndExcluding": "5.2\\(a.1\\)c0"}, "0 <5.2(a.1)c0"),
            ("*:*", {}, "unspecified"),
            ("-:*", {}, "unspecified"),
        ):
            m = {"vulnerable": True, "criteria": f"cpe:2.3:a:ex\\:am:p_q:{criteria}:*:*:*:*:*:*", **limits}
            record = {"configurations": [{"nodes": [{"cpeMatch": [m]}]}]}
            self.assertEqual(nvd.names(record), {("ex:am", "p q"): [expected]})

    def test_names_that_match(self):
        """Names as CISA, ENISA and NVD write them."""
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
            (("Linux", "Kernel"), ("Linux", "Linux"), "exact"),
            (("Linux", "Linux Kernel"), ("linux", "linux kernel"), "exact"),
            (("Microsoft", "Windows 10 Version 1809"), ("microsoft", "windows 10 1809"), "exact"),
            (("TP-Link", "Archer AX21"), ("tp-link", "archer ax21 firmware"), "exact"),
            (("Palo Alto Networks", "PAN-OS"), ("paloaltonetworks", "pan-os"), "exact"),
            (("VMware", "vCenter"), ("Broadcom", "VMware vCenter"), "exact"),  # brands that changed hands
            (("Broadcom", "VMware vCenter"), ("VMware", "vCenter"), "exact"),
            (("Citrix", "NetScaler ADC"), ("NetScaler", "ADC"), "exact"),
            (("Broadcom", "VMware vCenter"), ("VMware", "ESXi"), None),
            (("WordPress", "WordPress"), ("Someone", "WordPress File Manager"), None),
            (("WordPress", ""), ("Someone", "WordPress File Manager"), None),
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
                hit = products.match(*mine, [Name(*theirs)])
                self.assertEqual(hit and hit[0], level)

    def test_the_best_of_several_names_wins(self):
        names = [Name("Google", "Chromium V8"), Name("Google", "Chrome OS"), Name("Google", "Chrome")]
        self.assertEqual(products.match("Google", "Chrome", names), ("exact", "Google Chrome", names[2:]))
        self.assertEqual(products.match("Google", "Chrome", names[:2]), ("possible", "Google Chrome OS", names[1:2]))

    def test_a_wide_name_gives_way_to_a_detailed_list(self):
        wide, other, mine = (Name("Microsoft", f"Windows{x}") for x in ("", " 10 Version 1809", " 10 Version 22H2"))
        run = "Microsoft", "Windows 10 Version 22H2"
        self.assertEqual(products.match(*run, [wide])[0], "possible")
        self.assertIsNone(products.match(*run, [wide, other]))
        xr = [Name("Cisco", "IOS XR"), Name("Cisco", "IOS XR Everest")]  # here the user's name is the shorter one
        self.assertEqual(products.match("Cisco", "IOS", xr), ("possible", "Cisco IOS XR", xr))
        self.assertEqual(
            products.match(*run, [wide, other, mine]), ("exact", "Microsoft Windows 10 Version 22H2", [mine])
        )

    def test_another_spelling_of_the_vendor_brings_its_versions(self):
        names = [
            Name("Meta Platforms", "WhatsApp"),
            Name("whatsapp", "whatsapp", "nvd"),
            Name("x", "whatsapp web", "nvd"),
        ]
        self.assertEqual(products.match("Meta", "WhatsApp", names), ("exact", "Meta Platforms WhatsApp", names[:2]))
        self.assertIsNone(products.match("Meta", "WhatsApp", names[1:]))  # not without the vendor's own name

    def test_answers_of_the_user(self):
        names = [Name("Cisco", "IOS XR")]
        for answers, expected in (({}, "possible"), ({"cisco ios xr": True}, "exact"), ({"cisco ios xr": False}, None)):
            hit = products.match("Cisco", "IOS", names, answers)
            self.assertEqual(hit and hit[0], expected)

    def test_a_yes_of_one_source_outweighs_a_no_of_the_other(self):
        def says(**texts):
            return [Name("Example", "Gateway", source, json.dumps([t])) for source, t in texts.items()]

        for version, names, expected in (
            ("2.0", says(enisa="1.0 <1.5", nvd="1.0 <3.0"), True),
            ("2.0", says(enisa="1.0 <3.0", nvd="1.0 <1.5"), True),
            ("2.0", says(enisa="1.0 <1.5", nvd="1.0 <2.0"), False),
            ("1.6", says(enisa="1.0 <1.5", nvd="unspecified"), False),
            ("1.6", says(enisa="1.0 <1.5", nvd="1.8"), None),  # a later version is affected too
            ("1.6", says(enisa="1.8", nvd="1.0 <1.5"), None),
            ("2.0", says(enisa="1.0 <1.5", nvd="unspecified"), None),
            ("2.0", says(enisa="unspecified", nvd="unspecified"), None),
            ("2.0", says(kev="1.0 <1.5"), None),
            ("2.0, 1.2", says(enisa="1.0 <1.5"), True),
            ("2.0, 0.1", says(enisa="1.0 <1.5"), None),
            ("", says(enisa="1.0 <1.5"), None),
        ):
            with self.subTest(version=version, names=names):
                self.assertIs(products.affected(version, names), expected)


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
            for t in ("kev", "epss", "my_product", "my_product_name", "cve_product", "cve_news", "feed_state"):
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

    def names(self, *rows, source="enisa"):
        """Rows are (cve, vendor, product, affected versions ...)."""
        with db.session() as con:
            con.executemany(
                "INSERT OR REPLACE INTO cve_product(cve, source, vendor, product, versions, ts) VALUES(?,?,?,?,?,?)",
                [(cve, source, v, p, json.dumps(versions), self.t) for cve, v, p, *versions in rows],
            )
        web._news_cache["t"] = web._dash_cache["t"] = 0

    def add(self, vendor, product="", version=""):
        data = {"vendor": vendor, "product": product, "version": version}
        return self.client.post("/products/add", data=data, headers=OWN)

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
                    "CVE-2026-0008": {
                        "level": "exact",
                        "affected": None,
                        "products": ["Example Client", "Example Gateway"],
                    },
                    "CVE-2020-0001": {"level": "exact", "affected": None, "products": ["Example Gateway"]},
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
        ids = re.findall(r'remove" data-confirm="[^"]*"><input type="hidden" name="product_id" value="(\d+)"', page)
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
        text = self.client.get("/products").text
        self.assertIn("2 of the 3 CVEs that are likely to be exploited still have no product name", text)
        self.names(("CVE-2011-0001", "", ""), ("CVE-2011-0002", "example", "client"), source="nvd")
        text = self.client.get("/products").text
        self.assertIn("1 of the 3 CVEs that are likely to be exploited name no product in any source", text)

    def test_names_are_text_not_markup(self):
        self.kev(("CVE-2026-0051", "<b>Ex</b>", "<i>G</i>", "2026-12-30"))
        self.add("<b>Ex</b>", "<i>G</i>")
        for path in ("/products", "/", "/i/cve/CVE-2026-0051", "/partials/products?vendor=<b>Ex</b>"):
            with self.subTest(path):
                page = self.client.get(path).text
                self.assertNotRegex(page, r"<i>G|<b>Ex")
                self.assertIn("&lt;i&gt;G", page)


class VersionTests(Base):
    """The user states a version, and CVEs that do not concern it stay quiet."""

    def setUp(self):
        super().setUp()
        self.kev(OLD)
        self.names((RECENT[0], "Example", "Gateway", "2.0 <2.5", "3.0 <3.1"))
        self.names((RECENT[0], "", ""), source="nvd")  # asked, but NVD knows nothing

    def verdict(self):
        with db.session() as con:
            return {c["cve"]: c["affected"] for c in products.matches(con)[0]["cves"]}[RECENT[0]]

    def test_an_affected_version_raises_the_alert(self):
        self.add("Example", "Gateway", " 2.4 ")
        self.t += DAY
        self.kev(OLD, RECENT)
        page = self.client.get("/").text
        self.assertIn("(Example Gateway 2.4, your version is affected)", page)
        self.assertIn(">you run this: affected</a>", page)
        self.assertIn("You run this: Example Gateway 2.4, affected</a>", self.client.get(f"/i/cve/{RECENT[0]}").text)
        page = self.client.get("/products").text
        self.assertIn('<span class="pill v-malicious">affected</span>', page)
        self.assertIn("2.0 before 2.5, 3.0 before 3.1", page)
        self.assertIn("1 affects version 2.4, 0 do not", page)

    def test_not_affected_needs_an_answer_of_nvd(self):
        """ENISA's ranges can miss a branch, so they alone do not end an alert."""
        with db.session() as con:
            con.execute("DELETE FROM cve_product WHERE source='nvd'")
        self.add("Example", "Gateway", "2.5")
        self.t += DAY
        self.kev(OLD, RECENT)
        self.assertEqual(self.news(), [(RECENT[0], "kev")])
        self.assertIn('title="NVD has not been asked about this CVE yet."', self.client.get("/products").text)
        self.names((RECENT[0], "", ""), source="nvd")
        self.assertEqual(self.news(), [])

    def test_likely_cves_need_it_too_and_a_yes_never_does(self):
        self.epss(CVE_2011_0001=0.9)
        self.names(("CVE-2011-0001", "Example", "Gateway", "2.0 <2.5"))
        for version, asked, expected in (("2.4", False, True), ("2.5", False, None), ("2.5", True, False)):
            with self.subTest(version=version, asked=asked):
                self.add("Example", "Gateway", version)
                if asked:
                    self.names(("CVE-2011-0001", "", ""), source="nvd")
                with db.session() as con:
                    hits = products.running(con, ["CVE-2011-0001"])
                self.assertIs(hits["CVE-2011-0001"]["affected"], expected)

    def test_a_fixed_version_does_not(self):
        self.add("Example", "Gateway", "2.5")
        self.t += DAY
        self.kev(OLD, RECENT)
        self.assertEqual(self.news(), [])
        page = self.client.get("/").text
        self.assertNotIn("New for what you run", page)
        self.assertIn(">not your version</a>", page)
        self.assertIn(
            "You run this: Example Gateway 2.5, not affected</a>", self.client.get(f"/i/cve/{RECENT[0]}").text
        )
        self.assertIn('<span class="tag">not affected</span>', self.client.get("/products").text)
        # NVD adds a branch that the first source forgot: now it is news
        self.names((RECENT[0], "example", "gateway", "2.0 <2.6"), source="nvd")
        self.assertEqual(self.news(), [(RECENT[0], "kev")])

    def test_two_products_of_one_cve(self):
        self.names((RECENT[0], "Example", "Client", "1.0 <9.0"))
        self.kev(OLD, RECENT)
        self.add("Example", "Client", "1.5")
        self.add("Example", "Gateway", "2.5")
        with db.session() as con:
            got = products.running(con, [RECENT[0]])[RECENT[0]]
            self.assertEqual((got["affected"], got["products"]), (True, ["Example Client 1.5", "Example Gateway 2.5"]))
            con.execute("UPDATE my_product SET version='9.0' WHERE product='Client'")
            self.assertIs(products.running(con, [RECENT[0]])[RECENT[0]]["affected"], False)
            con.execute("UPDATE my_product SET version='' WHERE product='Gateway'")
            self.assertIsNone(products.running(con, [RECENT[0]])[RECENT[0]]["affected"])

    def test_what_affects_the_user_comes_first(self):
        rows = [(f"CVE-2026-{n}", "Example", "Gateway", f"2026-11-{n - 990}") for n in range(1000, 1003)]
        self.kev(*rows)
        self.names(
            *((r[0], "example", "gateway", f"2.0 <{end}") for r, end in zip(rows, ("2.9", "x", "2.1"))), source="nvd"
        )
        self.add("Example", "Gateway", "2.4")
        page = self.client.get("/products").text
        shown = re.findall(r'<a class="mono" href="/i/cve/([^"]+)"', page)
        self.assertEqual(shown, ["CVE-2026-1000", "CVE-2026-1001", "CVE-2026-1002"])  # yes, not clear, no
        self.assertIn("2.0 before 2.9", page)  # NVD's text, where ENISA has none

    def test_an_unclear_version_still_does(self):
        self.add("Example", "Gateway", "1.9")
        self.t += DAY
        self.kev(OLD, RECENT)
        self.assertEqual(self.news(), [(RECENT[0], "kev")])
        self.assertIn(">not clear</span>", self.client.get("/products").text)

    def test_change_the_version(self):
        self.kev(OLD, RECENT)
        self.add("Example", "Gateway")
        self.assertIsNone(self.verdict())
        with db.session() as con:
            pid = con.execute("SELECT id FROM my_product").fetchone()[0]
        for version, msg, expected in (
            ("2.4", "Version saved.", True),
            ("2.5,3.1", "Version saved.", False),
            ("latest", "latest is not a version number", False),  # the old one stays
            ("", "Version removed.", None),
        ):
            with self.subTest(version):
                self.assertIn(msg, self.post("/products/version", product_id=pid, version=version))
                self.assertIs(self.verdict(), expected)
        self.assertIn("is not a version number", self.add("Example", "Client", "<b>x</b>").text)
        self.assertNotIn("<b>x</b>", self.add("Example", "Client", "<b>x</b>").text)
        self.add("Example", "Gateway", "2.4")  # adding it again updates the version
        self.assertTrue(self.verdict())
        self.add("Example", "", "2.4")  # a version of everything means nothing
        with db.session() as con:
            self.assertEqual(con.execute("SELECT version FROM my_product WHERE product=''").fetchone()[0], "")

    def test_similar_names_are_asked_once(self):
        self.kev(OLD, ("CVE-2026-0061", "Example", "Gateway Pro", "2026-12-30"))
        self.add("Example", "Gateway")
        page = self.client.get("/products").text
        self.assertIn("Are they yours too?", page)
        with db.session() as con:
            pid = con.execute("SELECT id FROM my_product").fetchone()[0]
        answer = {"product_id": pid, "name": "Example Gateway Pro"}
        page = self.post("/products/name", **answer, same="no")
        self.assertNotIn("CVE-2026-0061", page)
        self.assertNotIn("Are they yours too?", page)
        self.assertIn("Left out: Example Gateway Pro", page)
        self.assertEqual(self.news(), [])
        page = self.post("/products/name", **answer, same="yes")
        self.assertIn("CVE-2026-0061", page)
        self.assertNotIn("similar name</span>", page)
        self.assertIn("Counted as yours: Example Gateway Pro", page)
        self.assertIn("Are they yours too?", self.post("/products/name", **answer))  # undo
        self.post("/products/name", **answer, same="no")
        self.post("/products/remove", product_id=pid)
        with db.session() as con:
            self.assertEqual(con.execute("SELECT count(*) FROM my_product_name").fetchone()[0], 0)

    def test_the_first_version_of_these_tables_is_upgraded(self):
        with db.session() as con:
            con.executescript("""DROP TABLE cve_product; DROP TABLE my_product_name; DROP TABLE my_product;
                CREATE TABLE cve_product (cve TEXT, vendor TEXT, product TEXT, PRIMARY KEY (cve, vendor, product));
                INSERT INTO cve_product VALUES('CVE-2020-0001', 'Example', 'Gateway');
                CREATE TABLE my_product (id INTEGER PRIMARY KEY, vendor TEXT NOT NULL COLLATE NOCASE,
                    product TEXT NOT NULL COLLATE NOCASE, added INTEGER NOT NULL, UNIQUE(vendor, product));
                INSERT INTO my_product VALUES(1, 'Example', 'Gateway', 5);""")
            db.set_meta(con, "euvd:all", NOW)
        for _ in range(2):  # safe to repeat
            with db.session() as con:
                db.prepare(con)
                self.assertEqual(con.execute("SELECT count(*) FROM cve_product").fetchone()[0], 0)
                self.assertIsNone(db.get_meta(con, "euvd:all"))  # so the names are downloaded again
                self.assertEqual(
                    dict(con.execute("SELECT * FROM my_product").fetchone()),
                    {"id": 1, "vendor": "Example", "product": "Gateway", "added": 5, "version": ""},
                )


class CollectorTests(Base):
    """ENISA is asked for every exploited and high-EPSS CVE, never for a product."""

    def setUp(self):
        super().setUp()
        self.asked, self.entries, self.status, self.nvd = [], dict(SAVED), 200, []

        def answer(request):
            q = dict(request.url.params)
            self.asked.append(q)
            if request.url.host == "services.nvd.nist.gov":
                status = self.nvd.pop(0) if self.nvd else 200
                rows = [NVD[c] for c in q["cveIds"].split(",") if c in NVD]
                return httpx.Response(status, json={"vulnerabilities": rows} if status == 200 else None)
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
            mock.patch.object(euvd.time, "sleep", lambda s: self.slept.append(s)),
            mock.patch.object(collectors, "log"),
        ):
            p.start()
            self.addCleanup(p.stop)

        self.slept = []

    def run_feed(self, feed="euvd"):
        self.asked.clear()
        self.slept.clear()
        return collectors.run(feed)

    def stored(self):
        with db.session() as con:
            return {r[0] for r in con.execute("SELECT cve FROM cve_product WHERE source='enisa'")}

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
        self.names(("CVE-2023-22232", "adobe", "connect"), ("CVE-2026-0003", "x", "y"), source="nvd")
        self.kev(OLD, ("CVE-2026-0003", "x", "y", "2026-01-01"))
        self.run_feed()
        self.assertEqual(self.asked, [{"id": "CVE-2026-0003"}])  # NVD's answer does not replace ENISA's
        self.t += 31 * DAY
        del self.entries["CVE-2023-22232"]
        self.run_feed()
        self.assertIn("CVE-2023-22232", self.nvd_rows())
        self.assertEqual(len(self.asked), 2)
        self.assertNotIn("CVE-2023-22232", self.stored())

    def test_all_pages_are_read(self):
        self.entries = {c: entry(c, ("Example", "Gateway")) for c in (f"CVE-2026-{n}" for n in range(1000, 1250))}
        self.run_feed()
        self.assertEqual(len(self.stored()), 250)
        self.assertEqual([q["page"] for q in self.asked if "exploited" in q], ["0", "1", "2"])
        self.assertEqual(self.slept, [euvd.PAUSE] * len(self.asked))  # one at a time, with a pause before each

    def test_a_refusal_ends_the_requests_for_a_day(self):
        for status in (403, 429):
            with self.subTest(status):
                self.status = status
                self.assertIn(f"HTTP {status}", self.run_feed()["error"])
                self.assertEqual(len(self.asked), 1)
                self.t += 23 * 3600
                self.assertIn("Asking again in 1 h", self.run_feed()["error"])
                self.assertEqual(self.asked, [])
                self.t += 3601
        self.status = 200
        self.assertEqual(self.run_feed()["status"], "ok")

    def test_a_bad_answer_keeps_the_names(self):
        self.entries = {c: entry(c, ("Example", "Gateway")) for c in (f"CVE-2026-{n}" for n in range(1000, 1010))}
        self.run_feed()
        before = self.stored()
        good = dict(self.entries)
        for entries, status, error in (
            (good, 503, "503"),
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

    def nvd_rows(self):
        with db.session() as con:
            return {
                r[0]: r[1]
                for r in con.execute("SELECT cve, max(product) FROM cve_product WHERE source='nvd' GROUP BY cve")
            }

    def test_nvd_is_asked_in_groups_and_only_when_needed(self):
        self.add("Secret Vendor", "Secret Product", "1.2.3")
        self.kev(
            *((c, "x", "y", "2026-01-01") for c in NVD),
            *((f"CVE-2019-{n}", "x", "y", "2026-01-01") for n in range(1000, 1060)),
        )
        self.assertEqual(self.run_feed("nvd")["status"], "ok")
        groups = [q["cveIds"].split(",") for q in self.asked]
        self.assertEqual([len(g) for g in groups], [50, 14])
        self.assertEqual(groups[0][:3], ["CVE-2026-141170", "CVE-2023-1389", "CVE-2019-1059"])  # the newest first
        self.assertTrue(all(set(q) == {"cveIds"} for q in self.asked))
        self.assertEqual(self.slept, [nvd.PAUSE])
        rows = self.nvd_rows()
        self.assertEqual(len(rows), 64)
        self.assertEqual(
            (rows["CVE-2023-1389"], rows["CVE-2026-141170"], rows["CVE-2019-1000"]), ("archer ax21 firmware", "", "")
        )
        self.run_feed("nvd")
        self.assertEqual(self.asked, [])
        self.t += 8 * DAY
        self.run_feed("nvd")  # those without an answer, again after a week
        self.assertEqual(sum(len(q["cveIds"].split(",")) for q in self.asked), 61)
        self.t += 85 * DAY
        self.run_feed("nvd")
        self.assertIn("CVE-2023-1389", ",".join(q["cveIds"] for q in self.asked))

    def test_nvd_fails_often_and_what_came_is_kept(self):
        self.kev(*((f"CVE-2019-{n}", "x", "y", "2026-01-01") for n in range(1000, 1200)))
        self.nvd = [500, 200, 503, 503, 503, 200]
        self.assertEqual(self.run_feed("nvd")["status"], "ok")
        self.assertEqual((len(self.asked), len(self.nvd_rows())), (8, 200))
        self.t += 8 * DAY
        self.nvd = [200, 500, 500, 500, 500]
        self.assertEqual(self.run_feed("nvd")["status"], "ok")
        with db.session() as con:
            self.assertEqual(con.execute("SELECT count(*) FROM cve_product WHERE ts=?", (self.t,)).fetchone()[0], 50)
            state = con.execute("SELECT source_date FROM feed_state WHERE feed='nvd'").fetchone()[0]
        self.assertEqual(state, "150 CVEs left to read")
        for failures in ([500] * 4, [403], [429]):
            self.nvd = list(failures)
            self.assertIn(str(failures[0]), self.run_feed("nvd")["error"])
            self.assertEqual(len(self.asked), len(failures))
        self.assertEqual(len(self.nvd_rows()), 200)

    def test_one_run_leaves_time_for_the_other_feeds(self):
        self.kev(*((f"CVE-2019-{n}", "x", "y", "2026-01-01") for n in range(1000, 1200)))
        clock = iter(range(0, 10_000, 40))
        with mock.patch.object(nvd.time, "monotonic", lambda: next(clock)):
            self.run_feed("nvd")
        self.assertEqual(len(self.asked), 3)

    def test_an_ignored_filter_does_not_load_the_whole_database(self):
        with (
            mock.patch.object(euvd, "_get", return_value=httpx.Response(200, json={"items": [], "total": 500_000},
                              request=httpx.Request("GET", euvd.API))),
            self.assertRaisesRegex(ValueError, "500,000 entries"),
        ):  # fmt: skip
            euvd.everything(None)


if __name__ == "__main__":
    unittest.main()
