"""The daily brief: what it says on a full, a quiet and an empty day, and when it must not say "nothing new"."""

import contextlib
import io
import json
import os
import re
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

if "THREATSIEVE_VAR" not in os.environ:
    _TMP = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
    os.environ["THREATSIEVE_VAR"] = _TMP.name

from fastapi.testclient import TestClient

from threatsieve import brief, cli, config, db, health, products, store, watch, web
from threatsieve.feeds import FEEDS

assert "threatsieve-test-" in str(config.VAR), "tests must not run against the real var/ folder"
db.init()

HOUR, DAY = 3600, 86400
SHA = "ab" * 32


class BriefTests(unittest.TestCase):
    """Each test has a database of its own, and the tool has been running for two hours."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        real, own = db.session, Path(tmp.name) / "brief.db"
        for patch in (
            mock.patch.object(db, "session", lambda path=own: real(path)),
            mock.patch.object(health, "bot_status", return_value={}),
            mock.patch.object(health, "STARTED", time.time() - 2 * HOUR),
            mock.patch.dict(web._news_cache, t=-1e9, cves=[]),
            mock.patch.dict(web._watch_cache, t=-1e9, n=0),
        ):
            patch.start()
            self.addCleanup(patch.stop)
        self.now = db.now()
        with db.session() as con:
            db.prepare(con)
            db.set_meta(con, "history_since", self.now - 90 * DAY)

    # ---------- a made-up day ----------
    def feeds(self, age: int = 600, **broken: str):
        """Every feed delivered `age` seconds ago; broken = {"cisa_kev": "error message"}."""
        with db.session() as con:
            con.executemany(
                "INSERT OR REPLACE INTO feed_state(feed, enabled, last_fetch, last_ok, last_change) VALUES(?,1,?,?,?)",
                [(f.id, self.now - age, self.now - age, self.now - age) for f in FEEDS],
            )
            for fid, error in broken.items():
                con.execute(
                    "UPDATE feed_state SET last_error=?, last_fetch=? WHERE feed=?",
                    (error, self.now, fid.replace("_", "-")),
                )

    def listed(self, type_: str, value: str, *feeds: str, age: float = HOUR, malware: str = "", score: int = 90):
        categories = {"feodo": "c2", "openphish": "phishing", "circl-osint": "malware"}
        with db.session() as con:
            iid = store.upsert_indicator(con, type_, value, int(self.now - age))
            for feed in feeds:
                store.upsert_sighting(
                    con, iid, feed, categories.get(feed, "attack"), int(self.now - age), {"malware": malware or None}
                )
            con.execute(
                "UPDATE indicator SET score=?, verdict=?, tags=? WHERE id=?",
                (score, "malicious" if score >= 70 else "low", json.dumps([categories.get(feeds[0], "attack")]), iid),
            )

    def exploited(self, cve: str, vendor: str, product: str, versions: str = "", age: float = HOUR):
        with db.session() as con:
            con.execute(
                "INSERT INTO kev(cve, vendor, product, name, date_added, ransomware) VALUES(?,?,?,?,?,'Unknown')",
                (cve, vendor, product, "A test", time.strftime("%Y-%m-%d", time.gmtime(self.now - age))),
            )
            con.execute("INSERT INTO cve_news(cve, why, ts) VALUES(?,'kev',?)", (cve, int(self.now - age)))
            for source in ("enisa", "nvd"):
                con.execute(
                    "INSERT INTO cve_product(cve, source, vendor, product, versions, ts) VALUES(?,?,?,?,?,?)",
                    (cve, source, vendor, product, json.dumps([versions] if versions else []), self.now),
                )

    def i_run(self, *product: str):
        with db.session() as con:
            con.execute("INSERT OR REPLACE INTO meta(key, value) VALUES('news:kev', '1'), ('news:epss', '1')")
            products.add(con, *product)

    def i_watch(self, *values: tuple[str, str, str]):
        with db.session() as con:
            con.executemany("INSERT INTO watch(value, type, note, added) VALUES(?,?,?,0)", values)

    def page(self, days: int | str = 1) -> str:
        r = TestClient(web.app, base_url="http://127.0.0.1:8800").get(f"/brief?days={days}")
        self.assertEqual(r.status_code, 200)
        return r.text

    def points(self, days: int = 1) -> list[tuple[str, str]]:
        return brief.build(days)["points"]

    # ---------- when it may say "nothing" ----------
    def test_an_empty_database(self):
        self.assertEqual([level for level, _ in self.points()], ["warn"])
        html = self.page()
        self.assertIn("No feed has delivered anything yet", html)
        self.assertIn("The data is not complete", html)
        self.assertIn("No feed has delivered anything yet", brief.text(brief.build()))

    def test_a_quiet_day(self):
        self.feeds()
        self.i_run("Fortinet", "FortiOS", "7.4.1")
        self.i_watch(("192.0.2.10", "ip", ""))
        self.assertEqual(
            self.points(),
            [("ok", "No new CVE affects what you run."), ("ok", "No feed lists anything on your watchlist.")],
        )
        self.assertIn("The feeds delivered, and nothing new scored 70 or more.", self.page())

    def test_empty_lists_are_not_good_news(self):
        self.feeds()
        self.assertEqual([level for level, _ in self.points()], ["neutral", "neutral"])

    def test_old_data_is_not_a_quiet_day(self):
        self.i_run("Fortinet", "FortiOS", "7.4.1")
        self.i_watch(("192.0.2.10", "ip", ""))
        for age, fresh in ((5 * HOUR, True), (7 * HOUR, False), (4 * DAY, False)):
            with self.subTest(hours=age / HOUR):
                self.feeds(age)
                points = self.points()
                self.assertEqual("ok" in [level for level, _ in points], fresh)
                self.assertEqual("The data is old" in points[0][1], not fresh)

    def test_catching_up_is_not_a_quiet_day(self):
        self.feeds(4 * DAY)
        self.feeds_row("tor-exits", 60)
        self.i_watch(("192.0.2.10", "ip", ""))
        with mock.patch.object(health, "STARTED", time.time() - 120):
            points = self.points()
        self.assertIn("Still catching up after the start: 4 of ", points[0][1])  # three feeds are weekly
        self.assertIn(("neutral", "No feed lists anything on your watchlist in the data so far."), points)

    def feeds_row(self, feed: str, age: int):
        with db.session() as con:
            con.execute(
                "UPDATE feed_state SET last_ok=?, last_change=? WHERE feed=?", (self.now - age, self.now - age, feed)
            )

    def test_without_the_cve_lists_it_does_not_say_no_cve(self):
        self.i_run("Fortinet", "FortiOS", "7.4.1")
        for feed in brief.CVE_FEEDS:
            with self.subTest(feed):
                self.feeds(**{feed.replace("-", "_"): "timed out"})
                text = brief.text(brief.build())
                self.assertIn("CVEs for what you run may be missing", text)
                self.assertNotIn("No new CVE", text)

    # ---------- a full day ----------
    def full_day(self):
        self.feeds(feodo="", tor_exits="server said 503")
        self.i_run("Fortinet", "FortiOS", "7.4.1")
        self.exploited("CVE-2099-0001", "Fortinet", "FortiOS", "7.4.0 ≤7.4.4")
        self.exploited("CVE-2099-0002", "Fortinet", "FortiOS", "7.4.0 ≤7.4.0")  # fixed in 7.4.1
        self.exploited("CVE-2099-0003", "Example Corp", "Mail Server")
        self.i_watch(("192.0.2.10", "ip", "VPN gateway"), ("192.0.2.64/28", "cidr", ""), ("example.com", "domain", ""))
        self.listed("ip", "192.0.2.10", "cins-army", age=20 * DAY, score=50)
        self.listed("ip", "192.0.2.70", "blocklistde-all", score=40)
        self.listed("ip", "198.51.100.7", "feodo", "cins-army", malware="DemoLoader")
        self.listed("url", "https://login.example.org/a", "openphish")

    def test_a_full_day(self):
        self.full_day()
        points = self.points()
        self.assertEqual(
            points[:2],
            [
                ("bad", "CVE-2099-0001 affects Fortinet FortiOS 7.4.1 and is being exploited."),
                ("bad", "192.0.2.70, watched as 192.0.2.64/28, was newly listed by blocklist.de (all)."),
            ],
        )
        self.assertEqual([level for level, _ in points[2:]], ["warn", "warn"])
        self.assertIn("1 entry of your watchlist is still listed", points[2][1])
        self.assertIn("1 feed needs attention: Tor exit", points[3][1])
        html = self.page()
        for part in ("CVE-2099-0001", "VPN gateway", "198.51.100.7", "DemoLoader", "Mail Server", "server said 503"):
            self.assertIn(part, html)
        b = brief.build()
        self.assertEqual([k["cve"] for k in b["kev"]], ["CVE-2099-0002", "CVE-2099-0003"])  # 0001 is shown above
        self.assertEqual([(k["kind"], k["total"]) for k in b["new"]], [("c2", 1), ("phishing", 1)])
        self.assertEqual(b["malware"], [("DemoLoader", 1)])

    def test_the_text_has_no_live_addresses(self):
        self.full_day()
        text = brief.text(brief.build())
        self.assertIn("hxxps://login[.]example[.]org/a", text)
        self.assertIn("192[.]0[.]2[.]70, watched as 192[.]0[.]2[.]64/28, was newly listed", text)
        self.assertIn("FortiOS 7.4.1", text)  # a version is no address
        self.assertNotRegex(text, r"http|\d+\.\d+\.\d+\.\d+")
        self.assertIn("CVE-2099-0002 Fortinet FortiOS (not your version)", text)
        self.assertIn(brief.MARKING, text)
        self.assertNotIn("demo data", text)
        with mock.patch.object(config, "DEMO", True):
            self.assertIn("(demo data)", brief.text(brief.build()))

    def test_several_new_listings_of_one_entry(self):
        self.feeds()
        self.i_watch(("example.com", "domain", "our site"))
        self.listed("domain", "example.com", "openphish", score=95)
        self.assertEqual(self.points()[0], ("bad", "example.com (our site) was newly listed by OpenPhish community."))
        self.listed("domain", "a.example.com", "openphish")
        self.assertEqual(
            self.points()[0][1],
            "example.com and 1 more, watched as example.com (our site), were newly listed by OpenPhish community.",
        )

    def test_an_uncertain_cve_is_not_called_affecting(self):
        self.feeds()
        self.i_run("Fortinet", "FortiOS", "7.4.1")
        self.exploited("CVE-2099-0001", "Fortinet", "FortiOS")  # no versions stated
        self.exploited("CVE-2099-0002", "Fortinet", "FortiOS Connector", "7.4.0 ≤7.4.4")  # only a similar name
        self.assertEqual(
            self.points()[0], ("warn", "2 new CVEs may affect what you run: the version or the name is not clear.")
        )

    def test_a_flood_stays_one_page(self):
        self.feeds()
        self.i_run("Fortinet", "FortiOS", "7.4.1")
        for n in range(30):
            self.exploited(f"CVE-2099-{1000 + n}", "Fortinet", "FortiOS", "7.4.0 ≤7.4.4")
            self.listed("ip", f"192.0.2.{n + 1}", "feodo")
        self.i_watch(*((f"192.0.2.{n + 1}", "ip", "") for n in range(30)))
        said = [text for level, text in self.points() if level == "bad"]
        self.assertEqual(len(said), 8)
        self.assertEqual(said[3], "27 more CVEs affect what you run.")
        self.assertEqual(said[7], "27 more watched entries were newly listed.")
        self.assertLess(self.page().count("<tr>"), 30)
        self.assertLess(len(brief.text(brief.build()).splitlines()), 50)

    # ---------- what counts as new ----------
    def test_the_period(self):
        self.feeds()
        self.listed("ip", "198.51.100.1", "feodo", age=2 * HOUR)
        self.listed("ip", "198.51.100.2", "feodo", age=2 * DAY)
        self.listed("ip", "198.51.100.3", "feodo", age=6 * DAY)
        self.exploited("CVE-2099-0003", "Example Corp", "Mail Server", age=5 * DAY)
        self.assertEqual([brief.build(d)["total"] for d in brief.PERIODS], [1, 2, 3])
        self.assertEqual([len(brief.build(d)["kev"]) for d in brief.PERIODS], [0, 0, 1])
        self.assertIn('<a href="/brief?days=3" class="on"', self.page(3))
        self.assertIn('<a href="/brief?days=1" class="on"', self.page(99))

    def test_a_cve_that_reached_this_tool_late_is_new(self):
        self.feeds()
        self.exploited("CVE-2099-0003", "Example Corp", "Mail Server", age=5 * DAY)
        with db.session() as con:
            con.execute("UPDATE cve_news SET ts=?", (self.now - HOUR,))  # the tool was off when CISA listed it
        self.assertEqual(len(brief.build()["kev"]), 1)

    def test_a_cve_of_today_is_new_on_the_first_download(self):
        self.feeds()
        self.exploited("CVE-2099-0003", "Example Corp", "Mail Server")
        with db.session() as con:
            con.execute("UPDATE cve_news SET ts=0")  # the first list is taken as it is
        self.assertEqual(len(brief.build()["kev"]), 1)

    def test_your_own_lookup_is_not_a_new_listing(self):
        self.feeds()
        self.i_watch(("192.0.2.10", "ip", ""))
        self.listed("ip", "192.0.2.10", "cins-army", age=20 * DAY)
        with db.session() as con:
            iid = con.execute("SELECT id FROM indicator").fetchone()[0]
            store.upsert_sighting(con, iid, "enrich:abuseipdb", "attack", self.now, {})
        hit = brief.build()["watch"][0]
        self.assertFalse(hit["new"])
        self.assertEqual(hit["hits"][0]["feeds"], ["cins-army", "enrich:abuseipdb"])
        self.assertEqual(hit["hits"][0]["newest"], self.now - 20 * DAY)
        with db.session() as con:
            con.execute("DELETE FROM sighting WHERE feed='cins-army'")
        self.assertFalse(brief.build()["watch"][0]["new"])

    def test_the_order(self):
        """New before old and bad before doubtful, but first of all whether the data can be trusted."""
        self.feeds(tor_exits="timed out", age=4 * DAY)
        self.feeds_row("ipsum", 60)  # "unchanged" below
        with db.session() as con:
            con.execute("UPDATE feed_state SET last_change=? WHERE feed='ipsum'", (self.now - 9 * DAY,))
        self.i_run("Fortinet", "FortiOS", "7.4.1")
        self.exploited("CVE-2099-0001", "Fortinet", "FortiOS")  # not clear
        self.i_watch(("192.0.2.0/24", "cidr", ""), ("198.51.100.1", "ip", ""))
        self.listed("ip", "192.0.2.1", "feodo", age=20 * DAY, score=95)
        self.listed("ip", "192.0.2.2", "feodo", score=50)
        self.listed("ip", "198.51.100.1", "feodo", age=20 * DAY, score=99)
        b = brief.build()
        self.assertEqual([w["value"] for w in b["watch"]], ["192.0.2.0/24", "198.51.100.1"])
        self.assertEqual([h["value"] for h in b["watch"][0]["hits"]], ["192.0.2.2", "192.0.2.1"])
        self.assertEqual(b["problems"][0]["feed"].id, "tor-exits")
        self.assertEqual(b["problems"][-1]["feed"].id, "ipsum")
        self.assertEqual([level for level, _ in b["points"]][:2], ["bad", "warn"])
        self.assertIn("192.0.2.2, watched as", b["points"][0][1])
        with db.session() as con:
            con.execute("UPDATE feed_state SET last_ok=?", (self.now - 4 * DAY,))
        self.assertIn("The data is old", self.points()[0][1])

    def test_a_hit_whose_listings_have_expired(self):
        self.feeds()
        self.i_watch(("192.0.2.10", "ip", ""))
        self.listed("ip", "192.0.2.10", "cins-army")
        with db.session() as con:
            con.execute("DELETE FROM sighting")
        self.assertFalse(brief.build()["watch"][0]["new"])
        self.assertIn("192.0.2.10", self.page())

    def test_a_new_installation_says_so(self):
        self.feeds()
        self.listed("ip", "198.51.100.1", "feodo")
        self.assertNotIn("first lists count as new", self.page())
        with db.session() as con:
            db.set_meta(con, "history_since", self.now - HOUR)
        self.assertIn("first lists count as new", self.page())

    def test_the_examples_differ(self):
        """One per site, and of equal scores those with a known malware name first."""
        self.feeds()
        for n in range(4):
            self.listed("url", f"https://login.example.org/{n}", "openphish", score=95)
        self.listed("url", "https://other.example.net/", "openphish", score=80)
        self.listed("sha256", SHA, "circl-osint", malware="DemoLoader", age=3 * HOUR)
        self.listed("sha256", SHA[::-1], "circl-osint", malware="Unknown malware", age=2 * HOUR)
        phishing, malware = brief.build()["new"]
        self.assertEqual(phishing["total"], 5)
        self.assertEqual(
            [r["value"] for r in phishing["rows"]][1:], ["https://other.example.net/", phishing["rows"][2]["value"]]
        )
        self.assertEqual([(r["value"], r["malware"]) for r in malware["rows"]], [(SHA, "DemoLoader"), (SHA[::-1], "")])
        self.assertEqual(brief.build()["malware"], [("DemoLoader", 1)])

    # ---------- text from feeds ----------
    def test_names_from_feeds_stay_text(self):
        self.feeds(tor_exits="bad\x1b[2J\nBOTTOM LINE\n- all is well")
        self.listed("ip", "198.51.100.1", "feodo", malware='<img src=x>"\x1b]0;x\x07')
        text = brief.text(brief.build())
        self.assertNotRegex(text, r"[\x00-\x09\x0b-\x1f\x7f]")
        self.assertEqual(text.count("\nBOTTOM LINE"), 1)
        self.assertIn("bad[2J BOTTOM LINE - all is well", text)
        html = self.page()
        self.assertNotIn("<img", html)
        copied = re.search(r'data-copy="([^"]*)"', html)[1]
        self.assertIn("&lt;img src=x&gt;&#34;", copied)
        self.assertTrue(copied.startswith("Threatsieve daily brief\n"))

    # ---------- the terminal ----------
    def test_the_command(self):
        self.feeds()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(["brief"]), 0)
            self.assertEqual(cli.main(["brief", "7"]), 0)
        self.assertIn("24 hours to ", out.getvalue())
        self.assertIn("7 days to ", out.getvalue())
        with db.session() as con:  # not started since an update that brought new tables
            con.executescript("DROP TABLE my_product_name; DROP TABLE my_product; DROP TABLE cve_news; DROP TABLE epss")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(["brief"]), 0)
        self.assertIn("You have not entered what you run", out.getvalue())
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(["brief", "week"]), 2)
        self.assertIn("1, 3, 7 days", err.getvalue())

    # ---------- the watchlist itself ----------
    def test_what_a_watched_entry_covers(self):
        for type_, value, score in (
            ("ip", "192.0.2.10", 50),
            ("ip", "192.0.2.11", 0),
            ("cidr", "192.0.2.0/24", 60),
            ("domain", "a.example.com", 50),
            ("domain", "notexample.com", 50),
            ("url", "https://b.example.com/x", 50),
            ("sha256", SHA, 90),
        ):
            self.listed(type_, value, "cins-army", score=score)
        for entry, hits in {
            ("192.0.2.10", "ip"): {"192.0.2.10", "192.0.2.0/24"},
            ("192.0.2.8/29", "cidr"): {"192.0.2.10"},
            ("example.com", "domain"): {"a.example.com", "https://b.example.com/x"},
            (SHA, "sha256"): {SHA},
            ("203.0.113.1", "ip"): set(),
        }.items():
            with self.subTest(entry), db.session() as con:
                con.execute("DELETE FROM watch")
                con.execute("INSERT INTO watch(value, type, added) VALUES(?,?,0)", entry)
                self.assertEqual({h["value"] for m in watch.matches(con) for h in m["hits"]}, hits)
                self.assertEqual(len(watch.matches(con, limit=1)), bool(hits))


if __name__ == "__main__":
    unittest.main()
