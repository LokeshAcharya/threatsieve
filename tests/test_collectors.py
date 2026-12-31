"""Collectors against a fake server: failures must be visible, keep the old data and be retried."""

import json
import os
import tempfile
import unittest
from unittest import mock

if "THREATSIEVE_VAR" not in os.environ:
    _TMP = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
    os.environ["THREATSIEVE_VAR"] = _TMP.name

import httpx
from fastapi.testclient import TestClient

from threatsieve import collectors, config, db, enrich, health, reports, retry, store, web

assert "threatsieve-test-" in str(config.VAR), "tests must not run against the real var/ folder"
db.init()
collectors.log.disabled = retry.log.disabled = True  # failures are the point here

HOUR, DAY = 3600, 86400
REAL_CLIENT = httpx.Client
KEV = json.dumps({"vulnerabilities": [{"cveID": f"CVE-2020-{n:04d}"} for n in range(1000, 1010)]}).encode()
PAGE = "<html><h2>x</h2>" + "<p>filler</p>" * 50 + "<h2>Indicators of compromise</h2><p>{}</p></html>"


class Server:
    """Answers from a dict url -> body | status | (status, headers, body) | exception. Honours ETags."""

    def __init__(self):
        self.pages, self.asked = {}, []

    def __call__(self, request):
        url = str(request.url)
        self.asked.append(url)
        a = self.pages.get(url, 404)
        if isinstance(a, Exception):
            raise a
        if isinstance(a, int):
            return httpx.Response(a)
        status, headers, body = a if isinstance(a, tuple) else (200, {}, a)
        if headers.get("etag") and request.headers.get("if-none-match") == headers["etag"]:
            return httpx.Response(304)
        return httpx.Response(status, headers=headers, content=body)

    def client(self, **kw):
        return REAL_CLIENT(transport=httpx.MockTransport(self), **kw)


class Base(unittest.TestCase):
    def setUp(self):
        self.clean()
        self.addCleanup(self.clean)
        self.server = Server()
        self.t = db.now()
        for p in (
            mock.patch.object(httpx, "Client", self.server.client),
            mock.patch.object(store.ioc, "is_public_ip", lambda v: v.startswith(("192.0.2.", "198.51.100."))),
            mock.patch.dict(collectors.FLOOR, {"cisa-kev": 3, "epss": 3, "iptoasn": 1, "tranco": 1, "umbrella": 1}),
            mock.patch.object(db, "now", lambda: self.t),
        ):
            p.start()
            self.addCleanup(p.stop)

    def clean(self):
        enrich.forget_failures()
        with db.session() as con:
            for t in (
                "indicator",
                "feed_state",
                "kev",
                "epss",
                "report",
                "retry_item",
                "allow_domain",
                "enrichment",
                "quota",
            ):
                con.execute(f"DELETE FROM {t}")  # noqa: S608 - fixed names
            con.execute("DELETE FROM meta WHERE key <> 'history_since'")

    def serve(self, feed, answer):
        self.server.pages[collectors.FEEDS_BY_ID[feed].url] = answer

    def run_feed(self, feed, answer=None, **kw):
        if answer is not None:
            self.serve(feed, answer)
        return collectors.run(feed, **kw)

    def one(self, sql, *args):
        with db.session() as con:
            return con.execute(sql, args).fetchone()[0]

    def status(self, feed):
        with mock.patch.object(health, "bot_status", lambda *a, **k: {}):
            row = next(r for r in health.feeds_overview() if r["feed"].id == feed)
        return row["status"], row["message"]


class DownloadTests(Base):
    def test_a_failed_parse_is_not_hidden_by_the_next_304(self):
        broken = (200, {"etag": '"1"'}, b'{"vulnerabilities": [')
        self.assertEqual(self.run_feed("cisa-kev", broken)["status"], "error")
        self.assertEqual(self.run_feed("cisa-kev")["status"], "error")
        self.assertEqual(self.status("cisa-kev")[0], "error")

    def test_a_good_download_is_conditional_next_time_unless_forced(self):
        self.assertEqual(self.run_feed("cisa-kev", (200, {"etag": '"1"'}, KEV))["status"], "ok")
        self.assertEqual(self.run_feed("cisa-kev")["status"], "not modified")
        self.assertEqual(self.run_feed("cisa-kev", force=True)["status"], "ok")

    def test_a_failed_parse_keeps_the_version_of_the_data_we_have(self):
        self.run_feed("cisa-kev", (200, {"etag": '"1"'}, KEV))
        self.run_feed("cisa-kev", (200, {"etag": '"2"'}, b"oops"))
        self.assertEqual(self.run_feed("cisa-kev", (200, {"etag": '"1"'}, KEV))["status"], "not modified")

    def test_every_downloaded_feed_refuses_junk_and_keeps_its_data(self):
        """Loops over all parsers, so a new feed is covered without a new test."""
        with db.session() as con:
            con.execute("INSERT INTO kev(cve) VALUES('CVE-2020-0001')")
            con.execute("INSERT INTO epss VALUES('CVE-2020-0001',0.5,0.9)")
            con.execute("INSERT INTO allow_domain VALUES('example.com',1,'tranco')")
            con.execute("INSERT OR REPLACE INTO asn_range VALUES(1,2,64500,NULL,'TEST')")
        with mock.patch.object(config, "api_key", return_value="k"):
            for feed in collectors.PARSERS:
                url = collectors.FEEDS_BY_ID[feed].url.replace("{key}", "k")
                if feed == "abuseipdb-blacklist":
                    url += "?limit=10000"
                for body in (b"Service temporarily unavailable", b"\n", b"{}", b"[]", b""):
                    with self.subTest(feed=feed, body=body):
                        self.server.pages[url] = body
                        self.t += 2 * HOUR
                        self.assertEqual(collectors.run(feed)["status"], "error")
        for table in ("kev", "epss", "allow_domain", "asn_range"):
            self.assertGreaterEqual(self.one(f"SELECT count(*) FROM {table}"), 1, table)  # noqa: S608 - fixed names

    def test_a_table_does_not_shrink_by_half_unless_it_stays_that_way(self):
        self.run_feed("cisa-kev", KEV)
        small = json.dumps({"vulnerabilities": json.loads(KEV)["vulnerabilities"][:4]}).encode()
        r = self.run_feed("cisa-kev", small)
        self.assertIn("shrank from 10 to 4", r["error"])
        self.t += 2 * DAY
        self.assertEqual(self.run_feed("cisa-kev")["status"], "error")
        self.assertEqual(self.one("SELECT count(*) FROM kev"), 10)
        self.t += 2 * DAY
        self.assertEqual(self.run_feed("cisa-kev")["status"], "ok")
        self.assertEqual(self.one("SELECT count(*) FROM kev"), 4)

    def test_304_means_still_listed(self):
        self.run_feed("tor-exits", (200, {"etag": '"1"'}, b"192.0.2.1\n192.0.2.2\n"))
        first = self.t
        self.t += DAY
        self.run_feed("tor-exits", (200, {"etag": '"2"'}, b"192.0.2.1\n"))
        self.t += 100 * DAY
        self.assertEqual(self.run_feed("tor-exits")["status"], "not modified")
        for ip, seen in (("192.0.2.1", self.t), ("192.0.2.2", first)):  # .2 left the list earlier
            self.assertEqual(self.one("SELECT last_seen FROM indicator WHERE value=?", ip), seen)
            self.assertEqual(
                self.one(
                    "SELECT s.collected_at FROM sighting s JOIN indicator i ON i.id=indicator_id WHERE value=?", ip
                ),
                seen,
            )

    def test_tranco_and_umbrella_do_not_overwrite_each_other(self):
        def zipped(*names):
            import io
            import zipfile

            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as z:
                z.writestr("top-1m.csv", "".join(f"{i + 1},{n}\n" for i, n in enumerate(names)))
            return buf.getvalue()

        self.run_feed("tranco", zipped("example.com", "example.org"))
        self.run_feed("umbrella", zipped("example.net", "example.org", "example.com"))
        with db.session() as con:
            self.assertEqual(store.allowlist_rank(con, "example.com"), (1, "tranco"))
        self.run_feed("umbrella", zipped("example.net", "example.edu"))
        with db.session() as con:
            self.assertEqual(store.allowlist_rank(con, "example.com"), (1, "tranco"))

    def test_spamhaus_is_never_asked_twice_in_an_hour(self):
        self.run_feed("spamhaus-asndrop", 503)
        self.assertIn("too soon", self.run_feed("spamhaus-asndrop", force=True)["status"])
        self.assertEqual(len(self.server.asked), 1)
        self.t += HOUR
        self.run_feed("spamhaus-asndrop")
        self.assertEqual(len(self.server.asked), 2)


ITEM = "<item><title>T</title><link>https://blog.example.com/{0}</link><description>short</description></item>"


class BlogTests(Base):
    def setUp(self):
        super().setUp()
        self.article = "https://blog.example.com/1"
        p = mock.patch.object(
            reports,
            "SOURCES",
            [("a", "Blog A", "https://a.example.com/f", False), ("b", "Blog B", "https://b.example.com/f", False)],
        )
        p.start()
        self.addCleanup(p.stop)
        self.server.pages["https://a.example.com/f"] = f"<rss><channel>{ITEM.format(1)}</channel></rss>".encode()
        self.server.pages["https://b.example.com/f"] = f"<rss><channel>{ITEM.format(1)}</channel></rss>".encode()
        self.html = (200, {"content-type": "text/html"}, PAGE.format("192.0.2.77").encode())
        self.server.pages[self.article] = self.html

    def test_all_blogs_down_is_an_error_and_one_is_partial(self):
        self.server.pages["https://a.example.com/f"] = 503
        self.assertEqual(collectors.run("blog-reports")["status"], "ok")
        status, message = self.status("blog-reports")
        self.assertEqual(status, "partial")
        self.assertIn("Blog A", message)
        self.server.pages["https://b.example.com/f"] = b"<html>maintenance"
        self.t += HOUR
        self.assertEqual(collectors.run("blog-reports")["status"], "error")
        self.assertEqual(self.status("blog-reports")[0], "error")

    def test_an_article_that_failed_is_read_later(self):
        for failure in (503, httpx.ConnectError("down")):
            with self.subTest(failure=failure):
                self.clean()
                self.server.pages[self.article] = failure
                collectors.run("blog-reports")
                self.assertEqual(self.one("SELECT ioc_count FROM report"), 0)
                self.assertEqual(self.status("blog-reports")[0], "partial")
                self.server.pages[self.article] = self.html
                collectors.run("blog-reports")
                self.assertEqual(self.one("SELECT ioc_count FROM report"), 0)  # not yet: it waits an hour
                self.t += HOUR
                collectors.run("blog-reports")
                self.assertEqual(self.one("SELECT ioc_count FROM report"), 1)
                self.assertEqual(self.one("SELECT count(*) FROM sighting WHERE feed='blog-reports'"), 1)
                self.assertEqual(self.status("blog-reports")[0], "ok")

    def test_a_deleted_article_is_not_retried(self):
        self.server.pages[self.article] = 404
        collectors.run("blog-reports")
        self.assertEqual(self.one("SELECT count(*) FROM retry_item"), 0)

    def test_retries_end(self):
        self.server.pages[self.article] = 503
        for _ in range(20):
            collectors.run("blog-reports")
            self.t += DAY
        self.assertEqual(self.server.asked.count(self.article), retry.MAX_TRIES)


class CirclTests(Base):
    BASE = "https://www.circl.lu/doc/misp/feed-osint/"

    def events(self, *times):
        self.server.pages[self.BASE + "manifest.json"] = json.dumps(
            {f"e{i}": {"timestamp": str(ts), "info": "t"} for i, ts in enumerate(times)}
        ).encode()
        for i in range(len(times)):
            attr = {"type": "ip-dst", "to_ids": True, "value": f"192.0.2.{i + 1}"}
            self.server.pages[f"{self.BASE}e{i}.json"] = json.dumps({"Event": {"Attribute": [attr]}}).encode()

    def test_a_failed_event_is_fetched_later(self):
        self.events(self.t - 3 * DAY, self.t - 2 * DAY, self.t - DAY)
        good, self.server.pages[self.BASE + "e1.json"] = self.server.pages[self.BASE + "e1.json"], 502
        collectors.run("circl-osint")
        self.assertEqual(self.one("SELECT count(*) FROM sighting"), 2)
        self.assertEqual(self.status("circl-osint")[0], "partial")
        self.server.pages[self.BASE + "e1.json"] = good
        self.t += HOUR
        with db.session() as con:
            self.assertTrue(collectors.due(con, "circl-osint"))  # not only after the full 12 hours
        collectors.run("circl-osint")
        self.assertEqual(self.one("SELECT count(*) FROM sighting"), 3)
        self.assertEqual(self.status("circl-osint")[0], "ok")

    def test_when_every_event_fails_the_bookmark_stays(self):
        self.events(self.t - DAY)
        self.server.pages[self.BASE + "e0.json"] = 502
        self.assertEqual(collectors.run("circl-osint")["status"], "error")
        with db.session() as con:
            self.assertIsNone(db.get_meta(con, "circl:since"))

    def test_events_with_the_same_time_at_the_batch_limit(self):
        self.events(*[self.t - DAY] * 103)
        collectors.run("circl-osint")
        collectors.run("circl-osint")
        self.assertEqual(self.one("SELECT count(*) FROM sighting"), 103)


class OtxTests(Base):
    def test_a_long_backlog_continues_where_it_stopped(self):
        base = "https://otx.alienvault.com/api/v1/pulses/subscribed"
        for n in range(1, 26):  # newest first, the order that used to lose the older pages
            page = {
                "results": [
                    {
                        "modified": f"2026-12-{27 - n:02d}T00:00:00",
                        "indicators": [{"type": "IPv4", "indicator": f"192.0.2.{n}"}],
                    }
                ],
                "next": f"{base}?page={n + 1}" if n < 25 else None,
            }
            self.server.pages[f"{base}?page={n}"] = json.dumps(page).encode()
        first = f"{base}?limit=50&modified_since=2026-12-01T00%3A00%3A00"
        self.server.pages[first] = self.server.pages[f"{base}?page=1"]
        with db.session() as con:
            db.set_meta(con, "otx:since", "2026-12-01T00:00:00")
        with mock.patch.object(config, "api_key", return_value="k"):
            collectors.run("otx-pulses")
            self.assertEqual(self.one("SELECT count(*) FROM sighting"), 20)
            collectors.run("otx-pulses")
        self.assertEqual(self.one("SELECT count(*) FROM sighting"), 25)
        self.assertEqual(self.one("SELECT value FROM meta WHERE key='otx:since'"), "2026-12-26T00:00:00")


class LookupFailureTests(Base):
    def setUp(self):
        super().setUp()
        self.p = enrich.BY_ID["internetdb"]
        self.answer = (500, {}, b"{}")
        p = mock.patch.object(self.server, "pages", mock.Mock(get=lambda *_: self.answer))
        p.start()
        self.addCleanup(p.stop)

    def look(self, value="192.0.2.1", **kw):
        return enrich.lookup(self.p, "ip", value, **kw)

    def used(self):
        with db.session() as con:
            return self.p.limit - enrich.quota_left(con, self.p)

    def test_an_error_is_asked_once_not_on_every_page_view(self):
        self.assertEqual([self.look()["state"] for _ in range(3)], ["error"] * 3)
        self.assertEqual((len(self.server.asked), self.used()), (1, 1))
        self.look(force=True)  # the user's own click
        self.assertEqual(len(self.server.asked), 2)
        enrich._failed.clear()  # minutes later
        self.answer = (200, {}, b'{"ports": []}')
        self.assertEqual(self.look()["state"], "ok")

    def test_429_pauses_the_whole_provider(self):
        self.answer = (429, {"retry-after": "120"}, b"{}")
        self.look()
        self.look("192.0.2.2")
        self.look("192.0.2.3", force=True)
        self.assertEqual((len(self.server.asked), self.used()), (1, 1))

    def test_an_error_does_not_replace_an_older_good_answer(self):
        self.answer = (200, {}, b'{"ports": [22]}')
        self.look()
        self.t += self.p.ttl + 1
        self.answer = (500, {}, b"{}")
        self.look()
        self.assertEqual(self.one("SELECT ok FROM enrichment"), 1)

    def test_retry_after_formats(self):
        self.assertEqual(enrich._retry_after("120"), 120)
        self.assertEqual(enrich._retry_after("0"), 30)
        self.assertEqual(enrich._retry_after("99999999"), enrich.MAX_WAIT)
        self.assertEqual(enrich._retry_after("Wed, 21 Oct 2015 07:28:00 GMT"), 30)
        self.assertEqual(enrich._retry_after("soon"), enrich.FAILED_FOR)


class FeedsPageTests(Base):
    def test_partial_feeds_are_counted(self):
        with db.session() as con:
            con.execute("INSERT INTO feed_state(feed,last_fetch,last_ok) VALUES('blog-reports',?,?)", (self.t, self.t))
            db.set_meta(con, "partial:blog-reports", "2 of 8 blogs failed")
        html = TestClient(web.app, base_url="http://127.0.0.1:8800").get("/feeds").text
        self.assertIn("1 partial", html)
        self.assertIn("2 of 8 blogs failed", html)


if __name__ == "__main__":
    unittest.main()
