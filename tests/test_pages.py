"""What the pages may contain and which side effects they start (offline, temp data)."""

import os
import re
import tempfile
import unittest
from unittest import mock

if "THREATSIEVE_VAR" not in os.environ:
    _TMP = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
    os.environ["THREATSIEVE_VAR"] = _TMP.name

from fastapi.testclient import TestClient

from threatsieve import config, db, enrich, ioc, reports, web

assert "threatsieve-test-" in str(config.VAR), "tests must not run against the real var/ folder"
db.init()

OWN = "http://127.0.0.1:8800"
TEMPLATES = sorted((web.HERE / "templates").glob("*.html"))


class TemplateTests(unittest.TestCase):
    """The Content-Security-Policy blocks inline scripts, so one that slips in would silently do nothing."""

    def test_no_inline_scripts_or_handlers(self):
        self.assertGreater(len(TEMPLATES), 10)
        for f in TEMPLATES:
            with self.subTest(f.name):
                html = f.read_text()
                self.assertNotRegex(html, r"<script(?![^>]*\ssrc=)")
                self.assertNotRegex(html, r"(?i)<style|javascript:|\son[a-z]+\s*=|hx-on|hx-vals|hx-vars")

    def test_a_quote_in_a_feed_url_stays_text(self):
        # The host used to be pasted into onsubmit="return confirm('...')", where it could run as code.
        url = "http://x'+alert(1)+'.example.com/"
        page = TestClient(web.app, base_url=OWN).get(web.ind_url("url", url))
        self.assertEqual(page.status_code, 200)
        form = re.search(r'<form[^>]*action="/allowlist/add"[^>]*>', page.text)[0]
        self.assertNotIn("onsubmit", form)
        self.assertIn('data-confirm="Never flag x&#39;+alert(1)+&#39;.example.com again?"', form)


@mock.patch.object(enrich, "lookup", return_value={"state": "notfound", "data": {}, "fetched_at": None})
class LookupTests(unittest.TestCase):
    """Lookups spend a daily quota and send the value to a provider."""

    PATH = "/enrich/internetdb/ip/192.0.2.9"

    def setUp(self):
        self.client = TestClient(web.app, base_url=OWN)

    def test_get_never_starts_a_lookup(self, lookup):
        self.assertEqual(self.client.get(self.PATH).status_code, 405)
        lookup.assert_not_called()

    def test_post_uses_the_cache_unless_asked_to_refresh(self, lookup):
        self.assertEqual(self.client.post(self.PATH).status_code, 200)
        self.assertFalse(lookup.call_args.kwargs["force"])
        self.client.post(self.PATH + "?refresh=1")
        self.assertTrue(lookup.call_args.kwargs["force"])

    def test_a_link_from_another_site_does_not_start_lookups(self, lookup):
        auto = re.compile(r'hx-post="/enrich/[^"]*"\s+hx-trigger="load"')
        link = {"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}
        own = self.client.get("/i/ip/192.0.2.9", headers={**link, "Sec-Fetch-Site": "same-origin"})
        self.assertRegex(own.text, auto)
        for site in ("cross-site", "same-site"):
            with self.subTest(site):
                other = self.client.get("/i/ip/192.0.2.9", headers={**link, "Sec-Fetch-Site": site})
                self.assertEqual(other.status_code, 200)
                self.assertNotRegex(other.text, auto)


class LinkTests(unittest.TestCase):
    BAD = (
        "javascript:alert(1)",
        " JavaScript:alert(1)",
        "java\nscript:alert(1)",
        "data:text/html,x",
        "//x.example",
        "",
    )

    def tearDown(self):
        with db.session() as con:
            con.execute("DELETE FROM report WHERE title='link test'")

    def test_only_web_links_pass(self):
        self.assertEqual(ioc.web_link("https://blog.example.com/a?b=1#c"), "https://blog.example.com/a?b=1#c")
        for bad in (*self.BAD, None, "http://[bad", "https:///x"):
            with self.subTest(bad):
                self.assertEqual(ioc.web_link(bad), "")

    def test_a_stored_script_link_is_not_shown(self):
        with db.session() as con:
            rid = con.execute(
                "INSERT INTO report(source, title, link, published, fetched_at, ioc_count, attack) "
                "VALUES('sans','link test','javascript:alert(1)',?,?,1,'[]') RETURNING id",
                (db.now(), db.now()),
            ).fetchone()[0]
            con.execute("INSERT INTO report_ioc(report_id, type, value) VALUES(?,'ip','192.0.2.44')", (rid,))
        client = TestClient(web.app, base_url=OWN)
        for path in ("/reports", "/i/ip/192.0.2.44"):
            with self.subTest(path):
                page = client.get(path).text
                self.assertIn("link test", page)
                self.assertNotIn("javascript:", page)

    def test_the_collector_skips_script_links(self):
        items = b"".join(
            b"<item><title>link test</title><link>%s</link><description>x</description></item>" % link
            for link in (b"javascript:alert(1)", b"https://blog.example.com/new")
        )
        rss = b'<rss version="2.0"><channel>' + items + b"</channel></rss>"
        real = reports.httpx.Client
        transport = reports.httpx.MockTransport(lambda request: reports.httpx.Response(200, content=rss))
        with (
            mock.patch.object(reports.httpx, "Client", lambda **kw: real(transport=transport, **kw)),
            mock.patch.object(reports, "SOURCES", [("sans", "Test", "https://blog.example.com/feed", False)]),
            db.session() as con,
        ):
            reports.run(con)
            links = [r[0] for r in con.execute("SELECT link FROM report WHERE title='link test'")]
        self.assertEqual(links, ["https://blog.example.com/new"])


class RedirectTests(unittest.TestCase):
    def tearDown(self):
        with db.session() as con:
            con.execute("DELETE FROM watch WHERE value='192.0.2.45'")
        config.SETTINGS_FILE.unlink(missing_ok=True)

    def test_back_stays_on_this_site(self):
        client = TestClient(web.app, base_url=OWN, follow_redirects=False)
        for path in ("/watchlist/add", "/allowlist/add", "/notes/999999/delete"):
            for back in ("https://evil.example/", "//evil.example/", "/\\evil.example/", "javascript:alert(1)"):
                with self.subTest(path=path, back=back):
                    r = client.post(path, data={"value": "192.0.2.45", "back": back})
                    self.assertEqual(r.headers["location"].removesuffix("#notes"), "/")
            r = client.post(path, data={"value": "192.0.2.45", "back": "/i/ip/192.0.2.45"})
            self.assertEqual(r.headers["location"].removesuffix("#notes"), "/i/ip/192.0.2.45")


class NumberTests(unittest.TestCase):
    def test_huge_numbers_are_a_bad_request(self):
        client = TestClient(web.app, base_url=OWN, raise_server_exceptions=False)
        n = "9" * 20
        for path in (f"/reports?page_no={n}", f"/indicators?page_no={n}", f"/export/txt?days={n}", f"/cases/{n}"):
            with self.subTest(path):
                self.assertEqual(client.get(path).status_code, 400)


if __name__ == "__main__":
    unittest.main()
