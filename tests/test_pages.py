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

from threatsieve import config, db, enrich, web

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


if __name__ == "__main__":
    unittest.main()
