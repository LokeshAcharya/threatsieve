"""What the pages may contain and which side effects they start (offline, temp data)."""

import os
import re
import tempfile
import unittest

if "THREATSIEVE_VAR" not in os.environ:
    _TMP = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
    os.environ["THREATSIEVE_VAR"] = _TMP.name

from fastapi.testclient import TestClient

from threatsieve import config, db, web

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


if __name__ == "__main__":
    unittest.main()
