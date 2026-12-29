"""The request guard: foreign Host names, requests from other websites, security headers (offline, temp data)."""

import os
import tempfile
import unittest
from unittest import mock

if "THREATSIEVE_VAR" not in os.environ:
    _TMP = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
    os.environ["THREATSIEVE_VAR"] = _TMP.name

from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from threatsieve import config, db, web, webguard

assert "threatsieve-test-" in str(config.VAR), "tests must not run against the real var/ folder"
db.init()

OWN = "http://127.0.0.1:8800"
IMAGE = {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image"}
LINK = {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}
FRAME = {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe"}


def routes():
    """Every (method, path) of the app, so a route added later is covered without touching this file."""
    for route in web.app.routes:
        if isinstance(route, APIRoute):
            for method in route.methods:
                yield method, route.path.replace("{value:path}", "x").replace("{", "").replace("}", "")


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(web.app, base_url=OWN, follow_redirects=False)
        # If the guard ever lets one of these through, the test run itself must survive it.
        patcher = mock.patch.object(web.threading, "Timer")
        self.timer = patcher.start()
        self.addCleanup(patcher.stop)

    def test_foreign_host_is_refused_on_every_route(self):
        found = list(routes())
        self.assertGreater(len(found), 40)
        for method, path in found:
            with self.subTest(method=method, path=path):
                r = self.client.request(method, path, headers={"Host": "evil.example:8800"})
                self.assertEqual((r.status_code, r.text), (400, "Invalid host header"))

    def test_a_rebound_page_cannot_post(self):
        # After DNS rebinding, Origin and Host agree with each other; only the Host list stops it.
        r = self.client.post("/shutdown", headers={"Host": "evil.example:8800", "Origin": "http://evil.example:8800"})
        self.assertEqual(r.status_code, 400)
        self.timer.assert_not_called()

    def test_local_names_work_on_any_port(self):
        for host in ("127.0.0.1:8800", "localhost:8800", "LOCALHOST:8810", "127.0.0.1", "[::1]:8800"):
            with self.subTest(host):
                self.assertEqual(self.client.get("/health", headers={"Host": host}).status_code, 200)
        for host in ("127.0.0.1.evil.example", "localhost.evil.example:8800", "evil.example@127.0.0.1", ""):
            with self.subTest(host):
                self.assertEqual(self.client.get("/health", headers={"Host": host}).status_code, 400)

    def test_posts_from_other_sites_are_refused_on_every_route(self):
        for method, path in routes():
            if method in webguard.SAFE_METHODS:
                continue
            for headers in (
                {"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"},
                {"Sec-Fetch-Site": "same-site", "Origin": "http://127.0.0.1:3000"},  # another local program
                {"Origin": "https://evil.example"},  # a browser without Sec-Fetch-Site
                {"Origin": "http://127.0.0.1:3000"},
                {"Origin": "null"},
            ):
                with self.subTest(path=path, headers=headers):
                    self.assertEqual(self.client.request(method, path, headers=headers).status_code, 403)
        self.timer.assert_not_called()

    def test_own_pages_and_programs_can_post(self):
        for headers in (
            {"Sec-Fetch-Site": "same-origin", "Origin": OWN},
            {"Sec-Fetch-Site": "none"},
            {"Origin": OWN},
            {},  # curl, scripts
        ):
            with self.subTest(headers):
                self.assertEqual(self.client.post("/search", data={"q": "x"}, headers=headers).status_code, 200)

    def test_other_sites_may_link_but_not_embed(self):
        self.assertEqual(self.client.get("/kev", headers=LINK).status_code, 200)
        for headers in (IMAGE, FRAME, {**IMAGE, "Sec-Fetch-Site": "same-site"}):
            with self.subTest(headers):
                self.assertEqual(self.client.get("/export/stix", headers=headers).status_code, 403)

    def test_misp_and_curl_can_read(self):
        for path in ("/misp/70/manifest.json", "/misp/70/hashes.csv", "/api/lookup?q=192.0.2.1", "/export/txt"):
            with self.subTest(path):
                self.assertEqual(self.client.get(path).status_code, 200)

    def test_large_bodies_are_refused(self):
        big = b"q=" + b"a" * webguard.MAX_BODY
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        self.assertEqual(self.client.post("/search", content=big, headers=headers).status_code, 413)
        chunks = (big[i : i + 65536] for i in range(0, len(big), 65536))  # no Content-Length
        self.assertEqual(self.client.post("/search", content=chunks, headers=headers).status_code, 413)

    def test_every_answer_has_the_security_headers(self):
        for path, headers in (("/", {}), ("/static/app.css", {}), ("/no-such-page", {}), ("/", IMAGE)):
            with self.subTest(path=path, headers=headers):
                r = self.client.get(path, headers=headers)
                self.assertIn("frame-ancestors 'none'", r.headers["content-security-policy"])
                self.assertEqual(r.headers["x-content-type-options"], "nosniff")
                self.assertEqual(r.headers["referrer-policy"], "same-origin")


if __name__ == "__main__":
    unittest.main()
