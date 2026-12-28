"""AbuseIPDB lookups against the shapes of real responses, and private addresses staying local.

tests/fixtures/abuseipdb.json holds real /api/v2/check answers fetched on 2026-12-28 with a key, with
addresses, ISPs and hostnames replaced by documentation values (RFC 5737 / RFC 2606).
"""

import copy
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

if "THREATSIEVE_VAR" not in os.environ:
    _TMP = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
    os.environ["THREATSIEVE_VAR"] = _TMP.name

from threatsieve import collectors, config, db, enrich

assert "threatsieve-test-" in str(config.VAR), "tests must not run against the real var/ folder"
db.init()

FX = json.loads((Path(__file__).parent / "fixtures" / "abuseipdb.json").read_text())
AB = enrich.BY_ID["abuseipdb"]


class FakeClient:
    """Answers every GET with one fixed response; records what was asked."""

    def __init__(self, status, payload):
        self.status, self.payload, self.sent = status, payload, []

    def get(self, url, params=None, headers=None):
        self.sent.append((url, dict(params or {}), dict(headers or {})))
        status, payload = self.status, self.payload

        class R:
            status_code = status

            def json(self):
                return copy.deepcopy(payload)

        return R()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def run_lookup(value, status, payload, public=True):
    """lookup() with the network replaced; returns (result, client). Documentation IPs are not
    public, so tests that need a real lookup say so with public=True."""
    client = FakeClient(status, payload)
    with (
        mock.patch.object(enrich.httpx, "Client", lambda **kw: client),
        mock.patch.object(enrich.ioc, "is_public_ip", lambda v: public),
        mock.patch.object(enrich, "key_for", lambda p: "test-key"),
    ):
        return enrich.lookup(AB, "ip", value, force=True), client


def fields(c):
    return dict(c["fields"])


class CheckTests(unittest.TestCase):
    def test_request(self):
        c = FakeClient(200, FX["listed"])
        enrich._call(AB, "ip", "203.0.113.7", "k", c)
        url, params, headers = c.sent[0]
        self.assertEqual(url, "https://api.abuseipdb.com/api/v2/check")
        self.assertEqual(params, {"ipAddress": "203.0.113.7", "maxAgeInDays": 90})
        self.assertEqual(headers["Key"], "k")

    def test_listed_card_and_score(self):
        res, _ = run_lookup("203.0.113.7", 200, FX["listed"])
        self.assertEqual(res["state"], "ok")
        c = enrich.card(AB, "ip", "203.0.113.7", res)
        self.assertEqual(c["verdict"], ("bad", "100% confidence"))
        f = fields(c)
        self.assertEqual(f["Reports"], "3719 from 1131 users")
        self.assertEqual(f["Last reported"], "2026-12-28")
        self.assertEqual((f["ISP"], f["Usage"], f["Domain"]), ("Example Telecom", "Fixed Line ISP", "example.net"))
        self.assertNotIn("Allowlisted", f)
        self.assertIn(("Hostnames", ["host7.example.net"]), c["lists"])
        self.assertEqual(enrich._contribution(AB, res["data"], "ok"), ("attack", 85))

    def test_allowlisted_service_says_why_reports_do_not_count(self):
        res, _ = run_lookup("198.51.100.53", 200, FX["allowlisted"])
        c = enrich.card(AB, "ip", "198.51.100.53", res)
        self.assertEqual(c["verdict"], ("ok", "0% confidence"))
        self.assertIn("Allowlisted", fields(c))
        self.assertEqual(fields(c)["Reports"], "291 from 57 users")
        self.assertIsNone(enrich._contribution(AB, res["data"], "ok"))

    def test_rejected_key(self):
        res, _ = run_lookup("203.0.113.8", 401, FX["bad_key"])
        self.assertEqual(res["state"], "error")
        self.assertIn("API key was rejected", res["data"]["_error"])


class PrivateAddressTests(unittest.TestCase):
    """AbuseIPDB answered for 10.0.0.1 with 218 reports and score 0: noise, and a leak of internal
    addressing. Such addresses never leave the machine, for any provider."""

    def test_private_ip_is_not_sent(self):
        for value in ("10.0.0.1", "192.168.1.5", "127.0.0.1", "fd00::1", "192.0.2.1"):
            client = FakeClient(200, FX["private"])
            with mock.patch.object(enrich.httpx, "Client", lambda c=client, **kw: c):
                for p in enrich.applicable("ip"):
                    self.assertEqual(enrich.lookup(p, "ip", value, force=True)["state"], "local", (p.id, value))
            self.assertEqual(client.sent, [], value)

    def test_public_ip_is_sent(self):
        res, client = run_lookup("203.0.113.9", 200, FX["listed"])
        self.assertEqual(res["state"], "ok")
        self.assertEqual(len(client.sent), 1)

    def test_card_explains_and_offers_no_link(self):
        from threatsieve import web

        res = enrich.lookup(AB, "ip", "10.0.0.1")
        html = web.tpl.get_template("_card.html").render(
            c=enrich.card(AB, "ip", "10.0.0.1", res), type_="ip", value="10.0.0.1", left=5
        )
        self.assertIn("not sent", html)
        self.assertNotIn("abuseipdb.com/check", html)
        self.assertNotIn("hx-post", html)


class BlacklistFeedTests(unittest.TestCase):
    def test_request(self):
        url, headers, params = collectors._auth(collectors.FEEDS_BY_ID["abuseipdb-blacklist"], "k")
        self.assertEqual(url, "https://api.abuseipdb.com/api/v2/blacklist")
        self.assertEqual(headers, {"Key": "k", "Accept": "text/plain"})
        self.assertEqual(params, {"limit": 10000})


if __name__ == "__main__":
    unittest.main()
