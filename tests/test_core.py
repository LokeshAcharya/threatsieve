"""Unit tests. Run with:  ./threatsieve.sh test   (or  .venv/bin/python -m unittest discover -s tests -v)

They use a throw-away data folder (THREATSIEVE_VAR) and never touch var/ or the network.
"""

import json
import os
import tempfile
import unittest
from typing import ClassVar

if "THREATSIEVE_VAR" not in os.environ:  # one temporary data folder shared by all test modules
    _TMP = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
    os.environ["THREATSIEVE_VAR"] = _TMP.name

from threatsieve import collectors, config, db, exports, ioc, scoring, store

assert "threatsieve-test-" in str(config.VAR), "tests must not run against the real var/ folder"
db.init()
NOW = 1_800_000_000


class IocTests(unittest.TestCase):
    def test_url_with_placeholder_port_is_rejected(self):
        self.assertIsNone(ioc.norm_url("http://evil.com:PORT/x"))
        self.assertEqual(ioc.norm_url("http://Evil.com:8080/x"), "http://evil.com:8080/x")
        self.assertEqual([v for _, v in ioc.extract("see hxxp://evil[.]com:PORT/a and 8.8.4.4")], ["8.8.4.4"])

    def test_detect_types(self):
        cases = {
            "8.8.8.8": ("ip", "8.8.8.8"),
            "2001:4860:4860::8888": ("ip", "2001:4860:4860::8888"),
            "evil[.]example": ("domain", "evil.example"),
            "hxxps://bad[.]example/x": ("url", "https://bad.example/x"),
            "CVE-2024-3400": ("cve", "CVE-2024-3400"),
            "as13335": ("asn", "AS13335"),
            "d41d8cd98f00b204e9800998ecf8427e": ("md5", "d41d8cd98f00b204e9800998ecf8427e"),
            "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855": (
                "sha256",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
        }
        for raw, want in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(ioc.detect(raw), want)

    def test_rejects_garbage(self):
        for raw in ("", "hello", "not a domain", "999.1.1.1/40"):
            with self.subTest(raw=raw):
                self.assertIsNone(ioc.detect(raw))

    def test_public_ip(self):
        self.assertTrue(ioc.is_public_ip("8.8.8.8"))
        for v in ("10.0.0.1", "127.0.0.1", "192.168.1.1", "100.64.0.1", "::1", "fe80::1"):
            self.assertFalse(ioc.is_public_ip(v), v)

    def test_extract_defanged_text(self):
        text = "C2 at 45[.]9[.]148[.]10 and hxxp://bad[.]example[.]com/a.exe, see CVE-2023-4966."
        got = set(ioc.extract(text))
        self.assertIn(("ip", "45.9.148.10"), got)
        self.assertIn(("url", "http://bad.example.com/a.exe"), got)
        self.assertIn(("cve", "CVE-2023-4966"), got)

    def test_defang_roundtrip(self):
        self.assertEqual(ioc.refang(ioc.defang("http://bad.example/x")), "http://bad.example/x")


class ScoringTests(unittest.TestCase):
    def s(self, feed, cat="attack", age_days=0, detail=None):
        return {"feed": feed, "category": cat, "last_seen": NOW - age_days * 86400, "detail": detail or {}}

    def test_noisy_or_is_monotonic_and_capped(self):
        one = scoring.combine([50])
        two = scoring.combine([50, 50])
        self.assertEqual(one, 50)
        self.assertGreater(two, one)
        self.assertLessEqual(scoring.combine([100, 100, 100]), 100)
        self.assertEqual(scoring.combine([]), 0)

    def test_context_never_scores(self):
        value, verdict, tags = scoring.score("ip", [self.s("tor-exits", "tor")], NOW)
        self.assertEqual(value, 0)
        self.assertEqual(verdict, "context")
        self.assertIn("tor", tags)

    def test_allowlist_cap_and_override(self):
        weak = [self.s("blocklistde-all")]
        v, _verdict, _ = scoring.score("domain", weak, NOW, allowlisted=True)
        self.assertLessEqual(v, 15)
        strong = [self.s("abusech-urlhaus", "malware"), self.s("openphish", "phishing")]
        v2, _, _ = scoring.score("domain", strong, NOW, allowlisted=True)
        self.assertGreater(v2, 15, "two strong sources must override the allowlist")

    def test_ip_fades_hash_does_not(self):
        fresh, _, _ = scoring.score("ip", [self.s("blocklistde-strong")], NOW)
        old, _, _ = scoring.score("ip", [self.s("blocklistde-strong", age_days=60)], NOW)
        self.assertLess(old, fresh)
        h_new, _, _ = scoring.score("sha256", [self.s("abusech-malwarebazaar", "malware")], NOW)
        h_old, _, _ = scoring.score("sha256", [self.s("abusech-malwarebazaar", "malware", age_days=400)], NOW)
        self.assertEqual(h_new, h_old)

    def test_verdict_thresholds(self):
        self.assertEqual(scoring.verdict(70, set(), False, False), "malicious")
        self.assertEqual(scoring.verdict(40, set(), False, False), "suspicious")
        self.assertEqual(scoring.verdict(10, set(), False, True), "scanner")
        self.assertEqual(scoring.verdict(0, set(), False, False), "unknown")


class KeyedFeedTests(unittest.TestCase):
    """Parsers for feeds that need a free key, using inputs shaped like the documented exports."""

    def rows(self, feed):
        with db.session() as con:
            return {
                (r["type"], r["value"]): (r["category"], json.loads(r["detail"]))
                for r in con.execute(
                    "SELECT i.type, i.value, s.category, s.detail FROM indicator i "
                    "JOIN sighting s ON s.indicator_id=i.id WHERE s.feed=?",
                    (feed,),
                )
            }

    def test_threatfox_json_layouts(self):
        dict_layout = {
            "1": [
                {
                    "ioc_value": "45.9.148.10:443",
                    "ioc_type": "ip:port",
                    "threat_type": "botnet_cc",
                    "malware_printable": "Cobalt Strike",
                    "confidence_level": 100,
                    "tags": ["cs"],
                }
            ],
            "2": [
                {
                    "ioc_value": "evil-tf.example",
                    "ioc_type": "domain",
                    "threat_type": "payload_delivery",
                    "malware_printable": "Emotet",
                }
            ],
        }
        list_layout = [
            {"ioc": "10.1.1.1:80", "ioc_type": "ip:port", "threat_type": "botnet_cc"},  # private: skipped
            {"ioc": "https://evil-tf.example/p.exe", "ioc_type": "url", "threat_type": "payload_delivery"},
        ]
        with db.session() as con:
            self.assertEqual(collectors._threatfox(con, json.dumps(dict_layout).encode())[0], 2)
            self.assertEqual(collectors._threatfox(con, json.dumps(list_layout).encode())[0], 1)
        got = self.rows("abusech-threatfox")
        self.assertEqual(got[("ip", "45.9.148.10")][0], "c2")
        self.assertEqual(got[("ip", "45.9.148.10")][1]["malware"], "Cobalt Strike")
        self.assertEqual(got[("domain", "evil-tf.example")][0], "malware")
        self.assertNotIn(("ip", "10.1.1.1"), got)

    def test_threatfox_format_change_is_an_error(self):
        with db.session() as con, self.assertRaises(ValueError):
            collectors._threatfox(con, b'{"query_status": "something new"}')

    def test_line_feeds(self):
        with db.session() as con:
            n, _ = collectors._lines_feed(
                con, b"# comment\nhttp://bad-uh.example/a.sh\n\nnot a url\n", "abusech-urlhaus", "malware", "url"
            )
            self.assertEqual(n, 1)
            n, _ = collectors._lines_feed(con, b"45.9.148.11\n192.168.0.1\n", "abuseipdb-blacklist", "attack", "ip")
            self.assertEqual(n, 1)
            with self.assertRaises(ValueError):
                collectors._lines_feed(con, b"<html>login</html>\n", "abusech-malwarebazaar", "malware", "sha256")

    def test_missing_key_is_reported_not_fetched(self):
        config.save_settings({**config.load_settings(), "keys": {k: "" for k in config.PROVIDERS}})
        for fid in (
            "abusech-urlhaus",
            "abusech-threatfox",
            "abusech-malwarebazaar",
            "otx-pulses",
            "abuseipdb-blacklist",
        ):
            with self.subTest(feed=fid):
                self.assertEqual(collectors.run(fid)["status"], "needs key")
                with db.session() as con:
                    self.assertFalse(collectors.due(con, fid))

    def test_key_is_scrubbed_from_errors(self):
        self.assertNotIn("SECRET", collectors._secret_safe("GET https://x/exports/SECRET/recent.csv", "SECRET"))

    def test_settings_file_is_private(self):
        config.save_settings(config.load_settings())
        self.assertEqual(os.stat(config.SETTINGS_FILE).st_mode & 0o777, 0o600)


class ExportTests(unittest.TestCase):
    ROWS: ClassVar[list[dict]] = [
        {
            "id": i,
            "type": t,
            "value": v,
            "score": 90,
            "verdict": "malicious",
            "tags": tg,
            "first_seen": NOW - 86400,
            "last_seen": NOW,
            "feeds": "test",
        }
        for i, (t, v, tg) in enumerate(
            [
                ("ip", "45.9.148.10", '["c2"]'),
                ("ip", "2a00:1450::1", "[]"),
                ("cidr", "45.9.148.0/24", "[]"),
                ("domain", "evil.example", "[]"),
                ("url", "https://drive.example.com/x", "[]"),
                ("sha256", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "[]"),
            ]
        )
    ]

    def test_stix_bundle_shape(self):
        b = json.loads(exports.render("stix", self.ROWS))
        self.assertEqual(b["type"], "bundle")
        inds = [o for o in b["objects"] if o["type"] == "indicator"]
        self.assertEqual(len(inds), len(self.ROWS))
        for o in inds:
            self.assertEqual(o["id"].split("--")[1][14], "4", "STIX 2.1 SDO ids must be UUIDv4")
            self.assertTrue(o.get("labels", ["x"]), "labels must not be an empty list")
        again = json.loads(exports.render("stix", self.ROWS))
        self.assertEqual(
            {o["id"] for o in inds},
            {o["id"] for o in again["objects"] if o["type"] == "indicator"},
            "ids must be stable between exports",
        )

    def test_hosts_has_domains_only(self):
        out = exports.render("hosts", self.ROWS)
        self.assertIn("0.0.0.0 evil.example", out)
        self.assertNotIn("drive.example.com", out, "URL hosts are often shared services; never block them whole")

    def test_nft_and_ipset_split_families(self):
        nft = exports.render("nft", self.ROWS)
        self.assertIn("table inet threatsieve_blocklist", nft)
        self.assertIn("2a00:1450::1", nft)
        ipset = exports.render("ipset", self.ROWS)
        self.assertIn("family inet6", ipset)
        self.assertIn("45.9.148.0/24", ipset)
        self.assertNotIn("45.9.148.10/32", ipset, "addresses inside a listed network are collapsed")


class StoreTests(unittest.TestCase):
    def test_allowlist_exact_host_only(self):
        with db.session() as con:
            con.execute("INSERT OR REPLACE INTO allow_domain(domain, rank, list) VALUES('pages.dev', 500, 'tranco')")
            self.assertIsNotNone(store.allowlist_rank(con, "pages.dev"))
            self.assertIsNotNone(store.allowlist_rank(con, "www.pages.dev"))
            self.assertIsNone(
                store.allowlist_rank(con, "phish-login.pages.dev"),
                "subdomains of free hosting must not inherit the allowlist",
            )

    def test_user_allowlist_covers_subdomains(self):
        self.assertTrue(
            store.user_allowlisted("domain", "vpn.mycorp.example", "vpn.mycorp.example", ["mycorp.example"])
        )
        self.assertFalse(
            store.user_allowlisted("domain", "mycorp.example.evil", "mycorp.example.evil", ["mycorp.example"])
        )


class ReportTests(unittest.TestCase):
    TEXT = (
        "Intro mentions microsoft.com and math.random() and 8.8.8.8 in passing. Patch CVE-2024-3400.\n"
        "The loader beacons to update-cdn[.]example[.]com and hxxp://45.9.148[.]10/gate.php\n"
        "Hash: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\n"
        "Technique T1059.001 and T1105.\n" + "filler text " * 40 + "\n"
        "Indicators of compromise\n"
        "45.9.148.11\nbad-c2.top\nhttp://192.168.1.10/x\nreport.pdf\n2026dashboards.onldomainphishing\n"
        "blog.example-vendor.com\n"
    )

    def test_extraction_rules(self):
        got = set(
            __import__("threatsieve.reports", fromlist=["x"]).extract_iocs(
                self.TEXT, "blog.example-vendor.com", lambda h: False
            )
        )
        for want in [
            ("cve", "CVE-2024-3400"),
            ("domain", "update-cdn.example.com"),
            ("url", "http://45.9.148.10/gate.php"),
            ("ip", "45.9.148.11"),
            ("domain", "bad-c2.top"),
            ("sha256", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"),
        ]:
            self.assertIn(want, got)
        for bad in [
            ("domain", "microsoft.com"),
            ("ip", "8.8.8.8"),
            ("url", "http://192.168.1.10/x"),
            ("domain", "blog.example-vendor.com"),
            ("domain", "math.random"),
        ]:
            self.assertNotIn(bad, got, bad)
        self.assertFalse(any(v.startswith("2026dashboards") for _, v in got), "glued table cells: not a real TLD")

    def test_attack_ids(self):
        from threatsieve import reports

        self.assertEqual(reports.attack_ids(self.TEXT), ["T1059.001", "T1105"])

    def test_attack_stix_parser(self):
        from threatsieve import reports

        objs = [{"type": "x-mitre-collection", "x_mitre_version": "20.1"}]
        for n in range(120):
            objs.append(
                {
                    "type": "attack-pattern",
                    "name": f"Tech {n}",
                    "external_references": [{"source_name": "mitre-attack", "external_id": f"T1{n:03d}"}],
                    "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
                }
            )
        objs.append(
            {
                "type": "attack-pattern",
                "name": "Old",
                "revoked": True,
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1999"}],
            }
        )
        body = json.dumps({"type": "bundle", "objects": objs}).encode()
        with db.session() as con:
            n, note = reports.attack_run(con, body)
            self.assertEqual(n, 120)
            self.assertEqual(note, "ATT&CK v20.1")
            names = reports.technique_names(con, ["T1005", "T1999"])
        self.assertEqual(names[0]["name"], "Tech 5")
        self.assertEqual(names[0]["url"], "https://attack.mitre.org/techniques/T1005/")
        self.assertIsNone(names[1]["name"], "revoked techniques are dropped")

    def test_real_tld(self):
        self.assertTrue(ioc.real_tld("evil.online"))
        self.assertFalse(ioc.real_tld("stage.figure"))


class CertWatchTests(unittest.TestCase):
    def test_message_formats_and_matching(self):
        from threatsieve import certwatch

        self.assertEqual(
            certwatch.domains_in({"message_type": "dns_entries", "data": ["*.a-brand.example"]}), ["a-brand.example"]
        )
        self.assertEqual(
            certwatch.domains_in(
                {"message_type": "certificate_update", "data": {"leaf_cert": {"all_domains": ["x.example"]}}}
            ),
            ["x.example"],
        )
        self.assertEqual(certwatch.domains_in({"message_type": "heartbeat"}), [])
        m = certwatch.matcher(["acmebank", "abc"], ["acmebank.example"])
        self.assertEqual(m("login-acmebank.example"), "acmebank")
        self.assertIsNone(m("www.acmebank.example"), "your own domains are skipped")
        self.assertIsNone(m("abc.example"), "keywords under 4 letters are ignored")


class ProviderRuleTests(unittest.TestCase):
    """Rules taken from provider docs (checked 2026-12-21)."""

    def test_threatfox_exact_match(self):
        from threatsieve import enrich

        sent = {}

        class FakeClient:
            def post(self, url, json=None, data=None, headers=None):
                sent.update(json or {})

                class R:
                    status_code = 200
                    text = "{}"

                    def json(self):
                        return {"query_status": "no_result"}

                return R()

        enrich._call(enrich.BY_ID["threatfox"], "domain", "c2.example.com", "k", FakeClient())
        self.assertIs(sent.get("exact_match"), True, "ThreatFox search_ioc defaults to wildcard search")

    def test_otx_whitelisted_is_not_scored(self):
        from threatsieve import enrich

        data = {"pulse_info": {"count": 50}, "validation": [{"source": "whitelist", "message": "Whitelisted domain"}]}
        self.assertIsNone(enrich._contribution(enrich.BY_ID["otx"], data, "ok"))
        self.assertIsNotNone(enrich._contribution(enrich.BY_ID["otx"], {"pulse_info": {"count": 5}}, "ok"))

    def test_otx_hostname_section(self):
        from threatsieve import enrich

        self.assertFalse(enrich._is_hostname("example.com"))
        self.assertFalse(enrich._is_hostname("bbc.co.uk"))
        self.assertTrue(enrich._is_hostname("mail.google.com"))

    def test_greynoise_limits_depend_on_key(self):
        from threatsieve import enrich

        config.save_settings({**config.load_settings(), "keys": {k: "" for k in config.PROVIDERS}})
        self.assertEqual(enrich._limits(enrich.BY_ID["greynoise"]), (10, "day"))

    def test_virustotal_burst_limit(self):
        from threatsieve import enrich

        p = enrich.BY_ID["virustotal"]
        enrich._recent.pop(p.id, None)
        self.assertEqual([enrich._burst_wait(p) for _ in range(4)], [0, 0, 0, 0])
        self.assertGreater(enrich._burst_wait(p), 0, "5th call within a minute must wait (4/min public API)")


if __name__ == "__main__":
    unittest.main()
