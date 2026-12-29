"""Hostile or odd input to the indicator parser: slow text, names that look defanged, IPv6 URLs (offline)."""

import os
import tempfile
import time
import unittest

if "THREATSIEVE_VAR" not in os.environ:
    _TMP = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
    os.environ["THREATSIEVE_VAR"] = _TMP.name

from threatsieve import config, ioc

assert "threatsieve-test-" in str(config.VAR), "tests must not run against the real var/ folder"


class SlowTextTests(unittest.TestCase):
    """One long unbroken run used to take quadratic time and freeze every thread (2.8 s for 20,000 letters)."""

    def test_long_runs_are_fast(self):
        n = 20_000
        for name, text in {
            "letters": "a" * n,
            "hex": "ab12" * (n // 4),
            "labels": "a." * (n // 2),
            "defanged labels": "a[.]" * (n // 4),
            "dashes": "a-" * (n // 2),
            "email domain": "a@" + "a." * (n // 2),
        }.items():
            with self.subTest(name):
                start = time.perf_counter()
                self.assertEqual(ioc.extract(text), [])
                self.assertLess(time.perf_counter() - start, 0.6)

    def test_indicators_next_to_a_long_run_are_still_found(self):
        text = f"{'a' * 5000} 192.0.2.7 {'b.' * 3000} evil[.]example[.]com user@example.com"
        self.assertEqual(
            ioc.extract(text), [("ip", "192.0.2.7"), ("domain", "evil.example.com"), ("email", "user@example.com")]
        )

    def test_longest_valid_names_still_match(self):
        domain = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 49, "example.com"])
        self.assertEqual(len(domain), 253)
        self.assertEqual(ioc.extract(f"see {domain} now"), [("domain", domain)])
        email = "u" * 64 + "@example.com"
        self.assertEqual(ioc.extract(f"mail {email}"), [("email", email)])


class RefangTests(unittest.TestCase):
    def test_names_starting_like_a_defanged_scheme_are_kept(self):
        for name in ("fxpro.example.com", "hxxp-test.example.com"):
            with self.subTest(name):
                self.assertEqual(ioc.detect(name), ("domain", name))
                self.assertEqual(ioc.extract(f"see {name}, ok"), [("domain", name)])
        self.assertEqual(ioc.detect("https://fxpro.example.com/a"), ("url", "https://fxpro.example.com/a"))

    def test_defanged_schemes_still_work(self):
        for raw, want in {
            "hxxp://bad.example.com/x": "http://bad.example.com/x",
            "hXXps://bad[.]example[.]com/x": "https://bad.example.com/x",
            "hxxps[:]//bad.example.com/x": "https://bad.example.com/x",
            "fxp://bad.example.com/x": "ftp://bad.example.com/x",
        }.items():
            with self.subTest(raw):
                self.assertEqual(ioc.detect(raw), ("url", want))


class Ipv6UrlTests(unittest.TestCase):
    def test_brackets_are_kept(self):
        for raw, want in {
            "http://[2001:db8::1]:8080/x": "http://[2001:db8::1]:8080/x",
            "http://[2001:DB8:0:0::1]/": "http://[2001:db8::1]/",
            "hxxp://[2001:db8::1]": "http://[2001:db8::1]/",
        }.items():
            with self.subTest(raw):
                self.assertEqual(ioc.detect(raw), ("url", want))
                self.assertEqual(ioc.extract(f"C2 at {raw} today"), [("url", want)])
                self.assertEqual(ioc.detect(want), ("url", want))  # its own page must open
                self.assertEqual(ioc.url_host(want), "2001:db8::1")

    def test_broken_addresses_are_refused(self):
        self.assertIsNone(ioc.detect("http://[2001:db8::zz]/"))
        self.assertIsNone(ioc.detect("http://[2001:db8::1/"))


if __name__ == "__main__":
    unittest.main()
