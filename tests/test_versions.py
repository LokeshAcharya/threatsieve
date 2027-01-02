"""Is a version affected? The texts are written as ENISA and NVD write them."""

import unittest

from threatsieve import versions

PAN_OS = ("10.2.0 <10.2.9-h1", "11.0.0 <11.0.4-h1", "11.1.0 <11.1.2-h3")
NETSCALER = ("13.1 <49.15", "14.1 <8.50", "13.0 <92.19")
LINUX = (
    *("4.6", "patch: 0", "patch: 5.10.219", "patch: 5.15.161", "patch: 6.1.94", "patch: 6.6.34", "patch: 6.10"),
    "a87cb3e48ee86d29868d3f59cfb9ce1a8fa63314 <eacb8b195579c174a6d3e12a9690b206eb7f28cf",
)
IOS = ("unspecified <15.7.9", "unspecified <16.6.1")
CONFLUENCE = ("unspecified <7.4.10", "7.5.0 <unspecified", "unspecified <7.12.3")
WINDOWS = ("10.0.22621.0 <10.0.22621.2428",)
HOTFIXES = ("10.2.0 <10.2.18-h6, 10.2.16-h7, 10.2.13-h21",)


class AffectedTests(unittest.TestCase):
    def check(self, product, *cases):
        for version, texts, expected in cases:
            with self.subTest(version=version, texts=texts):
                self.assertIs(versions.affected(version, [(product, t) for t in texts]), expected)

    def test_ranges(self):
        self.check(
            "PAN-OS",
            ("10.2.8", PAN_OS, True),
            ("v10.2.9", PAN_OS, True),  # the hotfix came after it
            ("10.2.9-h1", PAN_OS, False),
            ("10.2.10", PAN_OS, False),
            ("11.0.0", PAN_OS, True),
            ("11.2", PAN_OS, False),
            ("10.1.14", PAN_OS, None),  # older than all: unaffected or just not looked at?
            ("10.2.16-h6", HOTFIXES, True),
            ("10.2.16-h7", HOTFIXES, False),
            ("10.2.17", HOTFIXES, True),
            ("7.4.2", ("7.4.0 ≤7.4.2",), True),
            ("7.4.3", ("7.4.0 ≤7.4.2",), False),
            ("7.4.2.6172", ("7.4.2 and earlier",), None),
            ("143.0.7499.4", ("157.0.8103.50 <157.0.8103.50",), True),  # how Google writes "before 157.0.8103.50"
            ("157.0.8103.50", ("157.0.8103.50 <157.0.8103.50",), False),
        )

    def test_branches_with_their_own_fixes(self):
        self.check(
            "Linux",
            ("6.6.33", LINUX, True),
            ("6.6.34", LINUX, False),
            ("6.7.5", LINUX, True),  # 6.7 got no fix
            ("5.16.2", LINUX, None),  # nor did 5.16, but the nearest fixes are older
            ("5.15.161", LINUX, False),
            ("6.12", LINUX, False),
            ("4.5", LINUX, None),
            ("15.7.8", IOS, True),
            ("15.7.9", IOS, False),
            ("16.5", IOS, True),
            ("14.8", IOS, True),
            ("17.0", IOS, False),
            ("7.4.10", CONFLUENCE, False),
            ("7.6.1", CONFLUENCE, True),
        )

    def test_named_versions(self):
        self.check(
            "Cisco IOS XE Software",
            ("17.9.3a", ("17.9.3", "17.9.3a"), True),
            ("17.15.1", ("17.9.3", "17.9.3a"), None),  # not named, but nothing says it is fixed
            ("7.0.3", ("1.0 <1.5", "7.0"), None),  # "7.0" may stand for all of 7.0
            ("7.1.3", ("1.0 <1.5", "7.0"), False),
            ("5.10.219", ("5", "patch: 5.10.219"), False),
            ("15.2(4)M1", ("15.2(4)M1, 15.2(4)M2",), True),
            ("2.0", ("1.0 <1.5", "2.0"), True),
        )

    def test_what_is_written_around_the_numbers(self):
        for product, text, inside, fixed in (
            ("Apache HTTP Server", "Apache HTTP Server 2.4 2.4.17 to 2.4.38", "2.4.20", "2.4.39"),
            ("Apache HTTP Server", "Apache HTTP Server 2.4.49, Apache HTTP Server 2.4.50", "2.4.50", None),
            ("Fortinet FortiOS", "FortiOS before 7.0.3", "7.0.2", "7.0.3"),
            ("OpenSSL", "Fixed in OpenSSL 1.0.2zf (Affected 1.0.2-1.0.2ze)", "1.0.2k", "1.0.2zf"),
            ("x", "Version 8.5.0 through 8.5.66", "8.5.66", "8.5.67"),
            ("x", "8.0.1 - 8.0.9", "8.0.3", "8.1"),
            ("x", "< 1.5.1", "1.5", "1.5.1"),
            ("x", "<= 1.5.1", "1.5.1", "1.5.2"),
            ("x", ">= 5.3.6, < 5.3.9", "5.3.7", "5.3.9"),
            ("x", "5.3.6, <= 5.3.9", "5.3.9", "5.3.10"),
            ("x", "up to and including 3.1", "3.1", "3.2"),
            ("x", "prior to 3.1", "3.0.9", "3.1"),
            ("x", "7.6.22 and prior", "7.6.22", "7.6.23"),
            ("x", "8.x before 8.0.39", "8.0.3", "8.0.39"),
            ("x", "8.5.* <8.5.12", "8.5.3", "8.5.12"),
            ("x", "13.0 <13.*", "13.5", "14.0"),
            ("x", "X12.5.5 <X14.0", "12.6", "14.0"),
            ("x", "8.0 <8.0 U2d", "8.0 U2", "8.0 U3"),
            ("x", "patch: 22.7R2.14", "22.7R2.5", "22.7R2.14"),
            ("x", "fixed in 9.3.3", "9.3.2", "9.3.3"),
        ):
            self.check(product, (inside, [text], True), *([(fixed, [text], False)] if fixed else []))

    def test_netscaler_ends_are_builds(self):
        self.check(
            "NetScaler ADC",
            ("13.1-49.13", NETSCALER, True),
            ("13.1-49.15", NETSCALER, False),
            ("14.1 4.42", NETSCALER, True),
            ("14.1-8.50", NETSCALER, False),
        )

    def test_what_is_not_clear_is_not_called_fixed(self):
        self.check(
            "Windows",
            ("11", WINDOWS, None),  # not a build number
            ("22H2", WINDOWS, None),
            ("10.0.22621.3000", WINDOWS, False),
            ("2020.005.30467", ("0 <23.003.20201",), None),  # a year and a number
            ("12.8", ("0 <2026.1",), True),
            ("22.7.2", ("22.7R1 <22.7R2",), None),
            ("9.0", ("1.0 <2.0", "see the vendor's page"), None),
            ("9.0", ("unspecified",), None),
            ("9.0", ("3.5 <unspecified",), None),
            ("9.0", ("since 3.5",), None),
            ("6.12.30", ("4.14 <56b88b50565cd8b946a2d00b0c83927b7ebb055e",), None),
            ("9.0", ("5.0 <4.0",), None),  # a mistake in the data
            ("9.0", (), None),
            ("unknown", ("1.0 <2.0",), None),
        )

    def test_order(self):
        for older, newer in (
            ("9.9", "9.10"),
            ("1.0", "1.0.0.5"),
            ("2.0-rc1", "2.0"),
            ("2.0-beta2", "2.0-rc1"),
            ("9.0.0.M1", "9.0.0"),
            ("10.2.9", "10.2.9-h1"),
            ("10.2.9-h9", "10.2.9-h10"),
            ("1.0.2", "1.0.2a"),
            ("1.0.2z", "1.0.2za"),
            ("9.1", "9.1R18"),
            ("19.0 MR1", "19.5"),
        ):
            with self.subTest(older=older, newer=newer):
                a, b = versions.parse(older), versions.parse(newer)
                self.assertEqual((versions.compare(a, b), versions.compare(b, a)), (-1, 1))
        self.assertIsNone(versions.compare(versions.parse("22.7R2"), versions.parse("22.7.2")))
        for a, b in (("1.0", "1.0.0"), ("15.01.2507.016", "15.1.2507.16"), ("v3.1", "3.1"), ("2.0 GA", "2.0")):
            self.assertEqual(versions.compare(versions.parse(a), versions.parse(b)), 0)

    def test_in_words(self):
        for text, words in {
            "10.2.0 <10.2.9-h1": "10.2.0 before 10.2.9-h1",
            "0 <13.6.5": "before 13.6.5",
            "157.0 <157.0": "before 157.0",
            "unspecified ≤19.0 MR1": "up to 19.0 MR1",
            "7.4.0 ≤7.4.2": "7.4.0 to 7.4.2",
            "5.3.6, < 5.3.9": "5.3.6 before 5.3.9",
            "7.5.0 <unspecified": "from 7.5.0",
            "patch: 6.6.34": "fixed in 6.6.34",
            "patch: 0": "",
            "n/a": "",
            LINUX[-1]: "",
        }.items():
            self.assertEqual(versions.show(text), words)
        self.assertEqual(versions.nearest_first("11.0.2", list(PAN_OS))[0], PAN_OS[1])

    def test_long_or_odd_texts_are_quick(self):
        """Patterns with nested repeats could hang on a crafted text."""
        for text in ("1." * 2000, "1 " * 2000, "1, " * 2000, "1.0 and " * 500, "9" * 5000 + "x", "a" * 5000):
            versions.affected("1.0", [("x", text[:1000])])


if __name__ == "__main__":
    unittest.main()
