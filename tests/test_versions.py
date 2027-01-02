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
OPENSSL = ("0 <0.9.8za", "1.0.0 <1.0.0m", "1.0.1 <1.0.1h")
# One patch of the branch in one source, a list that goes further in the other
FIRST_PATCH = ("10.1.0 <10.1.14-h9", "10.2.0 <10.2.7-h24", "11.1.0 <11.1.6-h1", "11.2.0 <11.2.4-h4")
LISTED = ("10.2.0 <10.2.7", "10.2.7", "10.2.7 h1", "10.2.12", "10.2.12 h4", "10.2.13", "10.2.13 h2")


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
            ("11.0.0", PAN_OS, True),
            ("10.1.14", PAN_OS, None),  # older than all: unaffected or just not looked at?
            ("10.2.16-h6", HOTFIXES, True),
            ("10.2.16-h7", HOTFIXES, False),
            ("10.2.17", HOTFIXES, True),
            ("16.1.4", ("16.1.0 <16.1.3.3", "17.1.0 <17.1.1.4"), False),
            ("1.6", ("1.0 ≤1.5", "1.5"), False),
            ("7.4.2", ("7.4.0 ≤7.4.2",), True),
            ("7.4.3", ("7.4.0 ≤7.4.2",), False),
            ("7.4.2.6172", ("7.4.2 and earlier",), None),
            ("7.4.2.6172", ("7.4.2 and earlier", "0 <7.4.2.7000"), True),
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
            ("6.12", LINUX, False),  # 6.10 had the fix from the start, so all later branches have it
            ("7.0.3", LINUX, False),
            ("4.5", LINUX, None),
            ("15.7.8", IOS, True),
            ("15.7.9", IOS, False),
            ("16.5", IOS, True),
            ("14.8", IOS, True),
            ("7.4.10", CONFLUENCE, False),
            ("7.6.1", CONFLUENCE, True),
        )

    def test_named_versions(self):
        self.check(
            "Cisco IOS XE Software",
            ("17.9.3a", ("17.9.3", "17.9.3a"), True),
            ("17.15.1", ("17.9.3", "17.9.3a"), None),  # not named, but nothing says it is fixed
            ("7.0.3", ("1.0 <1.5", "7.0"), None),  # "7.0" may stand for all of 7.0
            ("5.10.219", ("5", "patch: 5.10.219"), False),
            ("15.2(4)M1", ("15.2(4)M1, 15.2(4)M2",), True),
            ("2.0", ("1.0 <1.5", "2.0"), True),
        )

    def test_silence_is_not_a_no(self):
        """A branch that nobody mentions may be safe, or so old that the vendor no longer looks at it."""
        self.check(
            "x",
            ("11.0.3", FIRST_PATCH, None),  # CVE-2025-0108: Palo Alto presumes that 11.0 is affected
            ("11.2", PAN_OS, None),
            ("17.0", IOS, None),
            ("2.0", ("1.0 <1.5",), None),
            ("8.6.1", ("8.0 <8.5.12", "9.0 <9.0.3"), None),
            ("9.5", ("0 <9.4.0", "11.0 <11.0.3"), None),
            ("7.1.3", ("1.0 <1.5", "7.0"), None),
            ("21.4R1", ("0 <21.2R3-S7", "22.1 <22.1R3"), None),
            ("1.0.2", ("0 ≤1.0.1m",), None),
            ("1.0.2", OPENSSL, None),
            ("10.0.22631.2000", WINDOWS, None),
            ("10.0.19042.1083", ("10.0.0 <10.0.19041.1348",), None),
            ("10.0.19045.2965", ("0 <10.0.19041.3570",), None),
            ("16.0.17328.20292", ("16.0.0 <16.0.10417.20037",), None),  # another edition of SharePoint
            ("11.0", ("10.1 <10.2.0", "10.2.0 <10.2.5"), None),
            # The last affected version of one branch. The others, 2023 and 2.4.7, got lost on the way.
            ("2023.5", ("0 ≤2021.12",), None),
            ("2.4.7-p5", ("0 ≤2.4.4-p15",), None),
        )

    def test_the_only_fix_is_in_all_later_versions(self):
        self.check(
            "x",
            ("158.0.8200.1", ("0 <157.0.8103.50",), False),
            ("10.0", ("0 <9.4.2",), False),
            ("10.0", ("8.0 <9.4.2",), False),
            ("10.0", ("0 <9.4.2", "9.4.3"), None),  # so it was not the last fix
            ("9.5", ("0 <9.4.2", "9.4.2"), None),
            ("11", ("0 <9.4.2",), None),  # written in another way
            ("10.0", ("0 <9.4.2-p1",), None),
        )

    def test_a_patch_counts_for_its_own_release(self):
        """PAN-OS 10.2.7-h24 is fixed, and so is 10.2.13-h3, but not 10.2.8 or 10.2.12-h5."""
        others = [("pan-os", t) for t in LISTED]
        for version, alone, together in (
            ("10.2.7-h24", False, False),
            ("10.2.8", None, None),
            ("10.2.12-h5", None, None),
            ("10.2.13-h3", None, False),  # newer than all that the other source names
            ("10.2.14", None, False),
            ("10.1.14-h9", False, False),
            ("10.1.15", None, None),  # the other source does not know this branch
            ("11.0.3", None, None),
        ):
            with self.subTest(version=version):
                texts = [("PAN-OS", t) for t in FIRST_PATCH]
                self.assertIs(versions.affected(version, texts), alone)
                self.assertIs(versions.affected(version, texts, others), together)
        # The other source can prevent a "no", but not turn it into a "yes".
        self.assertIs(versions.affected("7.4.4", [("x", "7.4.0 <7.4.3")], [("x", "7.4.5")]), None)
        self.assertIs(versions.affected("7.4.4", [("x", "7.4.0 <7.4.3")], [("x", "7.6.5")]), False)
        self.assertIs(versions.affected("10.0", [("x", "0 <9.4.2")], [("x", "10.0.0 <10.0.2")]), None)
        self.assertIs(versions.affected("10.0", [("x", "0 <9.4.2")], [("x", "8.1.7")]), None)  # not the only branch
        junos = [("x", "0 <21.2R3-S7"), ("x", "22.1 <22.1R3")]
        self.assertIs(versions.affected("21.4R1", junos, [("x", "21.1R1")]), None)

    def test_openssl_letters(self):
        self.check(
            "OpenSSL",
            ("1.0.1f", OPENSSL, True),
            ("1.0.1f", ("0 ≤1.0.1m",), True),
            ("1.0.2k", ("1.0.2 <1.0.2r",), True),
            ("1.0.1h", OPENSSL, False),
            ("1.0.1u", OPENSSL, False),
            ("0.9.8zg", OPENSSL, False),
        )

    def test_what_is_written_around_the_numbers(self):
        for product, text, inside, fixed in (
            ("Apache HTTP Server", "Apache HTTP Server 2.4 2.4.17 to 2.4.38", "2.4.20", "2.4.39"),
            ("Apache HTTP Server", "Apache HTTP Server 2.4.49, Apache HTTP Server 2.4.50", "2.4.50", None),
            ("Fortinet FortiOS", "FortiOS before 7.0.3", "7.0.2", "7.0.3"),
            ("OpenSSL", "Fixed in OpenSSL 1.0.2zf (Affected 1.0.2-1.0.2ze)", "1.0.2k", "1.0.2zf"),
            ("x", "Version 8.5.0 through 8.5.66", "8.5.66", "8.5.67"),
            ("x", "8.0.1 - 8.0.9", "8.0.3", "8.0.10"),
            ("x", "< 1.5.1", "1.5", "1.5.1"),
            ("x", "<= 1.5.1", "1.5.1", "1.5.2"),
            ("x", ">= 5.3.6, < 5.3.9", "5.3.7", "5.3.9"),
            ("x", "5.3.6, <= 5.3.9", "5.3.9", "5.3.10"),
            ("x", "up to and including 3.1", "3.1", "3.2"),
            ("x", "prior to 3.1", "3.0.9", "3.1"),
            ("x", "7.6.22 and prior", "7.6.22", "7.6.23"),
            ("x", "8.x before 8.0.39", "8.0.3", "8.0.39"),
            ("x", "8.5.* <8.5.12", "8.5.3", "8.5.12"),
            ("x", "13.0 <13.*", "13.5", None),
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
            ("1.0.1", "1.0.1m"),
            ("1.0.1f", "1.0.1h"),
            ("1.0.2u", "1.0.2zh"),
            ("8.0 U3d", "8.0U3h"),
            ("15.2(4)", "15.2(4)M1"),
            ("15.2(4)M1", "15.2(4)M1a"),
            ("15.2(4)M9", "15.2(4)M10"),
            ("15.1(4)M10", "15.2(4)M1"),
            ("12.4(24)T1", "15.0(1)M"),
            ("7.0(3)I7(5)", "7.0(3)I7(6)"),
            ("11.5(1)", "11.5(1)SU3"),
            ("11.5(1)SU3", "11.5(1)SU4"),
            ("11.5(1)SU3", "11.5(2)"),
        ):
            with self.subTest(older=older, newer=newer):
                a, b = versions.parse(older), versions.parse(newer)
                self.assertEqual((versions.compare(a, b), versions.compare(b, a)), (-1, 1))
        for a, b in (
            ("22.7R2", "22.7.2"),
            ("15.2(4)M1", "15.2(4)S1"),  # Cisco's trains grow side by side
            ("15.2(7)E1", "15.2(4)M5"),
            ("12.4(24)T1", "12.4(25)"),
            ("7.0(3)I7(5)", "7.0(3)F3(1)"),
        ):
            with self.subTest(a=a, b=b):
                self.assertIsNone(versions.compare(versions.parse(a), versions.parse(b)))
                self.assertIsNone(versions.compare(versions.parse(b), versions.parse(a)))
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
