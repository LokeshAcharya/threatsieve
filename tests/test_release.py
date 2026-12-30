"""The version in the code, the changelog and the release script must agree (offline, temp data)."""

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

if "THREATSIEVE_VAR" not in os.environ:
    _TMP = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
    os.environ["THREATSIEVE_VAR"] = _TMP.name

from threatsieve import USER_AGENT, __version__, config, intelmq_conf

assert "threatsieve-test-" in str(config.VAR), "tests must not run against the real var/ folder"
ROOT = Path(__file__).resolve().parent.parent


class ReleaseTests(unittest.TestCase):
    def test_newest_changelog_entry_is_this_version(self):
        entries = re.findall(r"^## \[?(\d+\.\d+\.\d+)\]? - \d{4}-\d\d-\d\d$", _read("CHANGELOG.md"), re.MULTILINE)
        self.assertEqual(entries[0], __version__)
        self.assertEqual(len(entries), len(set(entries)))

    def test_requests_name_the_real_version(self):
        self.assertTrue(USER_AGENT.endswith(f" threatsieve/{__version__}"))
        self.assertEqual(intelmq_conf.build_runtime()["global"]["http_user_agent"], USER_AGENT)
        for path in sorted((ROOT / "threatsieve").glob("*.py")):
            if path.name != "__init__.py":
                self.assertNotRegex(path.read_text(), r"threatsieve/\d", path.name)

    def test_the_script_refuses_a_tag_that_does_not_match(self):
        for tag in ("v99.0.0", __version__, "v1.2", "v1.2.3; id"):
            with self.subTest(tag), tempfile.TemporaryDirectory(prefix="threatsieve-test-") as out:
                cmd = [str(ROOT / ".github" / "release.sh"), tag, out]
                r = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=30)  # noqa: S603 - fixed script
                self.assertEqual(r.returncode, 1)
                self.assertTrue(r.stderr.startswith("release: "), r.stderr)
                self.assertEqual(os.listdir(out), [])


def _read(name):
    return (ROOT / name).read_text()


if __name__ == "__main__":
    unittest.main()
