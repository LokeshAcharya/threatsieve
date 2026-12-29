"""requirements.txt must hold everything IntelMQ needs to start. An update once dropped setuptools from it, and
nothing else noticed, because the other tests never import IntelMQ's own bots (offline, temp data)."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

if "THREATSIEVE_VAR" not in os.environ:
    _TMP = tempfile.TemporaryDirectory(prefix="threatsieve-test-")
    os.environ["THREATSIEVE_VAR"] = _TMP.name

from threatsieve import config, intelmq_conf

assert "threatsieve-test-" in str(config.VAR), "tests must not run against the real var/ folder"
ROOT = Path(__file__).resolve().parent.parent


class PackageTests(unittest.TestCase):
    def test_intelmq_can_start(self):
        modules = {bot["module"] for name, bot in intelmq_conf.build_runtime().items() if name != "global"}
        self.assertGreater(len(modules), 5)
        code = "import importlib, sys\nfor m in sys.argv[1:]: importlib.import_module(m)"
        with tempfile.TemporaryDirectory(prefix="threatsieve-test-") as tmp:
            r = subprocess.run(  # noqa: S603 - fixed command, module names from our own code
                [sys.executable, "-W", "ignore", "-c", code, "intelmq.bin.intelmqctl", *sorted(modules)],
                check=False,
                env={**os.environ, "INTELMQ_ROOT_DIR": tmp + "/"},
                capture_output=True,
                text=True,
                timeout=60,
            )
        self.assertEqual(r.returncode, 0, r.stderr[-600:])

    def test_every_package_we_ask_for_is_pinned(self):
        wanted = [line.split("<")[0].split("==")[0].strip() for line in _lines("requirements.in")]
        pinned = {line.split("==")[0] for line in _lines("requirements.txt") if "==" in line}
        self.assertTrue(wanted)
        self.assertEqual([name for name in wanted if name not in pinned], [])


def _lines(name):
    return [s for s in (ROOT / name).read_text().splitlines() if s.strip() and not s.lstrip().startswith("#")]


if __name__ == "__main__":
    unittest.main()
