"""The package must report the version its distribution declares.

A release bump that touches only pyproject.toml ships a wheel whose __version__ disagrees
with its own metadata. This test fails at the bump instead of in a user's report.

The version is read with a regex rather than a TOML parser so the check works on every
interpreter the package supports, including 3.10 where tomllib does not exist.
"""

import re
import unittest
from pathlib import Path

import installscope

ROOT = Path(__file__).resolve().parents[1]


class VersionParityTests(unittest.TestCase):
    def test_package_version_matches_pyproject(self):
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        match = re.search(r'^version\s*=\s*"([^"]+)"', text, re.M)
        self.assertIsNotNone(match, "pyproject.toml has no version field")
        self.assertEqual(
            installscope.__version__, match.group(1),
            "bump the __version__ literal together with pyproject.toml",
        )


if __name__ == "__main__":
    unittest.main()
