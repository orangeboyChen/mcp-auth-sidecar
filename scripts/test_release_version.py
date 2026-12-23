import subprocess
import sys
import unittest
from pathlib import Path

from release_version import ReleaseVersion, remote_tags, resolve_version


class ReleaseVersionTests(unittest.TestCase):
    def test_explicit_version_takes_precedence_and_normalizes_tags(self):
        for value in ("v2.4.6", "2.4.6", "  v2.4.6  "):
            with self.subTest(value=value):
                result = resolve_version(value, "major", {"v3.0.0"})
                self.assertEqual(result, ReleaseVersion("v2.4.6", "2.4.6", False))

    def test_bump_uses_highest_stable_semver_and_resets_lower_components(self):
        existing = {"v1.9.8", "v1.10.9", "v2.0.0-rc.1", "v9", "9.0.0"}
        expectations = {"major": "2.0.0", "minor": "1.11.0", "patch": "1.10.10"}
        for bump, expected in expectations.items():
            with self.subTest(bump=bump):
                self.assertEqual(
                    resolve_version("", bump, existing),
                    ReleaseVersion("v" + expected, expected, False),
                )

    def test_initial_release(self):
        for bump, expected in {"major": "1.0.0", "minor": "0.1.0", "patch": "0.0.1"}.items():
            with self.subTest(bump=bump):
                self.assertEqual(resolve_version("", bump, {"v1.0.0-rc.1"}).image_tag, expected)

    def test_prerelease_and_invalid_or_existing_tags(self):
        self.assertEqual(
            resolve_version("v1.2.3-rc.1", "patch", set()),
            ReleaseVersion("v1.2.3-rc.1", "1.2.3-rc.1", True),
        )
        for value in ("vv1.2.3", "01.2.3", "1.2", "v1.2.3+build", "v1.2.3-rc.01", "v" + "1" * 129 + ".0.0"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                resolve_version(value, "patch", set())
        with self.assertRaisesRegex(ValueError, "already exists"):
            resolve_version("1.2.3", "patch", {"v1.2.3"})
        with self.assertRaisesRegex(ValueError, "Choose"):
            resolve_version("", "invalid", set())

    def test_remote_ref_input_and_workflow_outputs(self):
        refs = "abc\trefs/tags/v1.2.3\nabc\trefs/heads/v9.9.9\n"
        self.assertEqual(remote_tags(refs.splitlines()), {"v1.2.3"})
        cli = Path(__file__).with_name("release_version.py")
        result = subprocess.run(
            [sys.executable, str(cli), "--bump=minor"],
            input=refs, capture_output=True, text=True, check=True,
        )
        self.assertEqual(result.stdout, "tag=v1.3.0\nimage_tag=1.3.0\nprerelease=false\n")
