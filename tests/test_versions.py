"""Pinned suite-version manifest: offline validation only."""
import copy
import json
import tempfile
import unittest
from pathlib import Path

from huntersuite.config import APPS
from huntersuite.versions import ManifestError, load_manifest, pinned, read_installed_version

ROOT = Path(__file__).resolve().parents[1]


class ManifestTests(unittest.TestCase):
    def write(self, data):
        handle = tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False, encoding="utf-8")
        with handle:
            json.dump(data, handle)
        self.addCleanup(Path(handle.name).unlink, missing_ok=True)
        return Path(handle.name)

    def test_manifest_pins_every_installable_application(self):
        manifest = load_manifest()
        self.assertEqual(set(manifest["applications"]), set(APPS))
        for name in APPS:
            entry = pinned(name)
            self.assertEqual(entry["tag"], "v" + entry["version"])
            self.assertEqual(entry["repository"],
                             f"https://github.com/feedphantom/{name}.git")
            self.assertIsInstance(entry["tag_published"], bool)

    def test_suite_version_matches_version_file_and_changelog(self):
        manifest = load_manifest()
        self.assertEqual(manifest["suite_version"],
                         (ROOT / "VERSION").read_text(encoding="utf-8").strip())
        self.assertIn(f"## [{manifest['suite_version']}]",
                      (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))

    def test_invalid_manifests_are_rejected(self):
        good = load_manifest()
        cases = []
        bad = copy.deepcopy(good); bad["schema"] = "other"; cases.append(bad)
        bad = copy.deepcopy(good); del bad["applications"]["CaseHunter"]; cases.append(bad)
        bad = copy.deepcopy(good); bad["applications"]["ExtraHunter"] = \
            dict(bad["applications"]["CaseHunter"]); cases.append(bad)
        bad = copy.deepcopy(good); bad["applications"]["CaseHunter"]["version"] = "1.0"; cases.append(bad)
        bad = copy.deepcopy(good); bad["applications"]["CaseHunter"]["tag"] = "1.0.0"; cases.append(bad)
        bad = copy.deepcopy(good); bad["applications"]["CaseHunter"]["tag_published"] = "no"; cases.append(bad)
        bad = copy.deepcopy(good); bad["applications"]["CaseHunter"]["repository"] = \
            "https://example.test/CaseHunter.git"; cases.append(bad)
        for data in cases:
            with self.assertRaises(ManifestError):
                load_manifest(self.write(data))
        with self.assertRaises(ManifestError):
            load_manifest(ROOT / "does-not-exist.json")
        with self.assertRaises(ManifestError):
            pinned("../outside")

    def test_read_installed_version(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.assertIsNone(read_installed_version(root))
            (root / "VERSION").write_text("1.2.3\n", encoding="utf-8")
            self.assertEqual(read_installed_version(root), "1.2.3")
            (root / "VERSION").write_text("main", encoding="utf-8")
            self.assertIsNone(read_installed_version(root))


if __name__ == "__main__":
    unittest.main()
