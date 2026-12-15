"""The end-to-end demo artifacts must stay valid against the bundle contract."""
import importlib.util
import unittest
from pathlib import Path

DEMO = Path(__file__).resolve().parents[1] / "examples" / "demo"


def load_validator():
    spec = importlib.util.spec_from_file_location("validate_demo", DEMO / "validate_demo.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DemoExamplesTests(unittest.TestCase):
    def test_demo_artifacts_validate(self):
        lines = load_validator().check()
        self.assertGreaterEqual(len(lines), 13)

    def test_demo_readme_exists(self):
        self.assertTrue((DEMO / "README.md").is_file())


if __name__ == "__main__":
    unittest.main()
