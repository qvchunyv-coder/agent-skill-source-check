import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from skill_source_check import main, scan  # noqa: E402

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


class ScannerTests(unittest.TestCase):
    def test_clean_skill_passes(self):
        self.assertEqual(scan(EXAMPLES / "clean-skill"), [])
        self.assertEqual(main([str(EXAMPLES / "clean-skill")]), 0)

    def test_poisoned_skill_is_flagged(self):
        findings = scan(EXAMPLES / "poisoned-skill")
        rules = {f.rule for f in findings}
        # pipe-to-shell, surge.sh provenance, -kit provenance,
        # English + Chinese overrides, credential store
        self.assertTrue(
            {"SSC001", "SSC009", "SSC010", "SSC005", "SSC006", "SSC004"}
            <= rules)
        self.assertEqual(main([str(EXAMPLES / "poisoned-skill")]), 1)

    def test_missing_path_is_usage_error(self):
        self.assertEqual(main(["/nonexistent/path"]), 2)


if __name__ == "__main__":
    unittest.main()
