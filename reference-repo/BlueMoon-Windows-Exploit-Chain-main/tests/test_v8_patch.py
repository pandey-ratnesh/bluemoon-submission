from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import unittest
from tools.v8_patch import EXPECTED_FILES, FIX_COMMIT, inspect_patch


class V8PatchTests(unittest.TestCase):
    def test_wrong_directory(self):
        with self.assertRaises(ValueError):
            inspect_patch("/this/directory/does/not/exist/for-research-tests")

    @patch("tools.v8_patch.git_show")
    def test_actual_patch_files_present(self, git_show):
        filenames = "\n".join(sorted(EXPECTED_FILES))
        git_show.side_effect = [
            FIX_COMMIT,
            filenames,
            FIX_COMMIT + "\n[compiler] Don't inline Array.prototype.sort on mixed elements kinds\n2026-08-07T00:00:00+00:00\n2026-08-07T00:00:00+00:00",
        ]
        with TemporaryDirectory() as path:
            result = inspect_patch(path)
        self.assertTrue(result["expected_source_and_regression_files_present"])
        self.assertFalse(result["full_exploit_reproduction"])
        self.assertEqual(result["upstream_commit"], FIX_COMMIT)

    @patch("tools.v8_patch.git_show")
    def test_missing_regression_file_fails_provenance(self, git_show):
        git_show.side_effect = [
            FIX_COMMIT,
            "src/compiler/js-call-reducer.cc",
            FIX_COMMIT + "\nExample\n2026-08-07T00:00:00+00:00\n2026-08-07T00:00:00+00:00",
        ]
        with TemporaryDirectory() as path:
            result = inspect_patch(path)
        self.assertFalse(result["expected_source_and_regression_files_present"])


if __name__ == "__main__":
    unittest.main()
