"""The validation pack's test-data appendix lists every cross-check input."""

import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import validation_pack  # noqa: E402


class TestValidationPack(unittest.TestCase):
    def test_lists_every_input_with_its_hash(self):
        text = validation_pack.render()
        for path in (validation_pack.PUBLIC, validation_pack.CARVE):
            with open(path, encoding="utf-8") as f:
                for img in json.load(f)["images"]:
                    self.assertIn(img["id"], text)
                    self.assertIn(img["sha256"], text)
        with open(validation_pack.ARTEFACTS, encoding="utf-8") as f:
            for src in json.load(f)["sources"]:
                self.assertIn(src["commit"], text)
                for digest in src["files"].values():
                    self.assertIn(digest, text)
        import crosscheck_memory
        for name, digest in crosscheck_memory.PUBLIC.items():
            self.assertIn(name, text)
            self.assertIn(digest, text)
            self.assertIn(name, validation_pack.MEMORY_SOURCES)

    def test_check_mode(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "pack.md")
            with open(path, "w", encoding="utf-8") as f:
                f.write(validation_pack.render())
            self.assertEqual(validation_pack.main(["--check", path]), 0)
            with open(path, "a", encoding="utf-8") as f:
                f.write("x")
            self.assertEqual(validation_pack.main(["--check", path]), 1)


if __name__ == "__main__":
    unittest.main()
