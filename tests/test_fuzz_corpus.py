"""The fuzz harness's saved corpus and coverage feedback (tests/fuzz.py).

The harness itself runs in its own workflow against a time budget; these
check the parts that carry state from one run to the next, so a broken
corpus is caught here rather than by a scheduled run that silently starts
from nothing."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import fuzz                                                       # noqa: E402

FUZZ = os.path.join(HERE, "fuzz.py")


class CorpusFilesTest(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="strata-test-corpus-")

    def test_an_entry_round_trips_and_is_stored_once(self):
        target = os.path.join(self.dir, "hive")
        data = b"regf" + bytes(4000)
        a = fuzz.corpus_write(target, data)
        b = fuzz.corpus_write(target, data)
        self.assertEqual(a, b)
        self.assertEqual(fuzz.corpus_read(a), data)
        self.assertEqual(fuzz.corpus_load(self.dir, "hive"), [a])
        # Stored compressed: seeds are mostly zeros.
        self.assertLess(os.path.getsize(a), 200)

    def test_a_damaged_entry_is_dropped_on_load(self):
        target = os.path.join(self.dir, "hive")
        good = fuzz.corpus_write(target, b"fine")
        bad = os.path.join(target, "0123456789abcdef.bin.gz")
        with open(bad, "wb") as fh:
            fh.write(b"\x1f\x8b not really gzip")
        self.assertEqual(fuzz.corpus_load(self.dir, "hive"), [good])
        self.assertFalse(os.path.exists(bad))

    def test_a_missing_target_directory_is_an_empty_corpus(self):
        self.assertEqual(fuzz.corpus_load(self.dir, "ext4"), [])


class ReplayTargetTest(unittest.TestCase):

    NAMES = ["pst", "pst-ansi", "vhd-diff", "vhd-dynamic", "hive"]

    def test_a_finding_name_with_a_dash_in_the_target(self):
        self.assertEqual(
            fuzz.replay_target(self.NAMES, "x/pst-ansi-hang-1a2b3c4d.bin"),
            "pst-ansi")
        self.assertEqual(
            fuzz.replay_target(self.NAMES, "vhd-diff-exception-00ff.bin"),
            "vhd-diff")
        self.assertEqual(
            fuzz.replay_target(self.NAMES, "pst-memory-00ff.bin"), "pst")

    def test_a_corpus_entry_by_its_directory(self):
        self.assertEqual(
            fuzz.replay_target(self.NAMES, "c/hive/0123456789abcdef.bin.gz"),
            "hive")
        self.assertIsNone(
            fuzz.replay_target(self.NAMES, "c/other/0123456789abcdef.bin"))


@unittest.skipUnless(hasattr(sys, "monitoring"),
                     "coverage feedback needs sys.monitoring (3.12+)")
class CoverageFeedbackTest(unittest.TestCase):

    def run_fuzz(self, corpus, out, seed):
        proc = subprocess.run(
            [sys.executable, FUZZ, "--target", "lzfse", "--cases", "300",
             "--seed", str(seed), "--corpus", corpus, "--out", out],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            universal_newlines=True, timeout=300)
        self.assertEqual(proc.returncode, 0, proc.stdout)
        with open(os.path.join(out, "summary.json")) as fh:
            return json.load(fh)

    def test_the_corpus_grows_and_is_replayed_next_run(self):
        tmp = tempfile.mkdtemp(prefix="strata-test-fuzz-")
        corpus = os.path.join(tmp, "corpus")
        first = self.run_fuzz(corpus, os.path.join(tmp, "a"), 1)
        cov = first["coverage"]
        self.assertTrue(cov["enabled"])
        self.assertGreater(cov["locations"], 0)
        self.assertGreater(cov["added"], 0)
        saved = fuzz.corpus_load(corpus, "lzfse")
        self.assertEqual(len(saved), cov["entries"])

        second = self.run_fuzz(corpus, os.path.join(tmp, "b"), 2)
        # The seed plus every saved entry, replayed before fuzzing.
        self.assertEqual(second["warmup_cases"], 1 + len(saved))
        # What the first run reached is known before the second fuzzes.
        self.assertGreaterEqual(second["coverage"]["locations"],
                                cov["locations"])
        with open(os.path.join(corpus, "history.json")) as fh:
            history = json.load(fh)
        self.assertEqual(len(history), 2)


if __name__ == "__main__":
    unittest.main()
