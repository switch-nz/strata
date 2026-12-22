"""The memory and native-library fuzz targets (tests/fuzz_memory.py): each
one's built seed reads cleanly, so a finding is about the damage and not the
seed; and the checks that make a wrong answer a finding do so."""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import lzxpress  # noqa: E402
import fuzz_memory  # noqa: E402
import imagebuild_memory as build  # noqa: E402


class SeedsTest(unittest.TestCase):

    def test_every_seed_reads(self):
        for name, (seed, run) in sorted(fuzz_memory.targets().items()):
            with self.subTest(name):
                run(seed() if callable(seed) else seed)


class ChecksTest(unittest.TestCase):

    def test_bytes_that_move_are_a_mismatch(self):
        class Image:
            size = 1 << 16
            short = 0

            def read_at(self, at, n):
                data = bytes((at + i) // 251 % 256 for i in range(n))
                # The bug this check exists for: a gap left out, so what
                # follows it in the same read comes too early.
                return data[:3000] + data[3100:] if self.short and \
                    n > 3100 else data

        img = Image()
        fuzz_memory.check_addresses(img)
        img.short = 1
        with self.assertRaises(fuzz_memory.Mismatch):
            fuzz_memory.check_addresses(img)


class PlainXpressTest(unittest.TestCase):

    def test_damaged_length_makes_no_more_than_asked(self):
        data = bytes(range(64)) + bytes(5000)
        packed = build.xpress_plain(data)
        self.assertEqual(lzxpress.decompress_plain(packed, len(data)), data)
        # One literal, then a match whose length is the longest the format
        # can say: 4 GiB.
        flags = (1 << 30).to_bytes(4, "little")
        item = flags + b"A" + b"\x07\x00" + b"\x0f" + b"\xff" + \
            b"\x00\x00" + b"\xff\xff\xff\xff"
        self.assertEqual(lzxpress.decompress_plain(item, 5000), b"A" * 5000)


if __name__ == "__main__":
    unittest.main()
