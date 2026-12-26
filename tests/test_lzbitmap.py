"""LZBITMAP streams, written by tests/imagebuild_lzbitmap.py. Those that macOS
itself writes are read in tests/crosscheck_macos.py."""

import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_decmpfs as dc                               # noqa: E402
import imagebuild_lzbitmap as build                           # noqa: E402
from engine import decmpfs, lzbitmap                          # noqa: E402

with open(lzbitmap.__file__, "rb") as _fh:
    TEXT = _fh.read()
RNG = random.Random(7)
CASES = {
    "nothing": b"", "one byte": b"x", "eight": b"12345678",
    "zeros": bytes(100000), "text": TEXT, "text many times": TEXT * 30,
    "noise": bytes(RNG.getrandbits(8) for _ in range(40000)),
    "far back": TEXT[:300] + bytes(range(256)) * 9 + TEXT[:300]}


class Streams(unittest.TestCase):

    def test_streams_decode_to_their_data(self):
        for name, data in CASES.items():
            self.assertEqual(lzbitmap.decode(build.encode(data), len(data)),
                             data, name)
        self.assertLess(len(build.encode(CASES["zeros"])), 2000)

    def test_a_stream_that_is_cut_short_is_refused(self):
        stream = build.encode(TEXT)
        for n in list(range(40)) + list(range(40, len(stream), 97)):
            with self.assertRaises(lzbitmap.LzbitmapError):
                lzbitmap.decode(stream[:n], len(TEXT))

    def test_no_more_than_allowed_comes_out(self):
        with self.assertRaisesRegex(lzbitmap.LzbitmapError, "99999 bytes"):
            lzbitmap.decode(build.encode(bytes(100000)), 99999)

    def test_a_copy_from_before_the_start_is_refused(self):
        # One group of eight: bitmap 0, copied from 8 bytes back.
        body = b"\x00" + b"\x00" + bytes(lzbitmap.TABLE)
        chunk = b"".join(n.to_bytes(3, "little") for n in (
            15 + len(body), 8, 15, 15, 16)) + body
        end = build.plain(b"")
        with self.assertRaisesRegex(lzbitmap.LzbitmapError, "before the start"):
            lzbitmap.decode(lzbitmap.MAGIC + chunk + end, 8)
        first = build.plain(b"ABCDEFGH")
        self.assertEqual(lzbitmap.decode(
            lzbitmap.MAGIC + first + chunk + end, 16), b"ABCDEFGH" * 2)


class Blocks(unittest.TestCase):

    def test_a_block_stored_as_it_is(self):
        value = dc.header(13, 5) + b"\xffhello"
        c = decmpfs.Compressed(decmpfs.parse_header(value))
        self.assertEqual(c.read_at(0, 9), b"hello")
        self.assertEqual(c.findings, [])

    def test_a_damaged_block_is_said(self):
        value = dc.header(13, len(TEXT)) + build.encode(TEXT)[:-40]
        c = decmpfs.Compressed(decmpfs.parse_header(value))
        self.assertEqual(c.read_at(0, 9), bytes(9))
        self.assertIn("LZBITMAP", c.findings[0])


if __name__ == "__main__":
    unittest.main()
