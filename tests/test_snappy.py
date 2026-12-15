"""Raw Snappy and LZ4 block decoding (engine/snappy.py), used for AFF4
chunks. The vectors were made with python-snappy and the lz4 package (the
reference libraries); random round trips against both were checked when the
decoders were written."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import snappy  # noqa: E402

PLAIN = (b"Strata reads AFF4 chunks. " * 40) + bytes(range(256)) + bytes(700)

SNAPPY = bytes.fromhex(
    "cc0f645374726174612072656164732041464634206368756e6b732e20fe1a00"
    "fe1a00fe1a00fe1a00fe1a00fe1a00fe1a00fe1a00fe1a00fe1a00fe1a00fe1a"
    "00fe1a00fe1a00fe1a00d61a00f40e01000102030405060708090a0b0c0d0e0f"
    "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
    "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f"
    "505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f"
    "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f"
    "909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
    "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf"
    "d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef"
    "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000000000000000000000000000000fe"
    "0900fe0900fe0900fe0900fe0900fe0900fe0900fe0900fe0900fe0900b20900")

LZ4 = bytes.fromhex(
    "ff0b5374726174612072656164732041464634206368756e6b732e201a00ffff"
    "ffe6fff4000102030405060708090a0b0c0d0e0f101112131415161718191a1b"
    "1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b"
    "3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b"
    "5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b"
    "7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b"
    "9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babb"
    "bcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadb"
    "dcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafb"
    "fcfdfeff0000000300ffffa3500000000000")


class Snappy(unittest.TestCase):

    def test_reference_vector(self):
        self.assertEqual(snappy.snappy_decompress(SNAPPY, len(PLAIN)), PLAIN)

    def test_literal_only(self):
        # tag 0x0c: a 4-byte literal; the length header says 4
        self.assertEqual(snappy.snappy_decompress(b"\x04\x0cabcd", 4),
                         b"abcd")

    def test_overlapping_copy(self):
        # "ab", then a 1-byte-offset copy of 6 (repeats the last byte)
        data = b"\x08\x04ab" + bytes([0x01 | (2 << 2), 1])
        self.assertEqual(snappy.snappy_decompress(data, 8), b"abbbbbbb")

    def test_refuses_more_than_the_limit(self):
        with self.assertRaises(snappy.CorruptStream):
            snappy.snappy_decompress(SNAPPY, len(PLAIN) - 1)

    def test_refuses_offset_before_start(self):
        with self.assertRaises(snappy.CorruptStream):
            snappy.snappy_decompress(b"\x08\x04ab" + bytes([0x01, 9]), 8)

    def test_refuses_truncated_input(self):
        with self.assertRaises(snappy.CorruptStream):
            snappy.snappy_decompress(SNAPPY[:-3], len(PLAIN))


class Lz4(unittest.TestCase):

    def test_reference_vector(self):
        self.assertEqual(snappy.lz4_block_decompress(LZ4, len(PLAIN)), PLAIN)

    def test_literals_only(self):
        self.assertEqual(snappy.lz4_block_decompress(b"\x50hello", 5),
                         b"hello")

    def test_refuses_more_than_the_limit(self):
        with self.assertRaises(snappy.CorruptStream):
            snappy.lz4_block_decompress(LZ4, len(PLAIN) - 1)

    def test_refuses_offset_before_start(self):
        with self.assertRaises(snappy.CorruptStream):
            snappy.lz4_block_decompress(b"\x10a\x09\x00", 64)

    def test_refuses_truncated_input(self):
        with self.assertRaises(snappy.CorruptStream):
            snappy.lz4_block_decompress(LZ4[:-9], len(PLAIN))


if __name__ == "__main__":
    unittest.main()
