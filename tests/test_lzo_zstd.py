"""Unit tests for engine.lzo and engine.zstd, the two compressions of Btrfs
that the standard library cannot undo in every Python version."""

import base64
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import lzo, zstd                                      # noqa: E402
from engine.snappy import CorruptStream                           # noqa: E402

# Written by the Linux kernel's own compressor, for a file on a Btrfs volume.
LZO = base64.b64decode(
    "ABphMjZiYmUxM2NmNjMwZDQxIDJlMjE2NGM4MDg5ZmU2ZjJiMzMxYmVhMiAwMOUACiAS0Q"
    "AxIBPRADIgE9EAMyAT0QA0IBPRADUgE9EANiAT0QA3IBPRADggE9EAOSAS0gAxMCAT0AAg"
    "E0UIMSATRQgxIBNFCDEgE0UIMSATRQgxIBNFCDEgE0UIMSATRQgxIBNFCDIgE0UIMiATRQ"
    "gyIBNFCDIgE0UIMiATRQgyIBNFCDIgE0UIMiATRQgyIBNFCDIgE0UIMyATRQgzIBNFCDMg"
    "E0UIMyATRQgzIBNFCDMgE0UIMyATRQgzIBNFCDMgE0UIMyATRQg0IBNFCDQgE0UINCATRQ"
    "g0IBNFCDQgE0UINCATRQg0IBNFCDQgE0UINCATRQg0IBNFCDUgE0UINSATRQg1IBNFCDUg"
    "E0UINSATRQg1IBNFCDUgE0UINSATRQg1IBNFCDUgE0UINiATRQg2IBNFCDYgE0UINiATRQ"
    "g2IBNFCDYgE0UINiATRQg2IBNFCDYgE0UINiATRQg3IBNFCDcgE0UINyATRQg3IBNFCDcg"
    "E0UINyATRAgPNzYKYTI2YmJlMTNjZjYzMGQ0EQAA")
LZO_TEXT = "".join("a26bbe13cf630d41 2e2164c8089fe6f2b331bea2 %010d\n" % i
                   for i in range(80)).encode()[:4096]
# Written by the reference library, at levels 1 and 19.
ZSTD = [base64.b64decode(
    "KLUv/WBwBu0SAAYiTRagJWkDP/rRttasVXUrsjdXdsehX9djTABFAEMA9bwuFEJD6oKQgS"
    "T1rIcp+tUEuSKpBwEimXWalaHd1YVDxKoLwgqvJgbC4GNWDzUzUhPoN6kHk5JXB7QoqJQg"
    "EBgAGHWLgo4SBAIDAR4IlEk1YUB5ddHVhET1EFZdKIREpi4ImnlNDHmpeiBgTRjMeNY2kq"
    "8DPhesZ6wu0EXqYqgwa2IYej2MOavTkmrMtPqOD3YrKzQ5Yo3H+m5W27EuFH9dEPUjaAys"
    "Lzk1QX6jenyyLjZYhFeGWGZXNXGrqpEpVHLKqZFCuozCI8upcUh0qomh8A00nxoHYhoOy0"
    "M70tUDofA1DqkHg1MLXqweeIlZWJJ4Vxe0k6H6J1UPirCmozn7iZxYftxIE5xTfXY7qhud"
    "yoRORjkBgL6ocVCP7qja3xBDkql5EBDl4FHSAQJy2Y7Foo3KJ0QyVslYFZR4CFiklFTJqw"
    "bT9Dk6DWJYqzPlrGgvF5MuHZbWezZXTDManDJYH3RueWlp3RNIAd3YvyFUt6IaCM6hGh/H"
    "FucfAw6m16Ld2gB5ZOVxo9LzuRNEdcIaVA3auKjD4kXFMfDw2SkjCJiMzd1s82W7W0COnK"
    "hL7UaUYeSfoSCzAIwrqg1zwVMIvYpuh/20qj1J2AD/sFghVSyZGsPdyx0SVU54ARkiuAU5"
    "5MquSrcEo4qYX11rUegAYA6vtnh1gwiYAmf1nogXYSqR8SbeOohivC2EtSf7IYUJKygb1W"
    "/6N9LuQbgb7v+ISv6wsnRIQjm+Sp3Cj86lNEba7CM9srkN14NV"), base64.b64decode(
    "KLUv/WBwBv0OABbcOxWgGQodjY/2vwPAGSnJlKSUgPK9W61AADIAMQB/K2hWyE+MwlND4o"
    "WGtaJZ7H9LNVsVBgfKNoWBgQq5wqAAQ9owIEAiMmDILgwEyPcKgwADEGEQDCwIEQooQJAg"
    "Nb1QlGM4dTIr/wS2L6JWTT0jH9O6SYghEb4c+btDNfjWTp4zUaTDyZA/exjSajj1YwY11B"
    "pON3RP8+5nqeTuYgeatZYmWVLtnomwzC5hxE5w5yo0rtJaRCWKn8a5XCjzcEEOI5QHebbf"
    "ir5q4niKPGaYx8ScTLjw7HWf6BVxriecjWhcUmWt1rPiZ4e8lnA6sVAKgLOoEIgjbNgOoF"
    "CkqQ4ghDiptG3GqGyEveC1DdGebIL0GgUAcMamK0Swl/qiAhar1mAEhMSihwDZJV36C9cX"
    "8lAxwE99BEbi/5dtMmR3ThsBY29MRFmVMWvN4l4tmK0i1nAIN6tqfktIlloYqi62yiq3Si"
    "Gyxj1x9cUMaxnoaoopLJ6s9mq+LapqjIPIKnw4vUigkTozbSYsM8EWr1mbrRAy+nbTdrTd"
    "qFtoV8EwrVhYUTOibNuGCuy6rWiJgiRHhwXvzIrongrOrRSNg1H8Vp7iqBNGWxK9rcjUAp"
    "+JZKK40+ImuYntLLjuDDdS")]
ZSTD_TEXT = "\n".join("line %d of %s, %d" % (
    i, "abcdefg"[:i % 8], i * i * 7919 % 10007) for i in range(90)).encode()


class Lzo(unittest.TestCase):
    def test_what_linux_wrote(self):
        self.assertEqual(lzo.lzo1x_decompress(LZO, 4096), (LZO_TEXT, len(LZO)))

    def test_damaged(self):
        for size in range(len(LZO)):
            with self.assertRaises(CorruptStream):
                lzo.lzo1x_decompress(LZO[:size], 4096)
        with self.assertRaises(CorruptStream):
            lzo.lzo1x_decompress(LZO, 4095)
        with self.assertRaises(CorruptStream):      # a copy from before it
            lzo.lzo1x_decompress(b"\x15abcd\x60\xff\x11\0\0", 4096)


class Zstd(unittest.TestCase):
    def test_what_the_reference_wrote(self):
        for frame in ZSTD:
            for undo in (zstd.zstd_decompress, zstd._decompress_py):
                self.assertEqual(undo(frame + bytes(99), len(ZSTD_TEXT)),
                                 ZSTD_TEXT)

    def test_plain_and_repeated_blocks(self):
        frame = bytes.fromhex("28b52ffd0058") + b"\x18\0\0abc" + \
            b"\x53\0\0z"
        for undo in (zstd.zstd_decompress, zstd._decompress_py):
            self.assertEqual(undo(frame, 100), b"abc" + b"z" * 10)
            with self.assertRaises(CorruptStream):
                undo(frame, 12)

    def test_damaged(self):
        for frame in ZSTD:
            for size in range(len(frame)):
                with self.assertRaises(CorruptStream):
                    zstd._decompress_py(frame[:size], 1 << 20)
        rnd = random.Random(1)
        for _ in range(2000):
            frame = bytearray(ZSTD[rnd.randrange(2)])
            frame[rnd.randrange(len(frame))] = rnd.randrange(256)
            try:
                self.assertLessEqual(len(zstd._decompress_py(
                    bytes(frame), 5000)), 5000)
            except CorruptStream:
                pass

    @unittest.skipIf(zstd._native is None, "Python has no Zstandard of its own")
    def test_against_the_reference(self):
        from compression import zstd as real
        rnd = random.Random(2)
        with open(os.path.join(os.path.dirname(os.path.abspath(
                zstd.__file__)), "server.py"), "rb") as fh:
            text = fh.read()
        for level in (-3, 1, 5, 12, 19):
            for size in (0, 1, 30, 5000, 131072, 200000):
                at = rnd.randrange(len(text) - size)
                for data in (text[at:at + size], b"q" * size, bytes(
                        rnd.choice(b"ab  c") for _ in range(size // 9))):
                    self.assertEqual(zstd._decompress_py(
                        real.compress(data, level), len(data)), data)


if __name__ == "__main__":
    unittest.main()
