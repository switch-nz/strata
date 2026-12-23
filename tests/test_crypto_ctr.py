"""AES in counter mode, against NIST's own values and block by block."""

import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.crypto import ctr                                     # noqa: E402
from engine.crypto.aes import AES                                 # noqa: E402

PLAIN = bytes.fromhex(
    "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710")


class Counter(unittest.TestCase):
    def test_nist_sp_800_38a(self):
        """F.5.1, F.5.3 and F.5.5"""
        for key, want in (
                ("2b7e151628aed2a6abf7158809cf4f3c",
                 "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9ff"
                 "fdff5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0"
                 "f3009cee"),
                ("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
                 "1abc932417521ca24f2b0459fe7e6e0b090339ec0aa6faefd5ccc2c6f4ce"
                 "8e941e36b26bd1ebc670d1bd1d665620abf74f78a7f6d29809585a97daec"
                 "58c6b050"),
                ("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914"
                 "dff4",
                 "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990caca"
                 "f5c52b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08"
                 "457941a6")):
            got = ctr.crypt(bytes.fromhex(key),
                            bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafb"),
                            0xFCFDFEFF, PLAIN)
            self.assertEqual(got.hex(), want)

    def test_long_runs_are_as_block_by_block(self):
        rng = random.Random(4)
        for size, count in ((16, 65), (24, 200), (32, 4099)):
            key, nonce, data = (
                bytes(rng.getrandbits(8) for _ in range(n))
                for n in (size, 12, count * 16 - 5))
            cipher = AES(key)
            want = b"".join(cipher.encrypt_block(
                nonce + i.to_bytes(4, "big")) for i in range(2, count + 2))
            self.assertEqual(ctr.crypt(key, nonce, 2, data), bytes(
                a ^ b for a, b in zip(data, want)))

    def test_gcm_tag(self):
        """Test cases 2, 4 and 16 of the GCM specification."""
        self.assertEqual(ctr.gcm_tag(
            bytes(16), bytes(12),
            bytes.fromhex("0388dace60b6a392f328c2b971b2fe78")).hex(),
            "ab6e47d42cec13bdf53a67b21257bddf")
        plain = bytes.fromhex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
            "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
        aad = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
        nonce = bytes.fromhex("cafebabefacedbaddecaf888")
        key = bytes.fromhex("feffe9928665731c6d6a8f9467308308")
        for k, want in ((key, "5bc94fbc3221a5db94fae95ae7121a47"),
                        (key * 2, "76fc6ece0f4e1768cddf8853bb2d551b")):
            data = ctr.crypt(k, nonce, 2, plain)
            self.assertEqual(ctr.gcm_tag(k, nonce, data, aad).hex(), want)


if __name__ == "__main__":
    unittest.main()
