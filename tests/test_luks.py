"""Unit tests for LUKS volume handling (engine.luks): LUKS2 with Argon2
keyslots, LUKS2 with PBKDF2 keyslots, backup-header fallback, clean
refusals, and the LUKS1 regression path, fed images from
imagebuild_luks.  Argon2 correctness itself is pinned by the RFC 9106
section 5 test vectors."""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import imagebuild_luks as build                     # noqa: E402
from engine.crypto import argon2                    # noqa: E402
from engine.crypto.argon2 import derive             # noqa: E402
from engine.crypto.argon2 import OutOfMemory          # noqa: E402
from engine import luks as luks_mod                 # noqa: E402
from engine.crypto import aes                       # noqa: E402
from engine.luks import Luks                        # noqa: E402

PW = "correct horse"
BAD_PW = "wrong horse"


class MemSource:
    def __init__(self, data):
        self.data = data

    def read_at(self, offset, size):
        return self.data[offset:offset + size]


class RfcVectors(unittest.TestCase):
    """RFC 9106 section 5 tags (32 KiB, t=3, p=4, secret, ad)."""

    VECTORS = {
        "argon2d": "512b391b6f1162975371d30919734294"
                   "f868e3be3984f3c1a13a4db9fabe4acb",
        "argon2i": "c814d9d1dc7f37aa13f0d77f2494bda1"
                   "c8de6b016dd388d29952a4c4672b6ce8",
        "argon2id": "0d640df58d78766c08c037a34a8b53c9"
                    "d01ef0452d75b65eb52520e96b01e659",
    }

    def test_rfc_9106_section_5(self):
        for kind, want in self.VECTORS.items():
            with self.subTest(kind=kind):
                got = derive(b"\x01" * 32, b"\x02" * 16, t=3, m_kib=32,
                             p=4, out_len=32, kind=kind, version=0x13,
                             secret=b"\x03" * 8, associated=b"\x04" * 12)
                self.assertEqual(got.hex(), want)


class Luks2Argon2id(unittest.TestCase):
    def setUp(self):
        self.blob, self.mk = build.build_luks2(PW)

    def open(self, blob=None):
        return Luks(MemSource(self.blob if blob is None else blob),
                    len(self.blob if blob is None else blob))

    def test_unlock_roundtrip(self):
        vol = self.open()
        res = vol.unlock(PW)
        self.assertTrue(res["unlocked"])
        self.assertEqual(res["slot"], 0)
        self.assertTrue(res["verified"])
        self.assertEqual(vol.master_key, self.mk)
        self.assertEqual(vol.read(0, 23), b"STRATA-LUKS2-PLAINTEXT-")

    def test_sectors_of_4096_bytes(self):
        blob, _mk = build.build_luks2(PW, sector_size=4096)
        plain = (b"STRATA-LUKS2-PLAINTEXT-" * 1425)[:64 * 512]
        vol = self.open(blob)
        self.assertTrue(vol.unlock(PW)["unlocked"])
        self.assertEqual(vol.read(0, len(plain)), plain)
        self.assertEqual(vol.read(9000, 300), plain[9000:9300])

    def test_what_cannot_be_read_is_refused_up_front(self):
        for segment, word in (
                ({"encryption": "serpent-xts-plain64"}, "serpent"),
                ({"integrity": {"type": "hmac(sha256)"}}, "integrity")):
            with self.subTest(word):
                vol = self.open(build.build_luks2(PW, segment=segment)[0])
                got = vol.unlock(PW)
                self.assertFalse(got["unlocked"])
                self.assertIn(word, got["reason"])
                self.assertFalse(vol.restore_key(self.mk))
                self.assertFalse(vol.info()["recoverable"])

    def test_wrong_password_refused(self):
        vol = self.open()
        res = vol.unlock(BAD_PW)
        self.assertFalse(res["unlocked"])
        self.assertIsNone(vol.master_key)

    def test_bytes_password_matches_str(self):
        vol = self.open()
        res = vol.unlock(PW.encode("utf-8"))
        self.assertTrue(res["unlocked"])

    def test_slot_cache_hits(self):
        import engine.luks as luks_mod
        vol = self.open()
        calls = []
        real = argon2.derive

        def spy(password, salt, **kwargs):
            calls.append(1)
            return real(password, salt, **kwargs)

        try:
            luks_mod.argon2.derive = spy
            self.assertTrue(vol.unlock(PW)["unlocked"])
            self.assertEqual(len(calls), 1)
            self.assertTrue(vol.unlock(PW)["unlocked"])
            self.assertEqual(len(calls), 1)      # served from cache
            self.assertTrue(vol.unlock(BAD_PW)["unlocked"] is False)
            self.assertEqual(len(calls), 2)      # wrong pw derived once
        finally:
            luks_mod.argon2.derive = real

    def test_progress_is_per_slot_scaled(self):
        vol = self.open()
        frames = []
        self.assertTrue(vol.unlock(PW, progress=frames.append)["unlocked"])
        self.assertEqual(frames[0], 0.0)
        self.assertEqual(frames[-1], 1.0)
        self.assertTrue(all(a < b for a, b in zip(frames, frames[1:])))

    def test_out_of_memory_refused_cleanly(self):
        import engine.luks as luks_mod
        vol = self.open()
        real = argon2.derive

        def boom(password, salt, **kwargs):
            raise OutOfMemory("cannot allocate 2097152 KiB for Argon2")

        try:
            luks_mod.argon2.derive = boom
            res = vol.unlock(PW)
        finally:
            luks_mod.argon2.derive = real
        self.assertFalse(res["unlocked"])
        self.assertIn("cannot allocate", res["reason"])


class Luks2Pbkdf2(unittest.TestCase):
    def test_pbkdf2_slot_unlocks(self):
        blob, mk = build.build_luks2(PW, kdf="pbkdf2")
        vol = Luks(MemSource(blob), len(blob))
        res = vol.unlock(PW)
        self.assertTrue(res["unlocked"])
        self.assertEqual(vol.master_key, mk)
        self.assertEqual(vol.read(0, 23), b"STRATA-LUKS2-PLAINTEXT-")
        res = vol.unlock(BAD_PW)
        self.assertFalse(res["unlocked"])


class Luks1Regression(unittest.TestCase):
    def test_luks1_unlock_roundtrip(self):
        blob, mk = build.build_luks1(PW)
        vol = Luks(MemSource(blob), len(blob))
        self.assertEqual(vol.version, 1)
        res = vol.unlock(PW)
        self.assertTrue(res["unlocked"])
        self.assertEqual(vol.master_key, mk)
        self.assertEqual(vol.read(0, 23), b"STRATA-LUKS1-PLAINTEXT-")
        res = vol.unlock(BAD_PW)
        self.assertFalse(res["unlocked"])


class MalformedHeaders(unittest.TestCase):
    def setUp(self):
        self.blob, _ = build.build_luks2(PW)

    def test_truncated_primary_uses_backup(self):
        blob = bytearray(self.blob)
        blob[4096:4200] = b"\x00" * 104
        vol = Luks(MemSource(bytes(blob)), len(blob))
        self.assertTrue(vol.unlock(PW)["unlocked"])
        self.assertTrue(any("checksum is wrong" in f for f in vol.findings))

    def test_both_headers_corrupt_refused(self):
        blob = bytearray(self.blob)
        blob[4096:4256] = b"\x00" * 160          # primary JSON
        at = build.HDR_SIZE
        blob[at:at + 64] = b"\x00" * 64          # backup binary header
        blob[at + 4096:at + 4256] = b"\x00" * 160   # backup JSON
        vol = Luks(MemSource(bytes(blob)), len(blob))
        res = vol.unlock(PW)
        self.assertFalse(res["unlocked"])
        self.assertFalse(vol.info()["valid"])

    def test_the_copy_written_last_counts(self):
        blob = bytearray(self.blob)
        at = build.HDR_SIZE
        end = blob.index(b"\0", at + 4096)
        text = bytes(blob[at + 4096:end])
        head = bytearray(blob[:4096])
        head[168:176] = b"NEWER-ID"
        head[23] = 9                             # its sequence number
        blob[at:at * 2] = build.header_copy(head, text, at)
        vol = Luks(MemSource(bytes(blob)), len(blob))
        self.assertTrue(vol.uuid.startswith("NEWER-ID"))
        self.assertTrue(any("written last" in f for f in vol.findings))
        blob[at + 5000] ^= 1                     # no longer a right one
        vol = Luks(MemSource(bytes(blob)), len(blob))
        self.assertFalse(vol.uuid.startswith("NEWER-ID"))
        self.assertFalse(any("header" in f for f in vol.findings))

    def test_no_right_checksum_is_said(self):
        blob = bytearray(self.blob)
        for at in (0, build.HDR_SIZE):
            blob[at + 448] ^= 1
        vol = Luks(MemSource(bytes(blob)), len(blob))
        self.assertTrue(vol.unlock(PW)["unlocked"])
        self.assertTrue(any("right checksum" in f for f in vol.findings))

    def test_unknown_kdf_refused_with_finding(self):
        vol = Luks(MemSource(self.blob), len(self.blob))
        vol.slots[0].kdf_type = "yescrypt"
        res = vol.unlock(PW)
        self.assertFalse(res["unlocked"])
        self.assertTrue(any("yescrypt" in f for f in vol.findings))

    def test_key_material_outside_image_refused(self):
        vol = Luks(MemSource(self.blob), len(self.blob))
        vol.slots[0].area["offset"] = len(self.blob) * 2
        res = vol.unlock(PW)
        self.assertFalse(res["unlocked"])
        self.assertIn("outside the image", res["reason"])



class FuzzRegressions(unittest.TestCase):
    """Found by the LUKS fuzz targets (tests/fuzz.py)."""

    def test_luks1_header_cut_short_is_refused(self):
        # A header shorter than the key slot table raised struct.error.
        blob, _ = build.build_luks1(PW)
        for cut in (8, 300, 591):
            with self.subTest(cut=cut):
                vol = Luks(MemSource(blob[:cut]), cut)
                self.assertFalse(vol.valid)
                self.assertFalse(vol.unlock(PW)["unlocked"])
                self.assertTrue(vol.info()["findings"])

    def _with_json(self, edit):
        blob, _ = build.build_luks2(PW, kdf="pbkdf2")
        end = blob.index(b"\x00", 4096)
        meta = json.loads(blob[4096:end])
        edit(meta)
        text = json.dumps(meta).encode()
        self.assertLessEqual(len(text), 8192 - 4096 - 1)
        raw = bytearray(blob)
        for at in (0, build.HDR_SIZE):
            raw[at:at + build.HDR_SIZE] = build.header_copy(
                raw[:4096], text, at)
        return bytes(raw)

    def test_luks2_metadata_of_the_wrong_shape_is_refused(self):
        # JSON that parses but holds a number where LUKS2 has an object
        # raised AttributeError or TypeError out of the parser.
        edits = {
            "keyslot is a number": lambda m: m["keyslots"].update({"0": 5}),
            "keyslot id not a number":
                lambda m: m["keyslots"].update({"x": m["keyslots"]["0"]}),
            "segments is a list": lambda m: m.update({"segments": [1]}),
            "digest keyslots not a list":
                lambda m: [d.update({"keyslots": 7})
                           for d in m["digests"].values()],
            "sector size of 3":
                lambda m: [s.update({"sector_size": 3})
                           for s in m["segments"].values()],
        }
        for name, edit in edits.items():
            with self.subTest(name):
                raw = self._with_json(edit)
                vol = Luks(MemSource(raw), len(raw))
                self.assertFalse(vol.valid)
                self.assertFalse(vol.unlock(PW)["unlocked"])
                self.assertTrue(any("shape" in f for f in vol.findings))


if __name__ == "__main__":
    unittest.main()

class FromCryptsetup(unittest.TestCase):
    """Faults that cryptsetup-made volumes (Dissect's test data) showed."""

    def test_luks2_key_size_is_in_bytes(self):
        # cryptsetup writes "key_size": 64 for AES-XTS-256; Strata used to
        # take it as bits and asked AES for a 4-byte key.
        blob, _ = build.build_luks2(PW, kdf="pbkdf2")
        meta = json.loads(blob[4096:16384].split(b"\x00")[0])
        self.assertEqual(meta["keyslots"]["0"]["area"]["key_size"], 64)
        self.assertTrue(Luks(MemSource(blob), len(blob)).unlock(PW)["unlocked"])

    def test_a_passphrase_that_is_not_text(self):
        secret = b"\x00\x01\x02\x03KUSJESVANSRT\xff\xfe"
        blob, mk = build.build_luks2(secret, kdf="pbkdf2")
        vol = Luks(MemSource(blob), len(blob))
        self.assertTrue(vol.unlock(secret)["unlocked"])
        self.assertEqual(vol.master_key, mk)

    def test_ecb(self):
        key = bytes(range(32))
        plain = bytes(range(256)) * 4
        a = aes.AES(key)
        cipher = b"".join(a.encrypt_block(plain[i:i + 16])
                          for i in range(0, len(plain), 16))
        self.assertEqual(luks_mod._decrypt_region("aes", "ecb", key, cipher),
                         plain)
