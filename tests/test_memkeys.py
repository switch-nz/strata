"""AES keys found in memory by their key schedules (engine/memkeys.py),
and tried against BitLocker and LUKS volumes through each volume's own
check."""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import imagebuild_bitlocker as bde_build  # noqa: E402
import imagebuild_luks as luks_build  # noqa: E402
from engine import bitlocker, luks, memkeys  # noqa: E402


class Mem:
    """Physical memory as one captured run."""

    def __init__(self, data):
        self.data = bytes(data)
        self.size = len(self.data)

    def runs_present(self):
        return [(0, self.size)]

    def read_at(self, offset, length):
        return self.data[offset:offset + length]

    def read(self, offset, length):
        return self.data[offset:offset + length]


def memory(*placed, size=3 << 20, swapped=()):
    """Random memory with key schedules at the given offsets."""
    data = bytearray(os.urandom(size))
    data[0x200000:0x210000] = bytes(0x10000)      # a zero stretch
    for at, key in placed:
        sched = memkeys._expanded(key)
        if at in swapped:
            sched = memkeys._words_swapped(sched)
        data[at:at + len(sched)] = sched
    return Mem(data)


class Find(unittest.TestCase):

    def test_keys_at_any_offset_and_order(self):
        k256, k128, kw = os.urandom(32), os.urandom(16), os.urandom(32)
        edge = os.urandom(32)
        at_edge = memkeys.CHUNK - 100               # across two chunks
        found = memkeys.find_keys(memory(
            (1000003, k256), (2000000, k128), (2500004, kw),
            (at_edge, edge), swapped=(2500004,)))
        got = {f["key"]: (f["bits"], f["offset"], f["byte_order"])
               for f in found}
        self.assertEqual(got, {
            k256: (256, 1000003, "bytes"), k128: (128, 2000000, "bytes"),
            kw: (256, 2500004, "words"), edge: (256, at_edge, "bytes")})

    def test_damaged_schedule_is_not_a_key(self):
        key = os.urandom(32)
        mem = memory((4096, key))
        data = bytearray(mem.data)
        data[4096 + 200] ^= 1                       # one bit in round 12
        self.assertEqual(memkeys.find_keys(Mem(data)), [])

    def test_fingerprint_does_not_hold_the_key(self):
        key = os.urandom(32)
        self.assertEqual(len(memkeys.fingerprint(key)), 16)
        self.assertNotIn(key.hex()[:16], memkeys.fingerprint(key))


class Unlock(unittest.TestCase):

    def test_bitlocker_xts_from_two_adjacent_keys(self):
        fvek = os.urandom(64)
        saved = bde_build.FVEK
        bde_build.FVEK = fvek
        try:
            image, _ = bde_build.build_bitlocker_volume()
        finally:
            bde_build.FVEK = saved
        n = bde_build.KEY_BYTES
        decoy = os.urandom(32)
        found = memkeys.find_keys(memory(
            (0x10000, decoy), (0x10400, fvek[:n]), (0x10800, fvek[n:])))
        vol = bitlocker.BitLocker(Mem(image), size=len(image))
        self.assertFalse(vol.unlocked)
        used = memkeys.try_keys(vol, "bitlocker", found)
        self.assertIsNotNone(used)
        self.assertEqual([u["offset"] for u in used], [0x10400, 0x10800])
        self.assertTrue(vol.unlocked)

    def test_bitlocker_diffuser(self):
        n = bde_build.DIFFUSER_KEY_BYTES
        k1, k2 = os.urandom(n), os.urandom(n)
        saved = bde_build.DIFFUSER_FVEK
        bde_build.DIFFUSER_FVEK = (k1.ljust(32, b"\0") + k2.ljust(32, b"\0"))
        try:
            image = bde_build.build_diffuser_volume()
        finally:
            bde_build.DIFFUSER_FVEK = saved
        found = memkeys.find_keys(memory((0x30000, k2), (0x30200, k1)))
        vol = bitlocker.BitLocker(Mem(image), size=len(image))
        self.assertIsNotNone(memkeys.try_keys(vol, "bitlocker", found))
        self.assertTrue(vol.unlocked)

    def test_luks1_xts(self):
        image, mk = luks_build.build_luks1("pw")
        half = len(mk) // 2
        found = memkeys.find_keys(memory((0x50000, mk[:half]),
                                         (0x50100, mk[half:])))
        vol = luks.Luks(Mem(image), size=len(image))
        self.assertIsNotNone(memkeys.try_keys(vol, "luks", found))
        self.assertEqual(vol.master_key, mk)

    def test_wrong_keys_leave_the_volume_locked(self):
        image, _ = luks_build.build_luks1("pw")
        found = memkeys.find_keys(memory((0x50000, os.urandom(16)),
                                         (0x50100, os.urandom(16))))
        vol = luks.Luks(Mem(image), size=len(image))
        self.assertIsNone(memkeys.try_keys(vol, "luks", found))
        self.assertIsNone(vol.master_key)


if __name__ == "__main__":
    unittest.main()
