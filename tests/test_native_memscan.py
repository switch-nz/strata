"""The native AES key-schedule candidate scan (native/src/memscan.rs) vs
engine.memkeys._candidates_py, on memory-like buffers with schedules,
partial schedules, zero runs and repeated patterns placed in them.

Skips when the sidecar is absent (CI's pure-Python job); the sidecar job
runs it against the built library. Standard library only."""

import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import memkeys, native                        # noqa: E402

NATIVE = native.available()


def _schedule(rng, size, words):
    key = bytes(rng.getrandbits(8) for _ in range(size))
    sched = memkeys._expanded(key)
    return memkeys._words_swapped(sched) if words else sched


def _buffer(rng, n):
    kind = rng.random()
    if kind < 0.4:
        buf = bytearray(rng.getrandbits(8) for _ in range(n))
    elif kind < 0.7:
        buf = bytearray(n)
        for _ in range(rng.randint(0, 20)):
            at = rng.randrange(max(1, n))
            buf[at:at + 64] = bytes(rng.getrandbits(8) for _ in range(64))
    else:
        unit = bytes(rng.getrandbits(8) for _ in range(rng.choice((1, 4, 16,
                                                                    32))))
        buf = bytearray((unit * (n // len(unit) + 1))[:n])
    for _ in range(rng.randint(0, 6)):
        s = _schedule(rng, rng.choice((16, 32)), rng.random() < 0.3)
        if rng.random() < 0.3:
            s = s[:rng.randint(100, len(s))]           # cut short
        at = rng.randrange(max(1, n - 50))
        buf[at:at + len(s)] = s
        if rng.random() < 0.2:                        # two back to back
            s2 = _schedule(rng, 16, False)
            buf[at + len(s):at + len(s) + len(s2)] = s2
    return bytes(buf[:n])


@unittest.skipUnless(NATIVE, "native sidecar not available")
class Candidates(unittest.TestCase):

    def test_matches_the_pure_scan(self):
        rng = random.Random(0xAE5)
        for n in (0, 1, 159, 160, 161, 176, 240, 300, 4096, 65536):
            for _ in range(15 if n < 70000 else 3):
                buf = _buffer(rng, n)
                self.assertEqual(native.aes_schedule_candidates(buf),
                                 memkeys._candidates_py(buf), n)

    def test_schedules_are_found_and_keys_recovered(self):
        rng = random.Random(0xAE6)
        buf = bytearray(rng.getrandbits(8) for _ in range(1 << 16))
        keys = []
        for at, size in ((1000, 16), (5000, 32), (60000, 32)):
            key = bytes(rng.getrandbits(8) for _ in range(size))
            buf[at:at + memkeys.SCHEDULE[size]] = memkeys._expanded(key)
            keys.append((at, key))
        got = native.aes_schedule_candidates(bytes(buf))
        self.assertEqual(got, memkeys._candidates_py(bytes(buf)))
        for at, key in keys:
            self.assertIn(at, got)
            self.assertEqual(memkeys.check_schedule(bytes(buf[at:]),
                                                    len(key)), key)

    def test_find_keys_is_unchanged(self):
        rng = random.Random(0xAE7)
        mem = bytearray(_buffer(rng, 3 << 20))
        key = bytes(range(32))
        mem[(1 << 20) - 100:(1 << 20) + 140] = memkeys._expanded(key)

        class Phys(object):
            size = len(mem)

            def read_at(self, off, n):
                return bytes(mem[off:off + n])
        native_found = memkeys.find_keys(Phys())
        saved = memkeys._candidates
        memkeys._candidates = memkeys._candidates_py
        try:
            pure_found = memkeys.find_keys(Phys())
        finally:
            memkeys._candidates = saved
        self.assertEqual(native_found, pure_found)
        self.assertIn(key, [k["key"] for k in native_found])


if __name__ == "__main__":
    unittest.main()
