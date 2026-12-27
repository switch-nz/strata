"""The chunk tables of E01 and Ex01 images (engine/chunktable.py)."""
import os
import random
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import chunktable                                   # noqa: E402


def raw(places):
    return struct.pack("<%dI" % len(places), *places)


def plain(c):
    return c and tuple(getattr(c, n) for n in c.__slots__)


class E01Tables(unittest.TestCase):

    def test_each_chunk_lasts_until_the_next_and_the_last_to_the_limit(self):
        c = chunktable.Chunks()
        t = c.table(3, 1000, chunktable.numbers(raw([0, 0x80000010, 0x30])),
                    1100, 99)
        self.assertEqual([plain(x) for x in c], [
            (3, 1000, 16, False), (3, 1016, 32, True), (3, 1048, 52, False)])
        self.assertEqual(t.without_length(), [])
        self.assertEqual(c.compressed(), 1)

    def test_a_chunk_without_a_length_gets_the_nominal_one(self):
        c = chunktable.Chunks()
        t = c.table(0, 0, chunktable.numbers(raw([50, 50, 40, 90])), 90, 77)
        self.assertEqual([x.length for x in c], [77, 77, 50, 77])
        self.assertEqual(t.without_length(), [0, 1, 3])
        c = chunktable.Chunks()
        c.table(0, 0, chunktable.numbers(raw([50])), None, 77)
        self.assertEqual(c[0].length, 77)

    def test_tables_and_a_gap_are_one_list(self):
        one, two, c = (chunktable.Chunks() for _ in range(3))
        one.table(0, 0, chunktable.numbers(raw([1, 2])), 9, 5)
        two.table(1, 0, chunktable.numbers(raw([3])), 9, 5)
        c.extend(one)
        c.missing(3)
        c.extend(two)
        self.assertEqual(len(c), 6)
        self.assertEqual([x and x.seg for x in c],
                         [0, 0, None, None, None, 1])
        self.assertEqual(c[-1].seg, 1)
        self.assertRaises(IndexError, lambda: c[6])
        self.assertFalse(chunktable.Chunks())


class Ex01Tables(unittest.TestCase):

    def test_overlapping_tables_against_one_entry_for_each_chunk(self):
        rng = random.Random(4)
        for _ in range(300):
            c, model = chunktable.Chunks2(), {}
            for table in range(rng.randrange(1, 9)):
                first, count = rng.randrange(40), rng.randrange(12)
                c.add(first, table, b"".join(
                    chunktable.ENTRY.pack(100 * table + i, i, 1)
                    for i in range(count)))
                model.update((first + i, (table, 100 * table + i, i, 1))
                             for i in range(count))
            for total in (99, rng.randrange(50)):
                c.cut(total)
                model = {k: v for k, v in model.items() if k < total}
                self.assertEqual(bool(c), bool(model))
                self.assertEqual(len(c), max(model, default=-1) + 1)
                self.assertEqual([plain(x) for x in c],
                                 [model.get(i) for i in range(len(c))])
                self.assertEqual(c.absent(), len(c) - len(model))

    def test_a_table_for_a_chunk_that_cannot_be(self):
        c = chunktable.Chunks2()
        c.add((1 << 64) - 1, 0, chunktable.ENTRY.pack(1, 2, 3))
        self.assertTrue(c)
        self.assertEqual(c.end, 1 << 64)
        c.cut(10)
        self.assertFalse(c)


if __name__ == "__main__":
    unittest.main()
