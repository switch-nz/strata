"""LevelDB tables and logs, as Chromium keeps Local Storage in them."""

import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import leveldb                                    # noqa: E402

SITE = b"_https://a.example\0"


def _varint(n):
    out = bytearray()
    while n > 0x7F:
        out.append(n & 0x7F | 0x80)
        n >>= 7
    return bytes(out + bytes([n]))


def _block(entries):
    out = b"".join(_varint(0) + _varint(len(k)) + _varint(len(v)) + k + v
                   for k, v in entries)
    return out + struct.pack("<II", 0, 1)


def table(changes):
    """A table file of (key, value or None, sequence)."""
    data = _block([(k + struct.pack("<Q", s << 8 | (v is not None)), v or b"")
                   for k, v, s in changes])
    index = _block([(b"z", _varint(0) + _varint(len(data)))])
    foot = _varint(0) * 2 + _varint(len(data) + 5) + _varint(len(index))
    return data + bytes(5) + index + bytes(5) + foot.ljust(40, b"\0") \
        + struct.pack("<Q", leveldb.SST_MAGIC)


def log(sequence, changes):
    batch = struct.pack("<QI", sequence, len(changes))
    for k, v in changes:
        batch += bytes([v is not None]) + _varint(len(k)) + k
        if v is not None:
            batch += _varint(len(v)) + v
    return struct.pack("<IHB", 0, len(batch), leveldb.LOG_FULL) + batch


def rows(got):
    return leveldb.local_storage(got["entries"], got["sequences"])


class Table(unittest.TestCase):
    def test_a_name_ends_where_it_ends(self):
        r, = rows(leveldb.read_sst(table([(SITE + b"\1name", b"\1v", 7)])))
        self.assertEqual((r["origin"], r["key"], r["value"], r["sequence"]),
                         ("https://a.example", "name", "v", 7))
        self.assertNotIn("partition", r)

    def test_a_deleted_name_is_not_an_empty_value(self):
        a, b = rows(leveldb.read_sst(table([
            (SITE + b"\1gone", None, 9), (SITE + b"\1empty", b"", 3)])))
        self.assertEqual((a["deleted"], a["value"]), (True, None))
        self.assertEqual((b["deleted"], b["value"]), (False, ""))


class Text(unittest.TestCase):
    def test_a_name_in_utf_16(self):
        key = SITE + b"\0" + "\u540d".encode("utf-16-le")
        r, = rows(leveldb.read_log(log(1, [(key, b"\1x")])))
        self.assertEqual(r["key"], "\u540d")

    def test_one_byte_text_is_latin_1(self):
        r, = rows(leveldb.read_log(log(1, [(SITE + b"\1caf\xe9",
                                            b"\1\xe9t\xe9")])))
        self.assertEqual((r["key"], r["value"]), ("caf\u00e9", "\u00e9t\u00e9"))


class Older(unittest.TestCase):
    def test_the_newest_of_all_files(self):
        key = SITE + b"\1k"
        both = rows(leveldb.read_sst(table([(key, b"\1old", 4)]))) \
            + rows(leveldb.read_log(log(10, [(SITE + b"\1other", b"\1o"),
                                             (key, b"\1new")])))
        leveldb.mark_older(both)
        self.assertEqual([(r["value"], r["sequence"], r["older"])
                          for r in both],
                         [("old", 4, True), ("o", 10, False),
                          ("new", 11, False)])


if __name__ == "__main__":
    unittest.main()
