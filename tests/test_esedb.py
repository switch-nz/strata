"""ESE databases (SRUM, and Windows Search before Windows 11).

The databases in esedb_vectors.py were made by Windows' own engine, and what
was written to them is known. On Windows, crosscheck_ese.py also makes larger
ones and compares every value with what that engine reads back.
"""
import base64
import datetime
import lzma
import os
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, ".."))

import crosscheck_ese as made                                     # noqa: E402
import esedb_vectors                                              # noqa: E402
from crosscheck_knownartefacts import Strata                      # noqa: E402
from engine import esedb                                          # noqa: E402

LONG = {4096: 9000, 16384: 20000}


def database(page_size):
    packed = getattr(esedb_vectors, "PAGES_%d" % page_size)
    return lzma.decompress(base64.b64decode(packed))


class MadeByWindows(unittest.TestCase):
    def check(self, page_size):
        db = esedb.open_db(database(page_size))
        info = db.info()
        self.assertEqual(info["findings"], [])
        self.assertTrue(info["clean"])
        self.assertEqual(info["page_size"], page_size)
        names = [t["name"] for t in info["tables"]]
        self.assertIn("Everything", names)
        table = db.table("Everything")
        cols = {c["name"]: c for c in table["columns"]}
        self.assertIn("later", cols)
        self.assertNotIn("single", cols)        # dropped
        self.assertEqual(len(cols), len(made.COLUMNS))
        got = db.rows(table)
        want = made.left(30, LONG[page_size])
        self.assertEqual(len(got["rows"]), len(want))
        self.assertEqual(got["skipped"], 0)
        for i, (w, g) in enumerate(zip(want, got["rows"])):
            for name, c in cols.items():
                v = w.get(name)
                if isinstance(v, list):
                    v = [esedb.decode_value(x, c["type"], c["codepage"])
                         for x in v]
                    v = v[0] if len(v) == 1 else v or None
                else:
                    v = esedb.decode_value(v, c["type"], c["codepage"])
                self.assertEqual(g.get(name), v, "row %d %s" % (i, name))
            self.assertFalse([k for k in g if "truncated" in k])
        self.assertEqual(db.rows(db.table("Nothing"))["rows"], [])

    def test_small_pages(self):
        self.check(4096)

    def test_large_pages(self):
        self.check(16384)

    def test_a_page_that_cannot_be_read_is_said(self):
        data = bytearray(database(4096))
        db = esedb.open_db(bytes(data))
        table = db.table("Everything")
        page = [p.number for p in db.leaves(table["root_page"])][1]
        whole = len(db.rows(table)["rows"])
        at = (page + 1) * 4096
        data[at:at + 4096] = bytes(4096)
        db = esedb.open_db(bytes(data))
        got = db.rows(db.table("Everything"))
        self.assertLess(len(got["rows"]), whole)
        self.assertIn("1 page of this table could not be read", got["note"])

    def test_the_screen_gets_the_tables_and_rows(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "a.edb"), "wb") as f:
                f.write(database(4096))
            s = Strata(d)
            try:
                entry = [e for e in s.call("GET", "dir", part=0)["entries"]
                         if e["name"] == "a.edb"][0]
                got = s.task("ese", entry=entry, table="Everything")
            finally:
                s.close()
        self.assertIn("Everything", [t["name"] for t in got["tables"]])
        self.assertEqual(got["table"]["read"],
                         len(made.left(30, LONG[4096])))

    @unittest.skipUnless(sys.platform == "win32", "needs Windows' engine")
    def test_against_windows(self):
        run = subprocess.run(
            [sys.executable, os.path.join(HERE, "crosscheck_ese.py")],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual(run.returncode, 0,
                         run.stdout.decode("utf-8", "replace"))


class Values(unittest.TestCase):
    def test_dates(self):
        def date(days):
            return esedb.decode_value(struct.pack("<d", days), 8)
        self.assertEqual(date(0), "1899-12-30T00:00:00Z")
        self.assertEqual(date(-1.25), "1899-12-29T06:00:00Z")
        # 2026-12-23 07:23, as SRUM writes it
        exact = (datetime.datetime(2026, 12, 23, 7, 23)
                 - datetime.datetime(1899, 12, 30)).total_seconds() / 86400
        self.assertEqual(date(exact), "2026-12-23T07:23:00Z")
        self.assertIsNone(date(float("nan")))

    def test_a_packing_not_known_is_said_not_shown(self):
        with self.assertRaisesRegex(esedb.EseError, "XPRESS10"):
            esedb.unpack_value(bytes([6 << 3, 4, 0, 1, 2, 3]))
        with self.assertRaises(esedb.EseError):
            esedb.unpack_value(bytes([7 << 3, 90, 0, 0x10, 65]))

    def test_seven_bit_text(self):
        # "abc" packed by hand: 21 bits, so 5 used in the last byte
        bits = 0x61 | 0x62 << 7 | 0x63 << 14
        raw = bytes([1 << 3 | 4]) + bits.to_bytes(3, "little")
        self.assertEqual(esedb.unpack_value(raw), b"abc")
        raw = bytes([2 << 3 | 4]) + bits.to_bytes(3, "little")
        self.assertEqual(esedb.unpack_value(raw), "abc".encode("utf-16-le"))


if __name__ == "__main__":
    unittest.main()
