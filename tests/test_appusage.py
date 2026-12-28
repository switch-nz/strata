"""App usage: Biome's two file layouts and KnowledgeC, on small examples.
Real ones are compared with other tools, and with what was done on the Mac, by
tests/crosscheck_macrecords.py."""
import os
import shutil
import sqlite3
import struct
import sys
import tempfile
import unittest
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, ".."))

from crosscheck_knownartefacts import Strata                      # noqa: E402
from engine import appusage, segb                                 # noqa: E402

T = 727000000.0     # 2024-01-15 08:26:40


def varint(n):
    out = b""
    while n > 0x7F:
        out += bytes([n & 0x7F | 0x80])
        n >>= 7
    return out + bytes([n])


def message(*fields):
    out = b""
    for number, value in fields:
        if isinstance(value, float):
            out += varint(number << 3 | 1) + struct.pack("<d", value)
        elif isinstance(value, int):
            out += varint(number << 3) + varint(value)
        else:
            value = value if isinstance(value, bytes) else value.encode()
            out += varint(number << 3 | 2) + varint(len(value)) + value
    return out


def focus(app, starts, at):
    return at, message((3, int(starts)), (4, at), (6, app), (9, "1.0"))


def first(records, wiped=()):
    out = b""
    for i, (at, blob) in enumerate(records):
        crc = zlib.crc32(blob)
        state = 1
        if i in wiped:
            blob, state = bytes(len(blob)), 3
        out += struct.pack("<iiddIi", len(blob), state, at, 0, crc, 0) + blob
        out += bytes(-len(out) % 8)
    return struct.pack("<I", 56 + len(out)) + bytes(48) + b"SEGB" + out \
        + bytes(256)


def second(records, wiped=()):
    out, listed = b"", []
    for i, (at, blob) in enumerate(records):
        crc = zlib.crc32(blob)
        if i in wiped:
            blob = bytes(len(blob))
        out += struct.pack("<II", crc, 0) + blob
        listed.append(struct.pack("<iid", len(out), 3 if i in wiped else 1,
                                  at))
        out += bytes(-len(out) % 4)
    return struct.pack("<4sid16s", b"SEGB", len(records), T, b"") + out \
        + bytes(512) + b"".join(reversed(listed))


STAY = [focus("a", True, T), focus("a", False, T + 5),
        focus("b", True, T + 5), focus("c", True, T + 9),
        focus("c", False, T + 11.5), focus("d", False, T + 12)]


def knowledge(path):
    """A small KnowledgeC, with a row of each kind that is read."""
    con = sqlite3.connect(path)
    con.executescript("""
    CREATE TABLE ZOBJECT (Z_PK INTEGER PRIMARY KEY, ZSOURCE INTEGER,
      ZSTRUCTUREDMETADATA INTEGER, ZSTARTDATE TIMESTAMP,
      ZENDDATE TIMESTAMP, ZSTREAMNAME VARCHAR, ZVALUESTRING VARCHAR);
    CREATE TABLE ZSOURCE (Z_PK INTEGER PRIMARY KEY, ZDEVICEID VARCHAR);
    CREATE TABLE ZSTRUCTUREDMETADATA (Z_PK INTEGER PRIMARY KEY,
      Z_DKDIGITALHEALTHMETADATAKEY__WEBDOMAIN VARCHAR,
      Z_DKDIGITALHEALTHMETADATAKEY__WEBPAGEURL VARCHAR,
      Z_DKAPPINSTALLMETADATAKEY__ISINSTALL INTEGER);
    INSERT INTO ZSOURCE VALUES (1, 'DEV');
    INSERT INTO ZSTRUCTUREDMETADATA VALUES
      (1, 'x.nz', 'https://x.nz/', NULL), (2, NULL, NULL, 1),
      (3, NULL, NULL, 0);
    INSERT INTO ZOBJECT (ZSOURCE, ZSTRUCTUREDMETADATA, ZSTARTDATE,
      ZENDDATE, ZSTREAMNAME, ZVALUESTRING) VALUES
      (NULL, NULL, 727000000, 727000005, '/app/usage', 'a'),
      (1, 1, 727000100, 63113904000, '/app/webUsage', 'w'),
      (NULL, 2, 727000200, 727000200, '/app/install', 'n'),
      (NULL, 3, 727000300, 727000300, '/app/install', 'n'),
      (NULL, NULL, 727000300, 727000300, '/device/isLocked', NULL);
    """)
    con.commit()
    con.close()


class Biome(unittest.TestCase):

    def test_both_layouts(self):
        for make in (first, second):
            got = appusage.stream(appusage.IN_FRONT, [make(STAY)])
            self.assertEqual((got["wiped"], got["damaged"]), (0, 0))
            self.assertEqual(
                [(r["app"], r["start"], r["end"]) for r in got["rows"]],
                [("a", T, T + 5), ("b", T + 5, None), ("c", T + 9, T + 11.5),
                 ("d", None, T + 12)])

    def test_wiped_and_damaged(self):
        for make in (first, second):
            got = appusage.stream(appusage.IN_FRONT, [make(STAY, (0, 1))])
            self.assertEqual((len(got["rows"]), got["wiped"],
                              got["damaged"]), (3, 2, 0))
            raw = bytearray(make(STAY))
            at = raw.index(b"\x32\x01c") + 2
            raw[at:at + 1] = b"X"
            got = appusage.stream(appusage.IN_FRONT, [bytes(raw)])
            self.assertEqual(got["damaged"], 1)
            self.assertNotIn("X", [r["app"] for r in got["rows"]])
            for cut in (40, 90, len(raw) - 300):
                segb.records(bytes(raw[:cut]))
        self.assertFalse(appusage.stream(appusage.IN_FRONT,
                                         [b"no"])["known"])

    def test_not_a_protocol_buffer(self):
        for raw in (b"\xff" * 12, b"\x0a\x05ab", b"\x0b", b"\x09\0\0", b"\0"):
            self.assertIsNone(segb.fields(raw))
        self.assertEqual(segb.fields(b""), {})

    def test_web_pages(self):
        page = lambda key, state, at: (at, message(
            (1, key), (2, at), (3, state), (4, "https://x.nz/" + key),
            (5, "x.nz"), (6, "com.apple.Safari")))
        got = appusage.stream(appusage.WEB, [second([
            page("k", 3, T), page("k", 2, T + 2), page("k", 1, T + 4),
            page("m", 1, T + 9)])])["rows"]
        self.assertEqual([(r["url"], r["site"], r["start"], r["end"])
                          for r in got],
                         [("https://x.nz/k", "x.nz", T, T + 4),
                          ("https://x.nz/m", "x.nz", None, T + 9)])

    def test_which_files(self):
        of = appusage.stream_of
        base = "/Users/a/Library/Biome/streams/restricted/App.InFocus"
        self.assertEqual(of(base + "/local/727"),
                         (base + "/local", "App.InFocus", None))
        self.assertEqual(of(base + "/remote/DEV/727")[2], "DEV")
        for path in ("/lock", "/local/._7", "/local/tombstone/727"):
            self.assertIsNone(of(base + path))


class Usage(unittest.TestCase):

    def test_one_stay_in_several_records(self):
        rows = [appusage._row("used", "a", T, T + 5, "K"),
                appusage._row("used", "a", T + 60, T + 65, "K"),
                appusage._row("front", "a", T + .7, T + 5.9,
                              "Biome App.InFocus"),
                appusage._row("front", "a", T, T + 5, "Biome App.InFocus",
                              device="phone"),
                appusage._row("used", "b", T, T + 5, "K"),
                appusage._row("used", "a", T, T + 9, "Q")]
        got = appusage.together(rows)
        self.assertEqual(sorted((r["app"], r["device"] or "", r["seconds"],
                                 "+".join(r["records"])) for r in got),
                         [("a", "", 5.0, "K"),
                          ("a", "", 5.2, "Biome App.InFocus+K"),
                          ("a", "", 9.0, "Q"),
                          ("a", "phone", 5.0, "Biome App.InFocus"),
                          ("b", "", 5.0, "K")])

    def test_on_a_volume(self):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, True)
        lib = os.path.join(root, "Users", "a", "Library")
        know = os.path.join(lib, "Application Support", "Knowledge")
        there = os.path.join(lib, "Biome", "streams", "restricted")
        os.makedirs(know)
        for name in ("App.InFocus", "Device.Lock"):
            os.makedirs(os.path.join(there, name, "local"))
            with open(os.path.join(there, name, "local", "7"), "wb") as f:
                f.write(second(STAY, (2,)))
        knowledge(os.path.join(know, "knowledgeC.db"))
        s = Strata(root)
        try:
            got = s.task("appusage")
        finally:
            s.close()
        self.assertEqual(
            [(r["kind"], r["app"], r["start"] and r["start"][14:19],
              r["seconds"], len(r["records"])) for r in got["items"]],
            [("remove", "n", "31:40", None, 1),
             ("install", "n", "30:00", None, 1),
             ("web", "w", "28:20", None, 1),
             ("front", "d", None, None, 1),
             ("front", "c", "26:49", 2.5, 1),
             ("front", "a", "26:40", 5.0, 2)])
        self.assertEqual(got["items"][2]["device"], "DEV")
        self.assertEqual(got["other"], [
            {"name": "Biome Device.Lock", "rows": 0},
            {"name": "KnowledgeC /device/isLocked", "rows": 1}])
        self.assertEqual(len(got["findings"]), 1)
        self.assertIn("1 record(s) were deleted", got["findings"][0])


if __name__ == "__main__":
    unittest.main()
