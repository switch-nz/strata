"""Files compressed by Windows with Compact OS (engine.fs.wof), the LZX
decoder (engine.lzx) and NTFS hard links, on built volumes. That the decoders
agree with Windows on whole files is checked by tests/crosscheck_knownfs.py;
this pins the parts on their own. Standard library only."""

import os
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import imagebuild_ntfs as build                           # noqa: E402
from test_fs_fat import BytesImage                        # noqa: E402
from engine import lzx, treecache                         # noqa: E402
from engine.fs import ntfs, wof                           # noqa: E402
from engine.lzxpress import CorruptStream                 # noqa: E402


class Writer:
    """LZX's bit order: 16-bit little-endian words, filled from the top."""

    def __init__(self):
        self.bits = ""

    def put(self, value, width):
        self.bits += format(value, "0%db" % width) if width else ""
        return self

    def done(self):
        self.bits += "0" * (-len(self.bits) % 16)
        return b"".join(struct.pack("<H", int(self.bits[i:i + 16], 2))
                        for i in range(0, len(self.bits), 16))


def stored(data):
    w = Writer().put(3, 3).put(0, 1).put(len(data), 16)
    return w.done() + struct.pack("<3I", 1, 1, 1) + data + \
        b"\0" * (len(data) & 1)


class Lzx(unittest.TestCase):

    def test_stored_block(self):
        self.assertEqual(lzx.decompress(stored(b"some bytes"), 10),
                         b"some bytes")

    def test_call_translation_is_undone(self):
        code = b"\x90" * 4 + b"\xE8" + struct.pack("<i", 1004) + b"\x90" * 20
        got = lzx.decompress(stored(code), len(code))
        self.assertEqual(struct.unpack_from("<i", got, 5)[0], 1000)

    def test_verbatim_block_with_a_match(self):
        # "ab", then a match of 6 at the distance 2: main symbols a, b and
        # slot 4 come from a hand-made code.
        w = Writer().put(1, 3).put(0, 1).put(8, 16)
        # A match with offset slot 4 (base 4, one extra bit): 4 + 0 - 2 = 2,
        # and length header 4: 4 + 2 = 6.
        match = 256 + 4 * 8 + 4
        self.lengths(w, {ord("a"): 1, ord("b"): 2}, 0, 256)
        self.lengths(w, {match: 2}, 256, lzx.MAIN)
        self.lengths(w, {}, 0, lzx.LENGTHS)
        w.put(0b0, 1).put(0b10, 2).put(0b11, 2).put(0, 1)
        self.assertEqual(lzx.decompress(w.done(), 8), b"abababab")

    @staticmethod
    def lengths(w, wanted, first, last):
        """Code lengths written one by one: symbol (0 - length) % 17 under a
        code where all of 0 to 15 are 5 bits, and 16 with them."""
        for _ in range(17):
            w.put(5, 4)
        for _ in range(3):
            w.put(0, 4)
        for sym in range(first, last):
            w.put(-wanted.get(sym, 0) % 17, 5)

    def test_damage_is_an_error_not_a_hang(self):
        for data in (b"", b"\0" * 8, b"\xFF" * 40, stored(b"x" * 40)[:20]):
            with self.assertRaises(CorruptStream):
                lzx.decompress(data, 40)


class CompactOs(unittest.TestCase):

    def body(self, alg):
        return struct.pack("<IHHIIII", wof.TAG, 16, 0, 1, 2, 1, alg) + bytes(4)

    def test_reparse_point(self):
        self.assertEqual(wof.algorithm(self.body(1)), 1)
        self.assertIsNone(wof.algorithm(b"\x03\0\0\xA0" + bytes(30)))
        self.assertIsNone(wof.algorithm(b""))

    def file(self, content, notes):
        # A chunk that would be no smaller is kept as it is, as these are.
        parts = [content[i:i + 32768] for i in range(0, len(content), 32768)]
        ends, at = [], 0
        for p in parts[:-1]:
            at += len(p)
            ends.append(at)
        raw = struct.pack("<%dI" % len(ends), *ends) + b"".join(parts)
        return wof.WofFile(1, len(content), len(raw),
                           lambda o, n: raw[o:o + n], notes.append), raw

    def test_ranges_across_chunks(self):
        content = bytes(os.urandom(80000))
        f, _ = self.file(content, [])
        self.assertEqual(f.read(0, 80000), content)
        self.assertEqual(f.read(32000, 40000), content[32000:72000])
        self.assertEqual(f.read(79990, 100), content[79990:])
        self.assertEqual(f.read(80000, 1), b"")

    def test_a_damaged_chunk_costs_only_itself_and_is_noted(self):
        content, notes = b"A" * 32768 + b"B" * 32768, []
        f, raw = self.file(content, notes)
        f._read = lambda o, n: (struct.pack("<I", 1 << 30) + raw[4:])[o:o + n]
        got = f.read(0, len(content))
        self.assertEqual(len(got), len(content))
        self.assertTrue(notes)

    def test_an_unknown_method_is_refused(self):
        with self.assertRaises(ValueError):
            wof.WofFile(9, 10, 10, None)


class HardLinks(unittest.TestCase):

    def volume(self):
        fs = ntfs.NtfsFS(BytesImage(build.build_ntfs()))
        names = [("first.txt", 5, 1), ("FIRST~1.TXT", 5, 2),
                 ("second.txt", 1, 1), ("third.txt", 5, 1)]
        attrs = [build.resident_attr(0x10, build.std_info())] + [
            build.resident_attr(0x30, build.file_name_body(
                n, p, namespace=ns)) for n, p, ns in names] + [
            build.resident_attr(0x80, b"the same content")]
        self.data = build.mft_record(0, attrs)
        folder = build.mft_record(1, [build.resident_attr(
            0x30, build.file_name_body("Folder", 5, is_dir=True))],
            is_dir=True)
        fs.source = BytesImage(self.data + folder + bytes(build.RECORD * 2))
        fs._mft_runs = [(0, 4)]
        fs.record_count = 4
        return fs

    def paths(self, fs):
        return [sorted(e["path"] for e in fs.listdir(n, "/%d" % n))
                for n in (5, 1)]

    def test_listed_under_each_name_and_not_the_short_one(self):
        fs = self.volume()
        self.assertEqual(self.paths(fs),
                         [["/5/Folder", "/5/first.txt", "/5/third.txt"],
                          ["/1/second.txt"]])
        for e in fs.listdir(5) + fs.listdir(1):
            self.assertEqual(e["mft"], int(e["is_dir"]))
        self.assertEqual(fs.record(0).links()[0], (5, "first.txt"))
        self.assertEqual(fs.stat(fs.listdir(1)[0])["hard_links"],
                         ["first.txt", "second.txt", "third.txt"])

    def test_kept_by_the_tree_cache(self):
        fs = self.volume()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "tree.sqlite")
            self.assertTrue(treecache.save(path, fs.build_tree(), "stamp"))
            again = self.volume()
            again._tree = treecache.load(path, "stamp")
        self.assertEqual(self.paths(again), self.paths(fs))


if __name__ == "__main__":
    unittest.main()
