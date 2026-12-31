import os
import struct
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import imagebuild_iso as isob  # noqa: E402
import imagebuild_udf as b  # noqa: E402
from engine import volume  # noqa: E402
from engine.fs import ntfs, udf  # noqa: E402
from engine.fs.streams import NoSuchStream  # noqa: E402
from test_fs_iso9660 import Img  # noqa: E402

S, START = b.S, b.START


def tree(fs, node=None, path="/"):
    out = {}
    for e in fs.listdir(fs.root_node if node is None else node, path):
        out[e["path"]] = e
        if e["is_dir"]:
            out.update(tree(fs, e["inode"], e["path"]))
    return out


def folder(at, idents, **kw):
    data = b.ident("", at, flags=10) + b"".join(idents)
    return b.entry(at, 4, len(data), data, **kw)


class Reading(unittest.TestCase):

    def simple(self, **kw):
        return b.volume({
            0: b.file_set(0, 1),
            1: folder(1, [b.ident("a.txt", 2), b.ident("\u6587.txt", 3),
                          b.ident("gone.doc", 4, flags=4),
                          b.ident("lost.doc", 9, flags=4),
                          b.ident("old", 5)]),
            2: b.entry(2, 5, 5, b"hello"),
            3: b.entry(3, 5, 2 * S + 100, b.short_ad(S, 10) +
                       b.short_ad(S, 0, 2) + b.short_ad(100, 12), form=0),
            4: b.entry(4, 5, 7, b.long_ad(7, 14), form=1),
            5: b.entry(5, 5, 3 * S, b.short_ad(S, 20) + b.short_ad(S, 21, 3),
                       form=0, extended=False),
            10: b"1" * S, 12: b"3" * 100, 14: b"deleted", 20: b"x" * S,
            21: b.tagged(258, 21, struct.pack("<II", 0, 8) +
                         b.short_ad(2 * S, 30)),
            30: b"y" * (2 * S)}, **kw)

    def test_a_volume(self):
        img = Img(self.simple())
        part, = volume.scan(img)["partitions"]
        self.assertEqual((part["detected"], part["label"]),
                         ("UDF", "Test volume"))
        self.assertNotIn("note", part)
        fs = ntfs.open_fs(img)
        got = tree(fs)
        self.assertEqual(sorted(got), ["/a.txt", "/gone.doc", "/lost.doc",
                                       "/old", "/\u6587.txt"])
        a = got["/a.txt"]
        self.assertEqual(fs.read_file(a), b"hello")
        self.assertEqual(a["modified"], "2026-12-25T00:00:05Z")
        self.assertEqual(a["mode"], "-r--r--r--")
        run, = fs.stat(a)["runs"]
        self.assertEqual(img.read_at(run["offset"], 5), b"hello")
        big = got["/\u6587.txt"]
        self.assertEqual(fs.read_file(big), b"1" * S + bytes(S) + b"3" * 100)
        self.assertEqual(fs.read_range({"inode": big["inode"]}, S - 1, 2),
                         b"1\0")
        self.assertEqual(fs.read_file(got["/old"]), b"x" * S + b"y" * 2 * S)
        self.assertEqual(fs.slack(big),
                         {"offset": (START + 12) * S + 100, "length": S - 100})
        gone = got["/gone.doc"]
        self.assertTrue(gone["deleted"])
        self.assertEqual(fs.read_file(gone), b"deleted")
        self.assertTrue(got["/lost.doc"]["deleted"])
        self.assertEqual(fs.read_file(got["/lost.doc"]), b"")
        self.assertIn("Only the name", fs.stat(got["/lost.doc"])["note"])
        used = fs.allocated_extents()
        self.assertIn(((START + 10) * S, (START + 11) * S), used)
        self.assertNotIn(((START + 14) * S, (START + 15) * S), used)

    def test_the_reserve_descriptors(self):
        fs = udf.Udf(Img(self.simple(reserve_only=True)))
        self.assertIn("reserve", fs.findings[0])
        self.assertIn("/a.txt", tree(fs))

    def test_a_damaged_folder(self):
        data = bytearray(self.simple())
        fs = udf.Udf(Img(bytes(data)))
        at = (START + 1) * S + fs._icb(1)["at"] + 40
        data[at + 4] ^= 0xFF
        fs = udf.Udf(Img(bytes(data)))
        got = tree(fs)
        self.assertNotIn("/a.txt", got)
        self.assertIn("/old", got)
        self.assertIn("damaged", fs.findings[0])

    def test_a_folder_whose_size_is_far_too_large(self):
        # The empty bytes after its names are passed over in one go.
        fs = udf.Udf(Img(self.simple()))
        data = b.ident("a.txt", 2) + bytes(8 << 20) + b"\1\1\1\1" * 3 + \
            b.ident("b.txt", 3) + bytes(8 << 20)
        looked = []

        class Counted(bytes):
            def __getitem__(self, at):
                looked.append(at)
                return bytes.__getitem__(self, at)
        with mock.patch.object(fs, "_content", return_value=Counted(data)):
            got = [udf.text(name) for _flags, name, _node in
                   fs._identifiers({"size": len(data)})]
        self.assertEqual(got, ["a.txt", "b.txt"])
        self.assertLess(len(looked), 50)
        self.assertIn("damaged", fs.findings[0])

    def test_a_folder_inside_itself(self):
        fs = udf.Udf(Img(b.volume({
            0: b.file_set(0, 1), 1: folder(1, [b.ident("in", 2, flags=2)]),
            2: folder(2, [b.ident("up", 1, flags=2)])})))
        fs.allocated_extents()

    def test_files_whose_names_lead_nowhere(self):
        # As Windows deletes: the name stays, without its way to the entry.
        gone = b.ident("gone.txt", 0, flags=4)
        blocks = {0: b.file_set(0, 1),
                  1: folder(1, [b.ident("a.txt", 2), gone]),
                  2: b.entry(2, 5, 5, b"hello"),
                  60: b.entry(60, 5, 7, b.short_ad(7, 90), form=0),
                  61: folder(61, [b.ident("in.txt", 62)]),
                  62: b.entry(62, 5, 2, b"in"),
                  # Not where it says it is, so not an entry.
                  63: b.entry(64, 5, 2, b"no"),
                  120: b.entry(120, 5, 3, b"far"),
                  90: b"deleted", 300: b.entry(300, 5, 3, b"not")}
        fs = udf.Udf(Img(b.volume(blocks)))
        got = tree(fs)
        top = "/$Deleted, name not known"
        self.assertEqual(sorted(got), [
            top, top + "/file entry 120", top + "/file entry 60",
            top + "/file entry 61", top + "/file entry 61/in.txt",
            "/a.txt", "/gone.txt"])
        e = got[top + "/file entry 60"]
        self.assertEqual((e["deleted"], fs.read_file(e)), (True, b"deleted"))
        self.assertTrue(got[top + "/file entry 61/in.txt"]["deleted"])
        self.assertIn("can no longer be told",
                      fs.stat(got["/gone.txt"])["note"])
        self.assertIn("not on the volume", fs.stat(got[top])["note"])
        self.assertEqual(fs.entry_by_node(udf.LOST)["name"], top[1:])
        # Its blocks can still be searched as space no file has.
        self.assertFalse([1 for a, z in fs.allocated_extents()
                          if a <= (START + 90) * S < z])

    def test_named_streams(self):
        names = b.ident("", 2, flags=10) + b.ident("known", 6) + \
            b.ident("was", 7, flags=4)
        img = Img(b.volume({
            0: b.file_set(0, 1), 1: folder(1, [b.ident("a.txt", 2)]),
            2: b.entry(2, 5, 5, b"hello", streams=b.long_ad(S, 5)),
            5: b.entry(5, 13, len(names), names),
            6: b.entry(6, 5, 6, b.short_ad(6, 90), form=0), 90: b"hidden"}))
        fs = udf.Udf(img)
        a = tree(fs)["/a.txt"]
        self.assertEqual(a["streams"], [{"name": "known", "size": 6}])
        self.assertEqual([(s["name"], s["size"], s["default"])
                          for s in fs.stat(a)["streams"]],
                         [("", 5, True), ("known", 6, False)])
        self.assertEqual(fs.read_file(a), b"hello")
        self.assertEqual(fs.read_file(a, None, "known"), b"hidden")
        self.assertEqual(fs.read_range(a, 2, 3, "known"), b"dde")
        self.assertRaises(NoSuchStream, fs.read_file, a, None, "was")
        self.assertEqual(sorted(tree(fs)), ["/a.txt"])
        self.assertTrue([1 for x, z in fs.allocated_extents()
                         if x <= (START + 90) * S < z])

    def test_written_once(self):
        # Entries of strategy 4096: each change makes a new one.
        fs = udf.Udf(Img(b.volume({
            0: b.file_set(0, 1), 1: folder(1, [b.ident("a", 2)]),
            2: b.entry(2, 5, 3, b"old", strategy=4096),
            3: b.tagged(259, 3, bytes(20) + b.long_ad(S, 8)),
            8: b.entry(8, 5, 3, b"new", strategy=4096)})))
        a = tree(fs)["/a"]
        self.assertEqual(fs.read_file(a), b"new")
        self.assertEqual(fs.stat(a)["record_offset"], (START + 8) * S)


class Mapped(unittest.TestCase):

    def test_metadata_partition(self):
        # As Blu-ray and Windows Vista onwards write: folders and entries are
        # in a file of their own, here in two pieces; data is outside it.
        meta = struct.pack("<BB2x", 2, 64) + b.regid(
            b"*UDF Metadata Partition") + struct.pack(
            "<HHIIIIH", 1, 0, 50, 51, 0xFFFFFFFF, 32, 32) + bytes(6)
        inner = {0: b.file_set(0, 1, 1),
                 1: folder(1, [b.ident("a.bin", 40, 1)]),
                 40: b.entry(40, 5, 6, b.long_ad(6, 90, 0), form=1)}
        blocks = {50: b.entry(50, 250, 64 * S, b.short_ad(32 * S, 100) +
                              b.short_ad(32 * S, 200), form=0),
                  90: b"inside"}
        for n, d in inner.items():
            blocks[100 + n if n < 32 else 200 + n - 32] = d
        img = Img(b.volume(blocks, [struct.pack("<BBHH", 1, 6, 1, 0), meta],
                           file_set=(0, 1)))
        fs = udf.Udf(img)
        a = tree(fs)["/a.bin"]
        self.assertEqual(fs.read_file(a), b"inside")
        self.assertEqual(fs.stat(a)["record_offset"], (START + 208) * S)
        self.assertEqual(fs.findings, [])

    def test_replaced_packets(self):
        spare = START + 390
        m = struct.pack("<BB2x", 2, 64) + b.regid(
            b"*UDF Sparable Partition") + struct.pack(
            "<HHHBBII", 1, 0, 32, 1, 0, S, 280) + bytes(12)
        table = b.tagged(0, 280, b.regid(b"*UDF Sparing Table") + struct.pack("<HHI", 1, 0, 1) +
            struct.pack("<II", 32, spare))
        fs = udf.Udf(Img(b.volume({
            0: b.file_set(0, 1), 1: folder(1, [b.ident("a", 2)]),
            2: b.entry(2, 5, 2 * S, b.short_ad(2 * S, 31), form=0),
            31: b"1" * S, 32: b"bad" * 10, 390: b"2" * S}, [m],
            extra={280: table})))
        a = tree(fs)["/a"]
        self.assertEqual(fs.read_file(a), b"1" * S + b"2" * S)
        self.assertEqual([r["offset"] for r in fs.runs(a)],
                         [(START + 31) * S, spare * S])

    def test_a_virtual_table(self):
        m = struct.pack("<BB2x", 2, 64) + b.regid(
            b"*UDF Virtual Partition") + struct.pack("<HH", 1, 0) + bytes(24)
        table = struct.pack("<H", 24) + bytes(22) + struct.pack(
            "<4I", 60, 61, 62, 0xFFFFFFFF)
        fs = udf.Udf(Img(b.volume({
            60: b.file_set(0, 1, 1), 61: folder(1, [b.ident("a", 2, 1)]),
            62: b.entry(2, 5, 4, b.long_ad(4, 70, 0), form=1),
            70: b"data",
            399: b.entry(399, 248, len(table), table)},
            [struct.pack("<BBHH", 1, 6, 1, 0), m], file_set=(0, 1))))
        self.assertEqual(fs.read_file(tree(fs)["/a"]), b"data")


SAME, DOC1, DOC2, DOC3 = b"never changed", b"first", b"second one", b"third"
BIG = bytes(range(256)) * 20
FIRST = {"same.txt": SAME, "doc.txt": DOC1, "Pictures": {
    "one.jpg": BIG, "Old": {"x": b"deep"}}, "gone.txt": b"only at first"}
SECOND = {"same.txt": SAME, "doc.txt": DOC2, "Pictures": {
    "one.jpg": BIG, "two.jpg": b"two"}, "Empty": {}}
THIRD = {"same.txt": SAME, "doc.txt": DOC3, "Pictures": {"one.jpg": BIG}}


class WrittenOnce(unittest.TestCase):
    """Earlier states of a disc whose tables are all still on it."""
    TOP = "/$Earlier states of the disc"

    def files(self, fs, below):
        return {p[len(below):]: e for p, e in tree(fs).items()
                if p.startswith(below + "/")}

    def test_each_state_lists_what_later_ones_lack(self):
        for old_form in (False, True):
            image, _tables = b.written_once([FIRST, SECOND, THIRD], old_form)
            fs = udf.Udf(Img(image))
            self.assertEqual(fs.findings, [])
            self.assertEqual(fs.info()["states"], 3)
            self.assertEqual(fs.info()["modified"], "2026-03-03T10:20:30Z")
            got = tree(fs)
            self.assertEqual(sorted(p for p in got
                                    if not p.startswith(self.TOP)),
                             ["/Pictures", "/Pictures/one.jpg", "/doc.txt",
                              "/same.txt"])
            self.assertEqual(fs.read_file(got["/doc.txt"]), DOC3)
            one = self.TOP + "/1 back (2026-03-02 10.20.30)"
            two = self.TOP + "/2 back (2026-03-01 10.20.30)"
            self.assertEqual({p: fs.read_file(e) for p, e in self.files(
                fs, one).items() if not e["is_dir"]},
                {"/doc.txt": DOC2, "/Pictures/two.jpg": b"two"})
            self.assertEqual(sorted(self.files(fs, one)), [
                "/Empty", "/Pictures", "/Pictures/two.jpg", "/doc.txt"])
            self.assertEqual({p: fs.read_file(e) for p, e in self.files(
                fs, two).items() if not e["is_dir"]},
                {"/doc.txt": DOC1, "/gone.txt": b"only at first",
                 "/Pictures/Old/x": b"deep"})
            for p, e in self.files(fs, one).items():
                self.assertTrue(e["deleted"], p)
                self.assertEqual(e["path"], fs.entry_by_node(
                    e["inode"])["path"])
                self.assertLess(e["inode"], 1 << 50)

    def test_what_is_said_of_one(self):
        fs = udf.Udf(Img(b.written_once([FIRST, SECOND, THIRD])[0]))
        got = tree(fs)
        two = got[self.TOP + "/2 back (2026-03-01 10.20.30)"]
        self.assertIn("does not hold the same at any later",
                      fs.stat(two)["note"])
        self.assertIn("written once", fs.stat(got[self.TOP])["note"])
        doc = got[two["path"] + "/doc.txt"]
        self.assertIn("written 2026-03-01T10:20:30Z. The disc now has another",
                      fs.stat(doc)["recovery"])
        self.assertIn("nothing under this name", fs.stat(
            got[two["path"] + "/gone.txt"])["recovery"])
        run, = fs.stat(doc)["runs"]
        self.assertEqual(run["offset"], fs.runs(doc)[0]["offset"])
        self.assertEqual(fs.read_range(doc, 1, 3), DOC1[1:4])
        self.assertEqual(fs.entry_by_node(two["inode"])["path"], two["path"])
        self.assertIsNone(fs.entry_by_node(9 * udf.STATE + 5))
        # Asked for by its handle alone, as after a restart.
        new = udf.Udf(Img(b.written_once([FIRST, SECOND, THIRD])[0]))
        self.assertEqual(new.read_file({"inode": doc["inode"]}), DOC1)
        self.assertTrue(new.entry_by_node(doc["inode"])["deleted"])

    def test_only_one_state_or_the_same(self):
        for states in ([FIRST], [FIRST, dict(FIRST)]):
            fs = udf.Udf(Img(b.written_once(states)[0]))
            self.assertNotIn(self.TOP, tree(fs))

    def test_a_table_that_cannot_be_read(self):
        image, tables = b.written_once([FIRST, SECOND, THIRD])
        image = bytearray(image)
        image[(START + tables[0]) * S] ^= 1
        fs = udf.Udf(Img(bytes(image)))
        self.assertEqual(len(tree(fs)[self.TOP]["path"]), len(self.TOP))
        self.assertEqual(len(fs.listdir(udf.EARLIER)), 1)
        self.assertTrue(any("names an earlier state" in f
                            for f in fs.findings))
        self.assertEqual(fs.info()["damage"], [])

    def test_tables_that_lead_round(self):
        image, tables = b.written_once([FIRST, SECOND], True)
        image = bytearray(image)
        at = (START + tables[0] - 1) * S
        data = image[at:at + S]
        end = data.index(b"*UDF Virtual") - 1 + 32
        struct.pack_into("<I", image, at + end, tables[1])
        fs = udf.Udf(Img(bytes(image)))
        self.assertLess(len(fs.older), 4)
        tree(fs)


class WithIso9660(unittest.TestCase):

    def test_what_only_the_other_volume_lists(self):
        data = bytearray(b.volume({
            0: b.file_set(0, 1), 1: folder(1, [b.ident("Both.txt", 2)]),
            2: b.entry(2, 5, 4, b.short_ad(4, 10), form=0), 10: b"both"}))
        for n in (16, 17, 18):
            data[(n + 2) * S:(n + 2) * S + 7] = data[n * S:n * S + 7]
        data[16 * S:17 * S] = isob.descriptor(1, b"ISO", isob.record(
            b"\0", 100, S, 2), 700)
        data[17 * S:18 * S] = isob.END
        data[100 * S:101 * S] = isob.folder(100, 100, [
            isob.record(b"BOTH.TXT;1", START + 10, 4),
            isob.record(b"README.TXT;1", 120, 6)])
        data[120 * S:120 * S + 6] = b"readme"
        img = Img(bytes(data))
        part, = volume.scan(img)["partitions"]
        self.assertEqual(part["detected"], "UDF")
        fs = ntfs.open_fs(img)
        got = tree(fs)
        own = "/$Only in the ISO 9660 names"
        self.assertEqual(sorted(got), [own, own + "/README.TXT", "/Both.txt"])
        e = got[own + "/README.TXT"]
        self.assertEqual(fs.read_file(e), b"readme")
        self.assertEqual(fs.read_file(fs.entry_by_node(e["inode"])),
                         b"readme")
        self.assertIn("runs", fs.stat(e))


if __name__ == "__main__":
    unittest.main()
