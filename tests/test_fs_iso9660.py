import os
import struct
import sys
import unittest
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import imagebuild_iso as b  # noqa: E402
from engine import volmap, volume  # noqa: E402
from engine.fs import iso9660, ntfs  # noqa: E402

S = b.S


class Img:
    bytes_per_sector = 512

    def __init__(self, data):
        self.data, self.size, self.path = data, len(data), "disc.iso"

    def read_at(self, at, n):
        return self.data[at:at + n]


def tree(fs, node=0, path="/"):
    out = {}
    for e in fs.listdir(node, path):
        out[e["path"]] = e
        if e["is_dir"]:
            out.update(tree(fs, e["oid"], e["path"]))
    return out


def joliet(name):
    return name.encode("utf-16-be")


class Reading(unittest.TestCase):

    def test_a_disc(self):
        img = Img(b.simple([
            b.record(b"A.TXT;1", 30, 5),
            b.record(b"SUB", 21, S, 2)],
            {21: b.folder(21, 20, [b.record(b"B.;1", 31, 3000, 1)]),
             30: b"hello", 31: b"x" * 3000}))
        layout = volume.scan(img)
        part, = layout["partitions"]
        self.assertEqual((part["detected"], part["label"]),
                         ("ISO 9660", "DISC"))
        fs = ntfs.open_fs(img)
        got = tree(fs)
        self.assertEqual(sorted(got), ["/A.TXT", "/SUB", "/SUB/B"])
        a = got["/A.TXT"]
        self.assertEqual(fs.read_file(a), b"hello")
        self.assertEqual(fs.read_range({"oid": a["oid"]}, 1, 3), b"ell")
        # 13:00:05, thirteen hours ahead of UTC
        self.assertEqual(a["modified"], "2026-12-25T00:00:05Z")
        self.assertEqual(got["/SUB/B"]["attributes"], ["hidden"])
        run, = fs.runs(got["/SUB/B"])
        self.assertEqual((run["offset"], run["length"], run["used"]),
                         (31 * S, 2 * S, 3000))
        self.assertEqual(fs.slack(got["/SUB/B"]),
                         {"offset": 31 * S + 3000, "length": 1096})
        self.assertIn((31 * S, 33 * S), fs.allocated_extents())
        self.assertTrue(volmap.volume_map(fs)["covered"])
        self.assertEqual(fs.findings, [])

    def test_a_file_in_several_extents_and_one_interleaved(self):
        fs = iso9660.Iso9660(Img(b.simple([
            b.record(b"BIG.BIN;1", 30, 2 * S, 0x80),
            b.record(b"BIG.BIN;1", 40, 10),
            b.record(b"MIX.BIN;1", 50, 2 * S + 5, 0, unit=1, gap=2),
            b.record(b"ATTR.BIN;1", 58, 4, xar=1)],
            {30: b"a" * (2 * S), 40: b"b" * 10, 50: b"1" * S, 53: b"2" * S,
             56: b"3" * 5, 58: b"attributes", 59: b"data"})))
        got = tree(fs)
        self.assertEqual(sorted(got), ["/ATTR.BIN", "/BIG.BIN", "/MIX.BIN"])
        self.assertEqual(fs.read_file(got["/BIG.BIN"]),
                         b"a" * (2 * S) + b"b" * 10)
        self.assertEqual(fs.read_file(got["/MIX.BIN"]),
                         b"1" * S + b"2" * S + b"33333")
        self.assertEqual(fs.read_range(got["/MIX.BIN"], S - 1, 2), b"12")
        self.assertEqual(fs.read_file(got["/ATTR.BIN"]), b"data")

    def test_compressed(self):
        text = os.urandom(20000) + bytes(40000)
        blocks = [zlib.compress(text[:32768]), zlib.compress(text[32768:])]
        at = 16 + 12
        head = iso9660.ZISOFS + struct.pack("<IBBH", len(text), 4, 15, 0)
        ends = [at, at + len(blocks[0]), at + len(blocks[0]) + len(blocks[1])]
        data = head + struct.pack("<3I", *ends) + b"".join(blocks)
        sp = b"SP\x07\x01\xbe\xef\x00"
        zf = b"ZF\x10\x01pz\x04\x0f" + b.both("I", len(text))
        nm = b"NM" + bytes([5 + 5]) + b"\1\0" + b"z.bin"
        img = bytearray(b.simple([b.record(b"Z.BIN;1", 30, len(data),
                                           use=zf + nm)], {30: data}))
        root = b.record(b"\0", 20, S, 2, use=sp)
        img[20 * S:21 * S] = (root + b.record(b"\1", 20, S, 2) + b.record(
            b"Z.BIN;1", 30, len(data), use=zf + nm)).ljust(S, b"\0")
        fs = iso9660.Iso9660(Img(bytes(img)))
        e, = tree(fs).values()
        self.assertEqual((e["name"], e["size"]), ("z.bin", len(text)))
        self.assertEqual(fs.read_file(e), text)
        self.assertEqual(fs.read_range(e, 32000, 2000), text[32000:34000])
        self.assertIn("compressed", fs.stat(e)["note"])


class OtherTrees(unittest.TestCase):

    def disc(self):
        svd = b.descriptor(2, joliet("Long label"), b.record(b"\0", 22, S, 2),
                           64, escape=b"%/E")
        return b.simple(
            [b.record(b"SAME.TXT;1", 30, 4), b.record(b"HIDDEN.DOC;1", 31, 6)],
            {22: b.folder(22, 22, [
                b.record(joliet("The same.txt;1"), 30, 4)]),
             30: b"same", 31: b"secret"}, svd=svd)

    def test_what_only_the_short_names_list(self):
        fs = iso9660.Iso9660(Img(self.disc()))
        self.assertEqual(fs.label(), "Long label")
        got = tree(fs)
        self.assertEqual(sorted(got), [
            "/$Only in the ISO 9660 names",
            "/$Only in the ISO 9660 names/HIDDEN.DOC", "/The same.txt"])
        e = got["/$Only in the ISO 9660 names/HIDDEN.DOC"]
        self.assertFalse(e["deleted"])
        self.assertEqual(fs.read_file(e), b"secret")
        self.assertEqual(fs.entry_by_node(e["oid"])["name"], "HIDDEN.DOC")

    def test_an_earlier_session(self):
        first = b.simple([b.record(b"KEPT.TXT;1", 30, 4),
                          b.record(b"GONE.TXT;1", 31, 4),
                          b.record(b"NEW.TXT;1", 32, 3)],
                         {30: b"kept", 31: b"gone", 32: b"old"})
        at = 64 + 11400
        second = {at + 16: b.descriptor(1, b"TWO", b.record(
            b"\0", at + 20, S, 2), 64, table=at + 18), at + 17: b.END,
            at + 20: b.folder(at + 20, at + 20, [
                b.record(b"KEPT.TXT;1", 30, 4),
                b.record(b"NEW.TXT;1", at + 30, 3)]), at + 30: b"new"}
        data = bytearray(b.disc(second, at + 64))
        data[:len(first)] = first
        fs = iso9660.Iso9660(Img(bytes(data)))
        self.assertEqual(fs.label(), "TWO")
        got = tree(fs)
        old = "/$Session 1, since replaced or removed"
        self.assertEqual(sorted(got), [
            old, old + "/GONE.TXT", old + "/NEW.TXT", "/KEPT.TXT",
            "/NEW.TXT"])
        self.assertEqual(fs.read_file(got["/NEW.TXT"]), b"new")
        self.assertEqual(fs.read_file(got[old + "/NEW.TXT"]), b"old")
        self.assertTrue(got[old + "/GONE.TXT"]["deleted"])
        self.assertIn("2 sessions", fs.findings[0])
        fs.allocated_extents()          # reads all of it again
        self.assertTrue(fs.entry_by_node(got[old + "/GONE.TXT"]["oid"])
                        ["deleted"])

    def test_a_boot_image_no_folder_lists(self):
        boot = bytearray(S)
        boot[0:7] = b"\0CD001\1"
        boot[7:30] = b"EL TORITO SPECIFICATION"
        struct.pack_into("<I", boot, 71, 25)
        catalog = bytearray(64)
        catalog[0], catalog[30:32] = 1, b"\x55\xaa"
        struct.pack_into("<H", catalog, 28, -(1 + 0xAA55) & 0xFFFF)
        struct.pack_into("<BBHBBHI", catalog, 32, 0x88, 0, 0, 0, 0, 4, 40)
        fs = iso9660.Iso9660(Img(b.simple(
            [b.record(b"A.TXT;1", 30, 1)],
            {25: bytes(catalog), 40: b"B" * S}, svd=bytes(boot))))
        got = tree(fs)
        e = got["/$Boot images/boot-1-x86.img"]
        self.assertEqual(fs.read_file(e), b"B" * S)


class Damaged(unittest.TestCase):

    def test_a_folder_inside_itself(self):
        fs = iso9660.Iso9660(Img(b.simple([
            b.record(b"LOOP", 20, S, 2), b.record(b"A;1", 30, 1)])))
        self.assertLess(len(fs._walk(fs.tree)), 10)

    def test_a_damaged_record_and_a_root_elsewhere(self):
        data = bytearray(b.simple([b.record(b"A;1", 30, 1)]))
        data[20 * S + 68 + 32] = 200
        fs = iso9660.Iso9660(Img(bytes(data)))
        self.assertEqual(tree(fs), {})
        self.assertIn("damaged", fs.findings[0])
        data[16 * S + 158] = 40
        fs = iso9660.Iso9660(Img(bytes(data)))
        self.assertEqual(tree(fs), {})
        self.assertIn("root folder", fs.findings[0])

    def test_an_image_cut_short(self):
        fs = iso9660.Iso9660(Img(b.simple(
            [b.record(b"A;1", 60, 5000)])[:61 * S]))
        e, = tree(fs).values()
        self.assertIn("past the end", fs.stat(e)["note"])
        self.assertIn("bytes, and the image has", fs.findings[0])


class WithAPartitionTable(unittest.TestCase):

    def image(self, start, sectors, blocks=2048):
        data = bytearray(b.simple([b.record(b"A.TXT;1", 30, 5)],
                                  {30: b"hello"}, blocks=blocks))
        struct.pack_into("<8B2I", data, 446, 0, 0, 0, 0, 0x83, 0, 0, 0,
                         start, sectors)
        data[510:512] = b"\x55\xaa"
        return data

    def test_a_disc_that_starts_from_a_stick(self):
        layout = volume.scan(Img(bytes(self.image(4000, 100))))
        self.assertEqual(layout["partitions"][0]["detected"], "ISO 9660")
        self.assertEqual(layout["partitions"][0]["slot"], "Disc")
        self.assertIn("USB stick", layout["findings"][0])

    def test_the_second_way_in_of_a_disc_that_was_cut_short(self):
        # Partition 1 starts at 32 KB with descriptors of its own.
        data = self.image(64, 250, blocks=4096)
        again = b.simple([b.record(b"A.TXT;1", 14, 5)])
        for n in (16, 17, 18, 20):
            data[(n + 16) * S:(n + 17) * S] = again[n * S:(n + 1) * S]
        layout = volume.scan(Img(bytes(data[:80 * S])))
        self.assertEqual([p["detected"] for p in layout["partitions"]
                          if p.get("detected")], ["ISO 9660"])
        self.assertIn("second way", layout["partitions"][1]["note"])

    def test_an_efi_partition_is_fat(self):
        fat = bytearray(1 << 20)
        fat[:512] = b"\xeb\x3c\x90MSDOS5.0" + struct.pack(
            "<HBHBHHBHHHII", 512, 1, 1, 2, 224, 2880, 0xF0, 9, 18, 2, 0, 0) \
            + bytes(476 - 4)
        fat[54:62], fat[510:512] = b"FAT12   ", b"\x55\xaa"
        data = bytearray(1 << 20) + fat
        struct.pack_into("<8B2I", data, 446, 0, 0, 0, 0, 0xEF, 0, 0, 0,
                         2048, 2048)
        data[510:512] = b"\x55\xaa"
        part, = [p for p in volume.scan(Img(bytes(data)))["partitions"]
                 if p.get("detected")]
        self.assertEqual((part["type"], part["detected"]),
                         ("EFI System", "FAT12"))
        self.assertNotIn("falsify", part.get("note") or "")

    def test_a_partition_over_an_old_disc_image(self):
        data = self.image(2048, 4096)
        at = 2048 * 512 + 1024
        data[at + 56:at + 58] = b"\x53\xef"
        layout = volume.scan(Img(bytes(data)))
        self.assertNotIn("ISO 9660", [p.get("detected")
                                      for p in layout["partitions"]])
        self.assertIn("earlier use", layout["findings"][0])

    def test_udf_is_said(self):
        img = Img(b.simple([], {18: b"\0BEA01\1", 19: b"\0NSR02\1"}))
        part, = volume.scan(img)["partitions"]
        self.assertIn("UDF", part["note"])


if __name__ == "__main__":
    unittest.main()
