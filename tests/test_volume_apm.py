"""The Apple Partition Map (engine.volume.parse_apm and scan), on disks built
by imagebuild_apm. The same layouts, and dfVFS's apm.dmg made by macOS, are
read by libvsapm and The Sleuth Kit in tests/crosscheck.py, which agree."""

import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_apm as apm                                  # noqa: E402
import imagebuild_hfs as hb                                   # noqa: E402
import imagebuild_hfsplus as hp                               # noqa: E402
from engine import volume                                     # noqa: E402
from engine.ewf import OffsetReader                           # noqa: E402
from engine.fs.ntfs import open_fs                            # noqa: E402


class Mem(object):
    bytes_per_sector = 512

    def __init__(self, data):
        self.data, self.size = data, len(data)

    def read_at(self, offset, length):
        if offset < 0 or offset >= self.size:
            return b""
        return self.data[offset:offset + length]


HFS = hb.build([hb.File("old.txt", b"from a classic Mac")], name="Old Mac")
HFSPLUS = hp.build([hp.File("new.txt", b"from Mac OS X")])


def disk(block=512, gap=8, tail=8):
    return apm.build([("Apple_Driver43", "Macintosh", b"\x00" * 4096),
                      ("Apple_HFS", "Old Mac", HFS),
                      ("Apple_HFS", "Newer Mac", HFSPLUS)],
                     block=block, gap_blocks=gap, tail_blocks=tail)


def parts(layout, scheme="APM"):
    return [p for p in layout["partitions"] if p.get("scheme") == scheme]


class Map(unittest.TestCase):

    def test_the_partitions_are_found_and_read(self):
        img = Mem(disk())
        layout = volume.scan(img)
        self.assertEqual(layout["scheme"], "APM")
        got = parts(layout)
        self.assertEqual([p["type"] for p in got],
                         ["Apple_partition_map", "Apple_Driver43",
                          "Apple_HFS", "Apple_HFS"])
        old, new = got[2], got[3]
        self.assertEqual((old["detected"], old["label"]), ("HFS", "Old Mac"))
        self.assertEqual(old["name"], "Old Mac")
        self.assertEqual(new["detected"], "HFS+")
        self.assertNotIn("note", old)            # Apple_HFS holds HFS+ too
        fs = open_fs(OffsetReader(img, old["offset"], old["size"]))
        entry = fs.listdir(fs.root_node, "/")[0]
        self.assertEqual(fs.read_file(entry), b"from a classic Mac")
        fs = open_fs(OffsetReader(img, new["offset"], new["size"]))
        entry = [e for e in fs.listdir(fs.root_node, "/")
                 if e["name"] == "new.txt"][0]
        self.assertEqual(fs.read_file(entry), b"from Mac OS X")

    def test_the_map_and_drivers_are_not_probed_as_volumes(self):
        got = parts(volume.scan(Mem(disk())))
        self.assertIn("partition map itself", got[0]["note"])
        self.assertIn("driver", got[1]["note"])
        self.assertIsNone(got[1]["detected"])

    def test_free_space_is_shown_as_gaps(self):
        layout = volume.scan(Mem(disk()))
        gaps = [p for p in layout["partitions"] if p["slot"] == "Gap"]
        self.assertTrue(gaps)
        self.assertTrue(all(p["allocated"] is False for p in gaps))
        self.assertTrue(any(p["type"] == "Unpartitioned (trailing)"
                            for p in gaps))

    def test_a_map_counted_in_2048_byte_blocks(self):
        img = Mem(disk(block=2048, gap=2))
        got = parts(volume.scan(img))
        self.assertEqual(got[2]["detected"], "HFS")
        self.assertEqual(got[2]["offset"] % 2048, 0)
        self.assertEqual(got[2]["start_sector"] * 512, got[2]["offset"])

    def test_block_zero_of_a_cd_map_is_not_a_gap(self):
        layout = volume.scan(Mem(disk(block=2048, gap=2)))
        gaps = [p for p in layout["partitions"] if p["slot"] == "Gap"]
        self.assertTrue(all(p["offset"] >= 2048 for p in gaps))

    def test_sectors_are_counted_in_the_source_sector_size(self):
        img = Mem(disk(block=4096, gap=1))
        img.bytes_per_sector = 4096
        got = parts(volume.scan(img))
        for p in got:
            self.assertEqual(p["start_sector"] * 4096, p["offset"])
            self.assertEqual(p["sector_count"] * 4096, p["size"])

    def test_entries_past_the_end_zero_or_overlapping_are_said(self):
        img = bytearray(disk(gap=0, tail=0))
        # entry 3 (the classic HFS volume): zero length; entry 4: too long
        struct.pack_into(">I", img, 3 * 512 + 12, 0)
        struct.pack_into(">I", img, 4 * 512 + 12, 1 << 20)
        findings = []
        _scheme, got = volume.parse_apm(Mem(bytes(img)), findings)
        self.assertNotIn(2, [p["index"] for p in got])
        self.assertTrue(any("length of zero" in f for f in findings))
        self.assertTrue(any("past the end" in f for f in findings))
        img = bytearray(disk(gap=0, tail=0))
        start = struct.unpack_from(">I", img, 3 * 512 + 8)[0]
        struct.pack_into(">I", img, 4 * 512 + 8, start + 1)
        findings = []
        volume.parse_apm(Mem(bytes(img)), findings)
        self.assertTrue(any("overlap" in f for f in findings))

    def test_a_filesystem_under_a_driver_type_is_found_and_said(self):
        img = apm.build([("Apple_Driver43", "Macintosh", HFS)])
        got = parts(volume.scan(Mem(img)))
        self.assertEqual(got[1]["detected"], "HFS")
        self.assertIn("not a volume, but a filesystem starts here (HFS)",
                      got[1]["note"])

    def test_a_damaged_entry_stops_the_map_and_says_so(self):
        img = bytearray(disk())
        img[4 * 512:4 * 512 + 2] = b"XX"               # the fourth entry
        findings = []
        scheme, got = volume.parse_apm(Mem(bytes(img)), findings)
        self.assertEqual(scheme, "APM")
        self.assertEqual(len(got), 2)
        self.assertTrue(any("entry 4" in f and "damaged" in f
                            for f in findings))

    def test_an_absurd_entry_count_reads_only_the_first(self):
        img = bytearray(disk())
        struct.pack_into(">I", img, 512 + 4, 100000)
        findings = []
        scheme, got = volume.parse_apm(Mem(bytes(img)), findings)
        self.assertEqual([p["type"] for p in got], ["Apple_partition_map"])
        self.assertTrue(findings)

    def test_pm_without_a_driver_descriptor_needs_the_map_entry(self):
        img = bytearray(disk())
        img[0:2] = b"\x00\x00"
        self.assertEqual(volume.parse_apm(Mem(bytes(img)))[0], "APM")
        img[512 + 48:512 + 80] = b"Something_else".ljust(32, b"\x00")
        self.assertEqual(volume.parse_apm(Mem(bytes(img))), (None, []))

    def test_other_disks_are_not_maps(self):
        self.assertEqual(volume.parse_apm(Mem(HFS)), (None, []))
        self.assertEqual(volume.parse_apm(Mem(bytes(4096))), (None, []))

    def test_an_mbr_disk_that_also_has_a_map_says_so(self):
        img = bytearray(disk())
        # A hybrid: an MBR entry over the classic HFS partition as well.
        old = parts(volume.scan(Mem(bytes(img))))[2]
        struct.pack_into("<BBBBBBBBII", img, 446, 0, 0, 0, 0, 0xAF, 0, 0, 0,
                         old["offset"] // 512, old["size"] // 512)
        img[510:512] = b"\x55\xAA"
        layout = volume.scan(Mem(bytes(img)))
        self.assertEqual(layout["scheme"], "MBR")
        self.assertTrue(any("Apple Partition Map" in f
                            for f in layout["findings"]))


if __name__ == "__main__":
    unittest.main()
