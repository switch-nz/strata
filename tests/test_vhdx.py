"""Unit tests for engine.vhdx, fed synthetic images from imagebuild_vhdx.
The builder follows MS-VHDX independently of the reader; crosscheck.py
compares the reader with libvhdi on real images."""

import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import imagebuild_vhdx as build                                   # noqa: E402
from engine import ewf, vhdx                                      # noqa: E402

MIB = 1 << 20


class TempDir(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="strata-vhdx-test-")
        self.addCleanup(self._tmp.cleanup)

    def open(self, raw):
        path = os.path.join(self._tmp.name, "disk.vhdx")
        with open(path, "wb") as fh:
            fh.write(raw)
        img = vhdx.VhdxImage(path)
        self.addCleanup(img.close)
        return img


class Basics(TempDir):

    def test_blocks_read_back(self):
        img = self.open(build.build_small())
        self.assertEqual(img.size, 4 * MIB)
        self.assertEqual(img.read_at(0, 4096), build.SMALL_BLOCKS[0])
        self.assertEqual(img.read_at(MIB, 4096), bytes(4096))       # zero
        self.assertEqual(img.read_at(2 * MIB, 4096), build.SMALL_BLOCKS[2])
        self.assertEqual(img.read_at(3 * MIB, 4096), bytes(4096))   # absent
        self.assertEqual(img.read_at(MIB - 2, 4),
                         bytes(2) + bytes(2))
        self.assertEqual(img.block_states, {vhdx.FULLY_PRESENT: 2,
                                            vhdx.ZERO: 1,
                                            vhdx.NOT_PRESENT: 1})
        self.assertEqual(img.findings, [])

    def test_open_image_dispatches_by_signature(self):
        path = os.path.join(self._tmp.name, "disk.bin")
        with open(path, "wb") as fh:
            fh.write(build.build_small())
        img = ewf.open_image(path)
        self.assertIsInstance(img, vhdx.VhdxImage)
        img.close()

    def test_4k_logical_sectors(self):
        img = self.open(build.build(2 * MIB, {1: b"\x42" * 8192},
                                    logical=4096))
        self.assertEqual(img.bytes_per_sector, 4096)
        self.assertEqual(img.read_at(MIB, 8192), b"\x42" * 8192)

    def test_a_differencing_disk_that_names_no_parent_is_refused(self):
        with self.assertRaises(vhdx.VhdxError):
            self.open(build.build(MIB, {}, has_parent=True))


class Log(TempDir):
    """A disk that was in use when it was copied: its newest changes to the
    tables are in the log only."""

    def setUp(self):
        super(Log, self).setUp()
        self.old = build.build(3 * MIB, {0: b"a" * MIB, 1: b"b" * MIB})
        self.new = build.build(3 * MIB, {0: b"a" * MIB, 1: b"b" * MIB,
                                         2: b"c" * MIB})
        # The block is in the file; the table does not say so yet.
        self.stale = self.old[:build.DATA_AT] + self.new[build.DATA_AT:]
        self.page = self.new[build.BAT_AT:build.BAT_AT + 4096]
        self.want = b"a" * MIB + b"b" * MIB + b"c" * MIB

    def entry(self, seq, tail, changes=None, **kw):
        return build.log_entry(
            seq, tail, [(build.BAT_AT, self.page)] if changes is None
            else changes, **kw)

    def reads(self, entries, want, note, **kw):
        raw = build.with_log(self.stale, entries, **kw)
        img = self.open(raw)
        self.addCleanup(img.close)
        self.assertEqual(img.read_at(0, 3 * MIB), want)
        self.assertEqual(len(img.findings), 1)
        self.assertIn(note, img.findings[0])
        return img

    def refused(self, raw, text):
        with self.assertRaises(vhdx.VhdxError) as cm:
            self.open(raw)
        self.assertIn(text, str(cm.exception))

    def test_changes_in_the_log_are_applied(self):
        self.reads([(0, self.entry(7, 0))], self.want, "holds 1 change(s)")

    def test_later_entries_come_after_earlier_ones(self):
        wrong = self.old[build.BAT_AT:build.BAT_AT + 4096]
        self.reads([(0, self.entry(7, 0, [(build.BAT_AT, wrong)])),
                    (8192, self.entry(8, 0, [(build.BAT_AT, 4096)])),
                    (12288, self.entry(9, 0))], self.want, "3 change(s)")

    def test_zeros_after_a_page_win(self):
        self.reads([(0, self.entry(7, 0, [(build.BAT_AT, self.page),
                                          (build.BAT_AT, 4096)]))],
                   bytes(3 * MIB), "2 change(s)")

    def test_a_log_that_wraps_around(self):
        at = MIB - 4096
        self.reads([(at, self.entry(7, at)), (4096, self.entry(8, at))],
                   self.want, "2 change(s)")

    def test_a_torn_last_entry_leaves_the_one_before(self):
        torn = bytearray(self.entry(8, 0, [(build.BAT_AT, 4096)]))
        torn[100] ^= 1
        self.reads([(0, self.entry(7, 0)), (8192, torn)], self.want,
                   "1 change(s)")

    def test_a_gap_in_the_sequence_is_not_applied(self):
        # The newest entry whose whole run is there is the one that counts.
        self.reads([(0, self.entry(7, 0)),
                    (8192, self.entry(9, 0, [(build.BAT_AT, 4096)]))],
                   self.want, "1 change(s)")

    def test_entries_of_an_earlier_log_are_not_applied(self):
        import uuid
        self.reads([(0, self.entry(7, 0, guid=uuid.uuid4()))],
                   b"a" * MIB + b"b" * MIB + bytes(MIB),
                   "holds no complete set")

    def test_a_file_shorter_than_its_log_says_is_refused(self):
        self.refused(build.with_log(self.stale, [
            (0, self.entry(7, 0, flushed=100 * MIB))]), "shorter")
        whole = build.with_log(self.stale, [(0, self.entry(7, 0))])
        self.refused(whole[:-4096], "shorter")

    def test_blocks_past_the_end_that_the_log_accounts_for_read_as_zeros(self):
        page = bytearray(self.page)
        import struct
        struct.pack_into("<Q", page, 16, 50 * MIB | vhdx.FULLY_PRESENT)
        self.reads([(0, self.entry(7, 0, [(build.BAT_AT, bytes(page))],
                                   last=60 * MIB))],
                   b"a" * MIB + b"b" * MIB + bytes(MIB), "1 change(s)")


class FuzzRegressions(TempDir):
    """Found by the VHDX fuzz target (tests/fuzz.py)."""

    def test_short_metadata_items_are_refused(self):
        # Each raised struct.error.
        for guid in (vhdx.META_FILE_PARAMETERS, vhdx.META_VIRTUAL_DISK_SIZE,
                     vhdx.META_LOGICAL_SECTOR_SIZE,
                     vhdx.META_PHYSICAL_SECTOR_SIZE):
            with self.subTest(guid=str(guid)):
                meta = build.metadata_area(MIB, override={guid: b"\x01"})
                _, bat, _ = build.small_parts()
                with self.assertRaises(vhdx.VhdxError):
                    self.open(build.assemble(meta, bat, b""))

    def test_metadata_region_shorter_than_its_table_is_refused(self):
        _, bat, _ = build.small_parts()
        with self.assertRaises(vhdx.VhdxError):
            self.open(build.assemble(b"metadata", bat, b""))

    def test_logical_sector_size_of_zero_is_refused(self):
        # Gave a chunk ratio of 0 and ZeroDivisionError.
        meta = build.metadata_area(MIB, override={
            vhdx.META_LOGICAL_SECTOR_SIZE: struct.pack("<I", 0)})
        _, bat, _ = build.small_parts()
        with self.assertRaises(vhdx.VhdxError):
            self.open(build.assemble(meta, bat, b""))

    def test_disk_larger_than_64_tib_is_refused(self):
        # Every block got a BAT tuple up front: MemoryError.
        meta = build.metadata_area(1 << 47)
        _, bat, _ = build.small_parts()
        with self.assertRaises(vhdx.VhdxError):
            self.open(build.assemble(meta, bat, b""))

    def test_large_disk_with_a_short_bat_opens_without_a_table_per_block(self):
        # 32 TiB in 1 MiB blocks is 33 million blocks; only the four the
        # BAT holds are looked at, the rest count as not present.
        size = 32 << 40
        metadata, bat, payload = build.small_parts()
        img = self.open(build.assemble(build.metadata_area(size), bat,
                                       payload))
        self.assertEqual(img.size, size)
        self.assertEqual(img.read_at(0, 4096), build.SMALL_BLOCKS[0])
        self.assertEqual(img.read_at(size - 4096, 4096), bytes(4096))
        self.assertEqual(sum(img.block_states.values()), size // MIB)
        self.assertTrue(any("smaller than the disk size" in f
                            for f in img.findings))

    def test_block_offset_past_any_file_reads_as_zeros(self):
        # An offset near 2**64 went to seek(): OSError.
        metadata, bat, payload = build.small_parts()
        bat = bytearray(bat)
        struct.pack_into("<Q", bat, 0, (0xFFFFF << 44) | vhdx.FULLY_PRESENT)
        img = self.open(build.assemble(metadata, bytes(bat), payload))
        self.assertEqual(img.read_at(0, 4096), bytes(4096))
        self.assertTrue(any("truncated" in f for f in img.findings))

    def test_region_offset_past_the_end_is_refused(self):
        raw = bytearray(build.build_small())
        # Point the metadata region far past the end, in both tables.
        for off in vhdx.REGION_OFFSETS:
            table = bytearray(raw[off:off + 65536])
            struct.pack_into("<Q", table, 16 + 32 + 16, 1 << 62)
            raw[off:off + 65536] = build._with_crc(table)
        with self.assertRaises(vhdx.VhdxError):
            self.open(bytes(raw))


if __name__ == "__main__":
    unittest.main()
