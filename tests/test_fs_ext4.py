"""Unit tests for the ext2/3/4 reader (engine.fs.ext4) and jbd2 journal
(engine.fs.jbd2), fed synthetic images from imagebuild_ext4."""

import os
import shutil
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import imagebuild_ext4 as build                                   # noqa: E402
from engine.ewf import OffsetReader, open_image, RawImage         # noqa: E402
from engine import volume                                         # noqa: E402
from engine.fs import ext4                                        # noqa: E402
from engine.fs.extgone import Gone                                # noqa: E402
from engine.fs.ntfs import open_fs                                # noqa: E402


class MemImage(object):
    """The read_at/size surface an image object offers, over bytes."""

    bytes_per_sector = 512

    def __init__(self, data, read_budget=None):
        self.data = data
        self.size = len(data)
        self.reads = 0
        self.read_budget = read_budget

    def read_at(self, offset, length):
        self.reads += 1
        if self.read_budget is not None and self.reads > self.read_budget:
            raise RuntimeError("read budget exhausted (runaway traversal)")
        if offset < 0 or offset >= self.size:
            return b""
        return self.data[offset:offset + length]


def mount(data, offset=0, **kw):
    """Open a filesystem the way the server does: OffsetReader -> open_fs."""
    img = MemImage(data, **kw)
    return open_fs(OffsetReader(img, offset, img.size - offset))


class Ext4Fixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = build.build_ext4()

    def setUp(self):
        self.fs = mount(self.image)
        self.root = {e["name"]: e for e in self.fs.listdir(2, "/")}


class Superblock(Ext4Fixture):
    def test_open_fs_detects_ext4(self):
        self.assertIsInstance(self.fs, ext4.Ext4FS)
        self.assertEqual(self.fs.name, "ext4")

    def test_info_reports_superblock_fields(self):
        info = self.fs.info()
        self.assertEqual(info["type"], "ext4")
        self.assertEqual(info["label"], "strata-test")
        self.assertEqual(info["uuid"], build.UUID.hex())
        self.assertEqual(info["block_size"], 1024)
        self.assertEqual(info["blocks"], build.BLOCKS_COUNT)
        self.assertEqual(info["inodes"], build.INODES_PER_GROUP)
        self.assertEqual(info["inode_size"], 256)
        self.assertEqual(info["groups"], 1)
        self.assertEqual(info["first_inode"], 11)
        self.assertEqual(info["last_mounted"], "/mnt")
        self.assertTrue(info["clean"])
        self.assertEqual(info["journal_inode"], 8)
        for feat in ("extents", "inline_data", "filetype", "has_journal"):
            self.assertIn(feat, info["features"])

    def test_ext2_without_extents_or_journal(self):
        fs = mount(build.build_ext2_legacy())
        self.assertEqual(fs.name, "ext2")
        entries = fs.listdir(2)
        self.assertEqual([e["name"] for e in entries], ["hello.txt"])
        self.assertEqual(fs.read_file(entries[0]), b"hello from ext2\n")
        self.assertFalse(fs.journal_info()["present"])

    def test_a_name_without_its_inode_number_is_listed(self):
        """Linux clears only the number when it deletes the first entry of
        a folder's block, and so do some for the others."""
        data = bytearray(build.build_ext2_legacy())
        at = data.index(b"hello.txt") - 8
        data[at:at + 4] = bytes(4)
        for left in (False, True):
            if left:        # in the unused end of the entry before it
                length, = struct.unpack_from("<H", data, at + 4)
                before = at - 12
                struct.pack_into("<H", data, before + 4, 12 + length)
            fs = mount(bytes(data))
            (e,) = fs.listdir(2)
            self.assertEqual(e["name"], "hello.txt")
            self.assertTrue(e["deleted"] and e["name_only"])
            self.assertFalse(e["is_dir"])
            self.assertIsNone(e["number"])
            self.assertEqual(fs.read_file(e), b"")
            self.assertIn("no longer says which inode",
                          fs.stat(e)["recovery"])

    def test_through_open_image_on_disk(self):
        tmp = tempfile.mkdtemp(prefix="strata-ext4-test-")
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        path = os.path.join(tmp, "disk.dd")
        pad = bytes(4096)                  # filesystem starts at 4096
        with open(path, "wb") as fh:
            fh.write(pad + self.image)
        img = open_image(path)
        self.addCleanup(img.close)
        self.assertIsInstance(img, RawImage)
        fs = open_fs(OffsetReader(img, len(pad), img.size - len(pad)))
        entry = {e["name"]: e for e in fs.listdir(2)}["extent.txt"]
        self.assertEqual(fs.read_file(entry), build.CONTENT["extent.txt"])


class Inodes(Ext4Fixture):
    def test_inode_fields(self):
        ino = self.fs.inode(build.INO_EXTENT)
        self.assertEqual(ino.size, 1500)
        self.assertEqual(ino.uid, 1000)
        self.assertEqual(ino.links, 1)
        self.assertTrue(ino.uses_extents)
        self.assertFalse(ino.deleted)
        self.assertEqual(ino.mtime, "2023-11-14T22:13:20Z")
        self.assertEqual(ino.crtime, "2023-11-14T22:13:20Z")
        self.assertEqual(ino.table_offset, build.Ext4Image.inode_offset(12))

    def test_out_of_range_inode_is_none(self):
        self.assertIsNone(self.fs.inode(0))
        self.assertIsNone(self.fs.inode(build.INODES_PER_GROUP + 1))


class Directories(Ext4Fixture):
    def test_root_listing(self):
        self.assertEqual(
            sorted(self.root),
            sorted(["extent.txt", "deep.bin", "legacy.txt", "inline.txt",
                    "inline_long.txt", "link", "sub", "sparse.bin",
                    "deleted.txt", "inlinedir"]))
        self.assertNotIn(".", self.root)
        self.assertNotIn("..", self.root)

    def test_directories_sort_first(self):
        names = [e["name"] for e in self.fs.listdir(2)]
        dirs = [n for n in names if self.root[n]["is_dir"]]
        self.assertEqual(names[:len(dirs)], sorted(dirs))

    def test_entry_metadata(self):
        e = self.root["extent.txt"]
        self.assertEqual(e["path"], "/extent.txt")
        self.assertEqual(e["inode"], build.INO_EXTENT)
        self.assertEqual(e["size"], 1500)
        self.assertEqual(e["mode"], "-rw-r--r--")
        self.assertEqual(e["type"], "file")
        self.assertEqual(e["id"], "ext:12")
        self.assertFalse(e["deleted"])
        self.assertFalse(e["system"])
        self.assertTrue(self.root["sub"]["is_dir"])
        self.assertEqual(self.root["sub"]["mode"], "drwxr-xr-x")
        self.assertEqual(self.root["link"]["type"], "symlink")

    def test_subdirectory(self):
        entries = self.fs.listdir(build.INO_SUB, "/sub")
        self.assertEqual([e["name"] for e in entries], ["nested.txt"])
        self.assertEqual(entries[0]["path"], "/sub/nested.txt")
        self.assertEqual(self.fs.read_file(entries[0]),
                         build.CONTENT["sub/nested.txt"])

    def test_listdir_of_a_file_is_empty(self):
        self.assertEqual(self.fs.listdir(build.INO_EXTENT), [])

    # An inline directory's i_block opens with a 4-byte parent inode number.
    def test_inline_directory(self):
        entries = self.fs.listdir(build.INO_INLINEDIR, "/inlinedir")
        self.assertEqual([(e["name"], e["inode"]) for e in entries],
                         [("again.txt", build.INO_EXTENT)])

    def test_inline_directory_spilling_into_xattr(self):
        head = struct.pack("<I", build.INO_ROOT) + build.dir_block(
            [(build.INO_EXTENT, "again.txt", 1)], size=56)
        more = build.dir_block([(build.INO_LEGACY, "legacy.txt", 1),
                                (build.INO_INLINE, "inline.txt", 1)], size=40)
        raw = build.inode_bytes(
            build.S_IFDIR | 0o755, 60 + len(more), head, build.FL_INLINE_DATA,
            links=2, xattr=build.inline_data_xattr(more))
        ino = ext4.Inode(99, raw, self.fs)
        self.assertEqual([(n, i) for i, n, _ in self.fs._dir_entries(ino)],
                         [("again.txt", build.INO_EXTENT),
                          ("legacy.txt", build.INO_LEGACY),
                          ("inline.txt", build.INO_INLINE)])

    def test_a_block_the_image_ends_in_is_not_whole(self):
        fs = mount(build.build_ext4())
        for size in (1, 3, 7):
            self.assertFalse(fs._names_whole(bytes([2]) + bytes(size - 1), 2))


class FileContent(Ext4Fixture):
    def read(self, name):
        return self.fs.read_file(self.root[name])

    def test_extent_depth0(self):
        self.assertEqual(self.read("extent.txt"), build.CONTENT["extent.txt"])
        self.assertEqual(self.fs.stat(self.root["extent.txt"])["mapping"],
                         "extent tree")

    def test_extent_depth1(self):
        self.assertEqual(self.read("deep.bin"), build.CONTENT["deep.bin"])
        runs = self.fs.runs(self.fs.inode(build.INO_DEEP))
        self.assertEqual([r["blocks"] for r in runs], [2, 1])
        self.assertEqual(runs[1]["block"] - runs[0]["block"], 3)

    def test_legacy_block_map_with_indirect_block(self):
        self.assertEqual(self.read("legacy.txt"), build.CONTENT["legacy.txt"])
        st = self.fs.stat(self.root["legacy.txt"])
        self.assertEqual(st["mapping"], "indirect blocks")
        self.assertEqual(sum(r["blocks"] for r in st["runs"]), 14)
        self.assertEqual(st["slack"]["length"], 1024 - 100)

    def test_inline_data_small(self):
        self.assertEqual(self.read("inline.txt"), build.CONTENT["inline.txt"])
        self.assertTrue(self.root["inline.txt"]["inline"])
        st = self.fs.stat(self.root["inline.txt"])
        self.assertEqual(st["mapping"], "inline")

    # Inline data past 60 bytes lives in the "system.data" xattr.
    def test_inline_data_spilling_into_xattr(self):
        self.assertEqual(self.read("inline_long.txt"),
                         build.CONTENT["inline_long.txt"])

    def test_damaged_inline_xattr_gives_nothing_past_i_block(self):
        long_ = build.CONTENT["inline_long.txt"]
        good = bytearray(build.inode_bytes(
            build.S_IFREG | 0o644, len(long_), long_[:60],
            build.FL_INLINE_DATA,
            xattr=build.inline_data_xattr(long_[60:])))

        def damaged(at, value):
            raw = bytearray(good)
            raw[at:at + len(value)] = value
            return bytes(raw)

        cases = {
            "no magic": damaged(160, b"\x00\x00\x00\x00"),
            "extra_isize past the inode": damaged(128, b"\xFF\xFF"),
            "other attribute name": damaged(180, b"dat!"),
            "value stored in another inode": damaged(168, b"\x0C\x00"),
            "name overrunning the inode": damaged(164, b"\xFF"),
        }
        for label, raw in cases.items():
            with self.subTest(label):
                ino = ext4.Inode(99, raw, self.fs)
                self.assertEqual(ino.inline_xattr(), b"")
                self.assertEqual(self.fs.read_inode_data(ino), long_[:60])
        value_past_end = damaged(166, b"\xF0\x00")
        ino = ext4.Inode(99, value_past_end, self.fs)
        self.assertEqual(ino.inline_xattr(), b"")

    def test_fast_symlink(self):
        self.assertEqual(self.read("link"), build.LINK_TARGET)
        # Its text is not a map of blocks.
        self.assertNotIn("runs", self.fs.stat(self.root["link"]))

    def test_read_range(self):
        data = build.CONTENT["legacy.txt"]
        self.assertEqual(
            self.fs.read_range(self.root["legacy.txt"], 12000, 2000),
            data[12000:14000])
        self.assertEqual(
            self.fs.read_range(self.root["inline.txt"], 6, 4),
            build.CONTENT["inline.txt"][6:10])

    def test_max_bytes(self):
        self.assertEqual(self.fs.read_file(self.root["deep.bin"], 10),
                         build.CONTENT["deep.bin"][:10])

    def test_named_stream_unsupported(self):
        with self.assertRaises(ValueError):
            self.fs.read_file(self.root["extent.txt"], stream="ads")

    def test_sparse_extent_hole_reads_as_zeros(self):
        self.assertEqual(self.read("sparse.bin"), build.CONTENT["sparse.bin"])

    def test_range_read_after_a_hole(self):
        bs = self.fs.block_size
        self.assertEqual(
            self.fs.read_range(self.root["sparse.bin"], 2 * bs, bs),
            build.CONTENT["sparse.bin"][2 * bs:])

    def test_trailing_hole_reads_as_zeros_without_slack(self):
        # Grow the inode past its last extent: the extra block is a hole.
        bs = self.fs.block_size
        entry = self.root["sparse.bin"]
        ino = self.fs.inode(entry["inode"])
        size = len(build.CONTENT["sparse.bin"]) + bs + 10
        data = bytearray(self.image)
        struct.pack_into("<I", data, ino.table_offset + 4, size)
        fs = mount(bytes(data))
        grown = {e["name"]: e for e in fs.listdir(2)}["sparse.bin"]
        self.assertEqual(grown["size"], size)
        self.assertEqual(fs.read_file(grown),
                         build.CONTENT["sparse.bin"]
                         + bytes(size - len(build.CONTENT["sparse.bin"])))
        self.assertNotIn("slack", fs.stat(grown))


class BlockMaps(unittest.TestCase):
    """ext2/ext3's block map, over a volume of numbered 1024-byte blocks."""

    def fs(self, tables):
        data = bytearray(1024 * 64)
        for block, ptrs in tables.items():
            for i, p in ptrs.items():
                struct.pack_into("<I", data, block * 1024 + i * 4, p)
        fs = ext4.Ext4FS.__new__(ext4.Ext4FS)
        fs.block_size, fs.source = 1024, MemImage(bytes(data))
        return fs

    def area(self, **at):
        return struct.pack("<15I", *[at.get("p%d" % i, 0) for i in range(15)])

    def test_a_missing_pointer_block_is_a_hole_of_its_whole_span(self):
        fs = self.fs({30: {1: 31}, 31: {2: 40, 3: 41}})
        # Block 0, then nothing until the second table of the double map.
        runs = fs._indirect_runs(self.area(p0=20, p13=30), 1000)
        self.assertEqual(runs, [[0, 20, 1], [12 + 256 + 256 + 2, 40, 2]])

    def test_triple_map(self):
        fs = self.fs({30: {1: 31}, 31: {0: 32}, 32: {5: 50}})
        runs = fs._indirect_runs(self.area(p14=30), 1 << 24)
        self.assertEqual(runs, [[12 + 256 + 65536 + 65536 + 5, 50, 1]])

    def test_a_map_that_points_at_itself_is_read_once(self):
        fs = self.fs({30: {i: 30 for i in range(256)}})
        fs._indirect_runs(self.area(p12=30, p13=30, p14=30), 1 << 30)
        self.assertLess(fs.source.reads, 4)

    def test_nothing_past_the_file_size(self):
        fs = self.fs({})
        self.assertEqual(fs._indirect_runs(self.area(p0=20, p1=21, p2=22), 2),
                         [[0, 20, 2]])


class InodeFields(unittest.TestCase):
    def inode(self, mode=0o100644, size=256, extra=32, **at):
        raw = bytearray(size)
        struct.pack_into("<H", raw, 0, mode)
        if size > 128:
            struct.pack_into("<H", raw, 128, extra)
        for key, (fmt, v) in at.items():
            struct.pack_into(fmt, raw, int(key[1:]), v)
        return ext4.Inode(12, bytes(raw), None)

    def test_owner_and_group_above_65535(self):
        ino = self.inode(_2=("<H", 4464), _120=("<H", 1), _24=("<H", 65534),
                         _122=("<H", 65535))
        self.assertEqual((ino.uid, ino.gid), (70000, 4294967294))

    def test_times_before_1970_and_after_2038(self):
        for sec, extra, want in (
                (-1, 0, "1969-12-31T23:59:59Z"),
                (0, 0, "1970-01-01T00:00:00Z"),
                (-2147483648, 1, "2038-01-19T03:14:08Z"),
                (-2147483648, 0, "1901-12-13T20:45:52Z"),
                (5, 123456789 << 2, "1970-01-01T00:00:05.123456Z"),
                (5, 0xFFFFFFFC, "1970-01-01T00:00:05Z")):
            with self.subTest(want):
                ino = self.inode(_16=("<i", sec), _136=("<I", extra))
                self.assertEqual(ino.mtime, want)

    def test_a_short_inode_has_no_extra_time_or_birth(self):
        ino = self.inode(size=128, _16=("<i", -5))
        self.assertEqual(ino.mtime, "1969-12-31T23:59:55Z")
        self.assertIsNone(ino.crtime)
        # Past the inode's own fields come attributes, not times.
        ino = self.inode(extra=4, _16=("<i", 5), _136=("<I", 3),
                         _144=("<I", 0xEA020000))
        self.assertEqual(ino.mtime, "1970-01-01T00:00:05Z")
        self.assertIsNone(ino.crtime)

    def test_every_mode(self):
        for mode, want in ((0o104755, "-rwsr-xr-x"), (0o041777, "drwxrwxrwt"),
                           (0o010640, "prw-r-----"), (0o140755, "srwxr-xr-x"),
                           (0o020600, "crw-------"), (0o060660, "brw-rw----"),
                           (0o106640, "-rwSr-S---")):
            self.assertEqual(ext4._mode_string(mode), want)


class NotUnmountedCleanly(unittest.TestCase):
    def test_a_journal_not_replayed_is_said_so(self):
        image = bytearray(build.build_ext4())
        self.assertNotIn("note", volume.scan(MemImage(bytes(image)))
                         ["partitions"][0])
        image[1024 + 96] |= 0x04
        part = volume.scan(MemImage(bytes(image)))["partitions"][0]
        self.assertIn("not unmounted cleanly", part["note"])
        info = mount(bytes(image)).info()
        self.assertTrue(info["needs_recovery"])
        self.assertFalse(info["clean"])


MAGIC = struct.pack(">I", build.JBD2_MAGIC)


class Replayed(unittest.TestCase):
    """A volume that lost power: its last changes are only in the journal."""

    def setUp(self):
        self.image = build.build_ext4()
        fs = mount(self.image)
        self.root = fs.runs(fs.inode(2))[0]["block"]
        self.file = fs.runs(fs.inode(build.INO_EXTENT))[0]["block"]
        self.new_root = build.dir_block([
            (2, ".", 2), (2, "..", 2), (build.INO_EXTENT, "renamed.txt", 1)])

    def names(self, fs):
        return {e["name"] for e in fs.listdir(2) if not e["deleted"]}

    def test_a_change_only_in_the_journal_is_shown(self):
        image = build.with_journal(
            self.image, [{"blocks": [(self.root, self.new_root)]}])
        fs = mount(image)
        self.assertEqual(self.names(fs), {"renamed.txt"})
        self.assertEqual(fs.info()["journal_replayed"],
                         {"transactions": 1, "blocks": 1})
        # The volume itself is as it was.
        self.assertEqual(fs.disk.read_at(0, len(image)), image)
        note = volume.scan(MemImage(image))["partitions"][0]["note"]
        self.assertIn("1 blocks from 1 transactions", note)

    def test_a_cleanly_unmounted_volume_is_not_replayed(self):
        fs = mount(build.with_journal(
            self.image, [{"blocks": [(self.root, self.new_root)]}],
            recover=False))
        self.assertIn("extent.txt", self.names(fs))
        self.assertIsNone(fs.info()["journal_replayed"])

    def test_a_transaction_cut_short_is_not_used(self):
        fs = mount(build.with_journal(self.image, [
            {"blocks": [(self.file, b"first")]},
            {"blocks": [(self.root, self.new_root)], "commit": False}]))
        self.assertIn("extent.txt", self.names(fs))
        self.assertEqual(fs.read_file({"inode": 12})[:6], b"first\0")

    def test_the_newest_copy_wins_and_the_ring_wraps(self):
        fs = mount(build.with_journal(self.image, [
            {"blocks": [(self.file, b"old"), (self.root, self.new_root)]},
            {"blocks": [(self.file, b"new")]}], start=13))
        self.assertEqual(self.names(fs), {"renamed.txt"})
        self.assertEqual(fs.read_file({"inode": 12})[:4], b"new\0")

    def test_a_block_that_starts_like_the_journals_own(self):
        fs = mount(build.with_journal(
            self.image, [{"blocks": [(self.file, MAGIC + b"rest")]}]))
        self.assertEqual(fs.read_file({"inode": 12})[:8], MAGIC + b"rest")

    def test_a_revoked_block_is_left_alone(self):
        before = mount(self.image).read_file({"inode": 12})
        fs = mount(build.with_journal(self.image, [
            {"blocks": [(self.file, b"stale"), (self.root, self.new_root)]},
            {"revoke": [self.file]}]))
        self.assertEqual(fs.read_file({"inode": 12}), before)
        self.assertEqual(self.names(fs), {"renamed.txt"})
        # Written again after it was revoked, it counts.
        fs = mount(build.with_journal(self.image, [
            {"blocks": [(self.file, b"stale")]}, {"revoke": [self.file]},
            {"blocks": [(self.file, b"again")]}]))
        self.assertEqual(fs.read_file({"inode": 12})[:6], b"again\0")

    def test_checksums(self):
        changes = [{"blocks": [(self.file, b"one")]},
                   {"blocks": [(self.file, b"two")]}]
        image = build.with_journal(self.image, changes, checksums=True)
        self.assertEqual(mount(image).read_file({"inode": 12})[:4], b"two\0")
        at = build.journal_first_block(bytearray(image)) * 1024
        # Journal blocks: 1 to 3 the first transaction, 4 to 6 the second.
        for block, offset, want in ((5, 50, b"one\0"), (6, 50, b"one\0"),
                                    (4, 50, b"one\0")):
            with self.subTest(block):
                bad = bytearray(image)
                bad[at + block * 1024 + offset] ^= 1
                fs = mount(bytes(bad))
                self.assertEqual(fs.read_file({"inode": 12})[:4], want)
                self.assertIn("checksum", " ".join(fs.journal.findings))
                note = volume.scan(MemImage(bytes(bad)))["partitions"][0][
                    "note"]
                if (block, offset) == (6, 50):
                    self.assertIn("1 transactions", note)
                    self.assertIn("as Linux would", note)
                elif block == 5:        # a copy, in a sound transaction
                    self.assertIn("0 blocks", note)
                    self.assertIn("newest copy of 1 more blocks fails", note)
                    self.assertNotIn("as Linux would", note)


class DeletedByName(unittest.TestCase):
    """Deleted files, from the journal's older copies of their folder."""

    INO = 25

    def setUp(self):
        self.image = bytearray(build.build_ext4())
        fs = mount(bytes(self.image))
        self.root = fs.runs(fs.inode(2))[0]["block"]
        # A block nothing uses, with what the file held.
        self.data = build.BLOCKS_COUNT - 1
        self.image[self.data * 1024:self.data * 1024 + 7] = b"the old"
        self.live = build.inode_bytes(
            build.S_IFREG | 0o600, 7,
            build.extent_area([build.extent(0, 1, self.data)]),
            build.FL_EXTENTS)
        self.dead = build.inode_bytes(
            build.S_IFREG | 0o600, 0, build.extent_header(0, 4, 0),
            build.FL_EXTENTS, links=0, dtime=build.DTIME)

    def table(self, raw, generation):
        return build.table_with(self.image, self.INO, raw, generation)

    def root_with(self, *names):
        return build.dir_block([(2, ".", 2), (2, "..", 2)] + [
            (n, name, 1) for n, name in names])

    def put(self, block, payload):
        self.image[block * 1024:(block + 1) * 1024] = payload

    def folder(self):
        """The root's inode, which every change of the root journals."""
        return build.table_with(
            self.image, 2, self.image[build.Ext4Image.inode_offset(2):][:256])

    def deleted(self, *transactions):
        fs = mount(build.with_journal(bytes(self.image), [
            {"blocks": [self.folder()] + list(t)} for t in transactions],
            recover=False))
        out = [e for e in fs.listdir(2) if e["deleted"]]
        return fs, out

    def check_file(self, fs, e, name="gone.txt"):
        self.assertEqual((e["name"], e["size"], e["type"]), (name, 7, "file"))
        self.assertEqual(fs.read_file(e), b"the old")
        self.assertEqual(fs.read_range(e, 4, 10), b"old")
        # By its node alone, as a tagged file is exported.
        self.assertEqual(fs.read_file({"inode": e["inode"]}), b"the old")
        self.assertEqual(fs.stat(e)["inode"], self.INO)

    def test_name_from_the_folder_inode_from_the_table(self):
        block, now = self.table(self.dead, 7)
        self.put(block, now)
        self.put(self.root, self.root_with((12, "kept.txt")))
        fs, got = self.deleted(
            [self.table(self.live, 7), (self.root, self.root_with(
                (12, "kept.txt"), (self.INO, "gone.txt")))],
            [(block, now), (self.root, self.root_with((12, "kept.txt")))])
        self.assertEqual(len(got), 1)
        self.check_file(fs, got[0])
        self.assertEqual(got[0]["deleted_at"], "2023-11-14T22:21:40Z")
        st = fs.stat(got[0])
        self.assertIn("None of its 1 blocks is in use", st["recovery"])

    def test_the_inode_number_belongs_to_another_file_now(self):
        block, now = self.table(build.inode_bytes(
            build.S_IFREG | 0o644, 5, b"other", build.FL_INLINE_DATA), 8)
        self.put(block, now)
        self.put(self.root, self.root_with((self.INO, "gone.txt")))
        fs, got = self.deleted(
            [self.table(self.live, 7),
             (self.root, self.root_with((self.INO, "gone.txt")))],
            [self.table(self.dead, 7), (self.root, self.root_with())],
            [(block, now),
             (self.root, self.root_with((self.INO, "gone.txt")))])
        self.assertEqual(len(got), 1)
        self.check_file(fs, got[0])
        # The one there now has the same name, and comes first.
        both = [e for e in fs.listdir(2) if e["name"] == "gone.txt"]
        self.assertEqual([e["deleted"] for e in both], [False, True])
        self.assertEqual(fs.read_file(both[0]), b"other")

    def test_blocks_in_use_again_are_said_to_be(self):
        block, now = self.table(self.dead, 7)
        self.put(block, now)
        self.put(self.root, self.root_with())
        self.image[3 * 1024 + (self.data - 1) // 8] |= \
            1 << (self.data - 1) % 8
        fs, got = self.deleted([self.table(self.live, 7), (
            self.root, self.root_with((self.INO, "gone.txt")))])
        st = fs.stat(got[0])
        self.assertEqual(st["blocks_reused"], 1)
        self.assertIn("something else", st["recovery"])

    def test_a_renamed_file_is_not_a_deleted_one(self):
        block, now = self.table(self.live, 7)
        self.put(block, now)
        self.put(self.root, self.root_with((self.INO, "new.txt")))
        _, got = self.deleted([(block, now), (
            self.root, self.root_with((self.INO, "old.txt")))])
        self.assertEqual(got, [])

    def test_renamed_then_deleted_goes_by_its_last_name(self):
        block, now = self.table(self.dead, 7)
        self.put(block, now)
        self.put(self.root, self.root_with())
        live = self.table(self.live, 7)
        fs, got = self.deleted(
            [live, (self.root, self.root_with((self.INO, "first.txt")))],
            [live, (self.root, self.root_with((self.INO, "last.txt")))],
            [(block, now), (self.root, self.root_with())])
        self.assertEqual(len(got), 1)
        self.check_file(fs, got[0], "last.txt")

    def test_a_copy_from_before_the_folder_had_the_block(self):
        # Nothing in that transaction says the root was changed, so the
        # block was some other folder's then.
        block, now = self.table(self.dead, 7)
        self.put(block, now)
        self.put(self.root, self.root_with())
        fs = mount(build.with_journal(bytes(self.image), [
            {"blocks": [self.table(self.live, 7), (
                self.root, self.root_with((self.INO, "gone.txt")))]}],
            recover=False))
        self.assertEqual([e for e in fs.listdir(2) if e["deleted"]], [])

    def test_a_transaction_cut_short_gives_no_names(self):
        block, now = self.table(self.dead, 7)
        self.put(block, now)
        self.put(self.root, self.root_with())
        fs = mount(build.with_journal(bytes(self.image), [
            {"blocks": [self.folder(), self.table(self.live, 7), (
                self.root, self.root_with((self.INO, "gone.txt")))],
             "commit": False}], recover=False))
        self.assertEqual([e for e in fs.listdir(2) if e["deleted"]], [])

    def left_behind(self):
        """What Linux before 5.13 does: the entry before takes over the
        space, and the name stays in it."""
        block = bytearray(self.root_with((12, "kept.txt"),
                                         (self.INO, "gone.txt")))
        at = 24
        size = struct.unpack_from("<H", block, at + 4)[0]
        struct.pack_into("<H", block, at + 4, len(block) - at)
        self.assertEqual(block[at + size + 8:][:8], b"gone.txt")
        return bytes(block)

    def test_a_name_left_in_the_folder(self):
        block, now = self.table(self.dead, 7)
        self.put(block, now)
        self.put(self.root, self.left_behind())
        fs, got = self.deleted([(12, b"")])
        self.assertEqual([(e["name"], e["inode"]) for e in got],
                         [("gone.txt", self.INO)])
        self.assertEqual(got[0]["deleted_at"], "2023-11-14T22:21:40Z")
        self.assertIn("carving", fs.stat(got[0])["recovery"])

    def test_a_name_left_whose_inode_is_anothers(self):
        block, now = self.table(self.live, 9)
        self.put(block, now)
        self.put(self.root, self.left_behind())
        fs, got = self.deleted([(12, b"")])
        self.assertEqual([(e["name"], e["size"]) for e in got],
                         [("gone.txt", 0)])
        # It must never open the file that has the number now.
        self.assertEqual(fs.read_file(got[0]), b"")
        self.assertIn("Only the name is left", fs.stat(got[0])["recovery"])

    def test_names_left_in_the_index_of_a_large_folder(self):
        """The block a folder had before it got an index, and one that became
        a part of the index, keep their names past what the index uses."""
        old = build.dirent(self.INO, "gone.txt", 1) + \
            build.dirent(0xFFFFFFF0, "overwritten.txt", 1)
        left = bytes(16) + old
        root = build.dirent(2, ".", 2, 12) + build.dirent(2, "..", 2, 12)[:8] \
            + b"..\0\0" + struct.pack("<IBBBB", 0, 1, 8, 1, 0) + \
            struct.pack("<HHI", 100, 2, 1) + bytes(8) + left
        root = root[:16] + struct.pack("<H", 1012) + root[18:]
        node = struct.pack("<IHH", 0, 1024, 0) + \
            struct.pack("<HHI", 126, 1, 2) + left
        for data in (root, node):
            got = Gone._leftovers(self.named(), data.ljust(1024, b"\0"), True)
            self.assertEqual(got, [(self.INO, "gone.txt", 1),
                                   (0, "overwritten.txt", 1)])
        # The index ends on the first name's number: that is its own then.
        for data, end in ((root, 48), (node, 16)):
            got = Gone._leftovers(self.named(), (
                data[:end] + build.dirent(self.INO, "first.txt", 1)[4:]
                + old).ljust(1024, b"\0"), True)
            self.assertEqual(got, [(0, "first.txt", 1),
                                   (self.INO, "gone.txt", 1),
                                   (0, "overwritten.txt", 1)])
        broken = bytearray(root.ljust(1024, b"\0"))
        broken[34] = 200                    # more than there is room for
        self.assertEqual(Gone._leftovers(self.named(), broken, True), [])

    def named(self):
        return mount(bytes(self.image)).gone


class Journal(Ext4Fixture):
    def test_journal_info(self):
        info = self.fs.journal_info()
        self.assertTrue(info["present"])
        self.assertEqual(info["blocks"], build.JOURNAL_BLOCKS)
        self.assertEqual(info["sequence"], build.JOURNAL_SEQUENCE)
        self.assertEqual(info["uuid"], build.UUID.hex())
        self.assertEqual(info["transactions"], 1)
        self.assertEqual(info["committed"], 1)
        self.assertEqual(info["blocks_journalled"], 1)
        self.assertEqual(info["findings"], [])

    def test_deleted_inode_is_flagged(self):
        e = self.root["deleted.txt"]
        self.assertTrue(e["deleted"])
        self.assertEqual(e["deleted_at"], "2023-11-14T22:21:40Z")
        self.assertEqual(e["size"], 0)

    def test_superseded_inode_version_found(self):
        versions = self.fs.journal.inode_versions(build.INO_DELETED)
        self.assertEqual(len(versions), 1)
        v = versions[0]
        self.assertEqual(v["sequence"], build.JOURNAL_SEQUENCE)
        self.assertTrue(v["committed"])
        self.assertFalse(v["deleted"])
        self.assertEqual(v["size"], len(build.CONTENT["deleted.txt"]))

    def test_stat_reports_journal_recovery(self):
        st = self.fs.stat(self.root["deleted.txt"])
        rec = st["journal_recovery"]
        self.assertEqual(rec["sequence"], build.JOURNAL_SEQUENCE)
        self.assertTrue(rec["committed"])
        self.assertEqual(st["recovered_size"],
                         len(build.CONTENT["deleted.txt"]))
        self.assertIn("journal", st["recovery"])

    def test_read_file_returns_recovered_content(self):
        self.assertEqual(self.fs.read_file(self.root["deleted.txt"]),
                         build.CONTENT["deleted.txt"])

    def test_a_copy_of_another_file_with_the_number_is_not_used(self):
        image = bytearray(build.build_ext4())
        at = build.Ext4Image.inode_offset(build.INO_DELETED)
        image[at + 100:at + 104] = b"\x07\0\0\0"       # its generation
        fs = mount(bytes(image))
        e, = [e for e in fs.listdir() if e["name"] == "deleted.txt"
              and not e["inode"] >> 32]
        self.assertIsNone(fs.journal.recover(build.INO_DELETED))
        self.assertEqual(fs.read_file(e), b"")
        self.assertNotIn("journal_recovery", fs.stat(e))

    def test_no_recovery_for_inode_not_in_journal(self):
        self.assertIsNone(self.fs.journal.recover(build.INO_EXTENT))


class Robustness(unittest.TestCase):
    def test_garbage_is_rejected(self):
        with self.assertRaises(ValueError):
            ext4.Ext4FS(MemImage(bytes(range(256)) * 16))

    def test_empty_source(self):
        with self.assertRaises(ValueError):
            ext4.Ext4FS(MemImage(b""))

    def test_zero_group_sizing_is_rejected(self):
        data = bytearray(build.build_ext4())
        data[1024 + 32:1024 + 36] = bytes(4)          # blocks_per_group
        with self.assertRaises(ValueError):
            ext4.Ext4FS(MemImage(bytes(data)))

    def test_truncated_after_superblock(self):
        fs = ext4.Ext4FS(MemImage(build.build_ext4()[:2048]))
        self.assertEqual(fs.listdir(2), [])
        self.assertIsNone(fs.inode(12))
        self.assertFalse(fs.journal_info()["present"])

    def test_truncated_inside_inode_table(self):
        fs = ext4.Ext4FS(MemImage(build.build_ext4()[:7 * 1024]))
        self.assertEqual(fs.listdir(2), [])

    def test_directory_with_inflated_size_gets_no_holes(self):
        # Directories are read whole on every listing; a corrupt size must
        # not turn into gigabytes of hole to zero-fill.
        data = bytearray(build.build_ext4())
        ino = mount(bytes(data)).inode(2)
        struct.pack_into("<I", data, ino.table_offset + 4, 256 << 20)
        fs = mount(bytes(data))
        self.assertEqual(fs.inode(2).size, 256 << 20)
        self.assertFalse(any(r["sparse"] for r in fs.runs(fs.inode(2))))
        self.assertIn("extent.txt", [e["name"] for e in fs.listdir(2)])

    def test_corrupt_extent_magic_gives_no_runs(self):
        data = bytearray(build.build_ext4())
        off = build.Ext4Image.inode_offset(build.INO_EXTENT) + 40
        data[off:off + 2] = b"\x00\x00"
        fs = mount(bytes(data))
        runs = fs.runs(fs.inode(build.INO_EXTENT))
        self.assertEqual([r["unknown"] for r in runs], [True])
        entry = {"inode": build.INO_EXTENT}
        for read in (fs.read_file, lambda e: fs.read_range(e, 0, 10)):
            with self.assertRaisesRegex(ValueError, "offset 0 on"):
                read(entry)

    def test_two_names_that_say_different_things_of_one_inode(self):
        """As on a disk imaged while it was in use. The name that says what
        the inode is has its size and dates, whichever is listed first."""
        for first in (2, 12):
            img = build.Ext4Image(blocks=64)
            img.superblock(build.INCOMPAT_FILETYPE, 0, journal_inum=0)
            for num, entries in ((2, [(12, "sub", 2), (13, "snapshot", 2)]),
                                 (12, [(13, "file.dat", 1)])):
                block = img.alloc()
                img.write_block(block, build.dir_block(
                    [(num, ".", 2), (2, "..", 2)] + entries))
                img.set_inode(num, build.inode_bytes(
                    0x41ED, build.BLOCK_SIZE,
                    struct.pack("<15I", block, *[0] * 14)))
            block = img.alloc()
            img.write_block(block, b"hello")
            img.set_inode(13, build.inode_bytes(
                0x81A4, 5, struct.pack("<15I", block, *[0] * 14)))
            fs = mount(img.to_bytes())
            fs.listdir(first)
            right = next(e for e in fs.listdir(12)
                         if e["name"] == "file.dat")
            wrong = next(e for e in fs.listdir(2) if e["name"] == "snapshot")
            self.assertNotIn("damaged", right)
            self.assertEqual(right["size"], 5)
            self.assertTrue(right["modified"])
            self.assertEqual(fs.read_file(right), b"hello")
            self.assertTrue(wrong["damaged"])
            self.assertIsNone(wrong["modified"])
            self.assertTrue(fs.damage_texts())

    def test_an_empty_block_in_the_extent_tree(self):
        """Linux gives an input/output error for such a file."""
        for empty_root in (False, True):
            img = bytearray(build.build_ext4())
            at = build.Ext4Image.inode_offset(build.INO_DEEP) + 40
            leaf = struct.unpack_from("<I", img, at + 16)[0]
            if empty_root:
                struct.pack_into("<H", img, at + 2, 0)
            else:
                struct.pack_into("<H", img, leaf * 1024 + 2, 0)
            fs = mount(bytes(img))
            e = next(e for e in fs.listdir(2)
                     if e["inode"] == build.INO_DEEP)
            with self.assertRaises(ValueError):
                fs.read_file(e)
            self.assertTrue(fs.damage_texts())

    def test_directory_with_zero_rec_len_terminates(self):
        data = bytearray(build.build_ext4())
        fs = mount(bytes(data))
        root_block = fs.runs(fs.inode(2))[0]["block"]
        data[root_block * 1024 + 4:root_block * 1024 + 6] = b"\x00\x00"
        self.assertEqual(mount(bytes(data)).listdir(2), [])

    # A self-referencing index node would cost 84 ** 7 reads if every
    # pointer were followed; each index block is read once instead.
    def test_self_referencing_extent_index_is_bounded(self):
        fs = mount(build.build_ext4_extent_loop(), read_budget=20000)
        self.assertEqual(fs.runs(fs.inode(12)), [
            {"offset": 0, "length": 4 * 1024, "block": 0, "blocks": 4,
             "logical": 0, "sparse": True, "initialised": True,
             "used": 4096, "unknown": True}])

    def test_index_nodes_shared_across_a_wide_tree_are_read_once(self):
        # Depths are consistent, so only revisit tracking bounds this:
        # 4 * 84 * 84 paths all lead to one leaf holding one extent.
        img = build.Ext4Image(blocks=64)
        img.superblock(build.INCOMPAT_FILETYPE | build.INCOMPAT_EXTENTS, 0,
                       journal_inum=0)
        fan = (build.BLOCK_SIZE - 12) // 12
        a, b, leaf, data = img.alloc(), img.alloc(), img.alloc(), img.alloc()
        img.write_block(data, b"shared leaf data")
        img.write_block(leaf, build.extent_header(1, fan, 0)
                        + build.extent(0, 1, data))
        img.write_block(b, build.extent_header(fan, fan, 1)
                        + build.extent_index(0, leaf) * fan)
        img.write_block(a, build.extent_header(fan, fan, 2)
                        + build.extent_index(0, b) * fan)
        img.set_inode(12, build.inode_bytes(
            build.S_IFREG | 0o644, 16,
            build.extent_area([build.extent_index(0, a)] * 4, 3),
            build.FL_EXTENTS))
        fs = mount(img.to_bytes(), read_budget=20000)
        runs = fs.runs(fs.inode(12))
        self.assertEqual([(r["block"], r["blocks"]) for r in runs],
                         [(data, 1)])
        self.assertEqual(fs.read_file({"inode": 12}), b"shared leaf data")

    def test_truncated_journal_is_reported_absent(self):
        fs = mount(build.build_ext4_truncated_journal())
        info = fs.journal_info()
        self.assertFalse(info["present"])
        self.assertTrue(info["findings"])
        self.assertIn("extent.txt", [e["name"] for e in fs.listdir(2)])

    def test_deleted_file_read_with_unreadable_journal(self):
        fs = mount(build.build_ext4_truncated_journal())
        entry = {e["name"]: e for e in fs.listdir(2)}["deleted.txt"]
        self.assertEqual(fs.read_file(entry), b"")

    def test_invalid_journal_answers_without_raising(self):
        # ext2 has no journal, so Journal._load() returns early and the
        # object is left invalid; its entry points must still answer.
        journal = mount(build.build_ext2_legacy()).journal
        self.assertFalse(journal.valid)
        self.assertEqual(journal.inode_versions(12), [])
        self.assertIsNone(journal.recover(12))
        self.assertEqual(journal.read_recovered(12), b"")


class Claims(unittest.TestCase):

    def test_more_groups_than_the_volume_can_describe(self):
        # Found by tests/fuzz.py: descriptors in blocks of their own
        # (META_BG), of billions of groups of one block each.
        data = bytearray(build.build_ext2_legacy())
        flags, = struct.unpack_from("<I", data, 1024 + 96)
        struct.pack_into("<I", data, 1024 + 96, flags | 0x10)
        struct.pack_into("<I", data, 1024 + 4, 0xFFFFFF00)
        struct.pack_into("<I", data, 1024 + 32, 1)
        fs = ext4.Ext4FS(MemImage(bytes(data)))
        self.assertLessEqual(len(fs._descriptor_bytes()), len(data))

    def test_impossible_sizes_are_refused(self):
        for at, raw in ((24, b"\7\0\0\0"), (24, b"\xff\xff\0\0"),
                        (88, b"\0\0"), (88, b"\x40\0")):
            data = bytearray(build.build_ext2_legacy())
            struct.pack_into("<I", data, 1024 + 76, 1)
            struct.pack_into("<H", data, 1024 + 88, 128)
            ext4.Ext4FS(MemImage(bytes(data)))
            data[1024 + at:1024 + at + len(raw)] = raw
            with self.assertRaises(ValueError):
                ext4.Ext4FS(MemImage(bytes(data)))


class ExtendedAttributes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = build.build_ext4_xattrs()

    def setUp(self):
        self.fs = mount(self.image)

    def test_in_inode_xattrs_are_listed_with_prefix_and_value(self):
        ino = self.fs.inode(build.INO_XATTR_INLINE)
        attrs = {a["name"]: a for a in ino.xattrs()}
        self.assertEqual(attrs["user.comment"]["value"], b"hello world")
        self.assertEqual(attrs["user.comment"]["size"], len(b"hello world"))
        self.assertFalse(attrs["user.comment"]["truncated"])
        self.assertEqual(attrs["security.selinux"]["value"], b"unconfined_u")

    def test_external_block_xattrs_are_read_via_i_file_acl(self):
        ino = self.fs.inode(build.INO_XATTR_BLOCK)
        attrs = {a["name"]: a for a in ino.xattrs()}
        self.assertEqual(attrs["trusted.origin"]["value"], b"remote-server")
        self.assertNotIn("user.comment", attrs)

    def test_a_file_with_no_xattr_area_reports_none(self):
        self.assertEqual(self.fs.inode(2).xattrs(), [])

    def test_a_value_over_the_cap_is_truncated(self):
        ino = self.fs.inode(build.INO_XATTR_INLINE)
        attrs = {a["name"]: a for a in ino.xattrs(max_value=5)}
        self.assertEqual(attrs["user.comment"]["value"], b"hello")
        self.assertEqual(attrs["user.comment"]["size"], len(b"hello world"))
        self.assertTrue(attrs["user.comment"]["truncated"])

    def test_system_data_is_not_listed_as_an_attribute(self):
        # system.data is inline file content in this same entry format,
        # not something an examiner asking for "attributes" wants to see
        # twice -- confirmed against the main fixture image, which
        # already has one (inline_long.txt).
        fs = mount(build.build_ext4())
        ino = fs.inode(build.INO_INLINE_LONG)
        names = {a["name"] for a in ino.xattrs()}
        self.assertNotIn("system.data", names)
        self.assertEqual(ino.inline_xattr(),
                         build.CONTENT["inline_long.txt"][60:])

    def test_stat_reports_xattrs_json_safely(self):
        # stat() feeds /api/stat directly; a raw bytes value would fail
        # to serialise cleanly to JSON (json.dumps's default=str fallback
        # would show a literal "b'...'" repr instead of the value).
        import base64
        entry = {"inode": build.INO_XATTR_INLINE}
        info = self.fs.stat(entry)
        attrs = {a["name"]: a for a in info["xattrs"]}
        self.assertEqual(base64.b64decode(attrs["user.comment"]["value"]),
                         b"hello world")
        self.assertEqual(attrs["user.comment"]["size"], len(b"hello world"))

    def test_stat_omits_xattrs_entirely_when_there_are_none(self):
        info = self.fs.stat({"inode": 2})
        self.assertNotIn("xattrs", info)


if __name__ == "__main__":
    unittest.main()
