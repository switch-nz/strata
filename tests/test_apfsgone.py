"""Deleted files on APFS (engine/fs/apfsgone.py), on built containers with old
catalog blocks in their free space. crosscheck_macos.py deletes files on real
ones."""

import os
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import imagebuild_apfs as b                                # noqa: E402
from engine import filesearch, volume as volume_mod        # noqa: E402
from engine.fs import apfs, apfsgone                       # noqa: E402
from engine.fs.ntfs import open_fs                         # noqa: E402
from imagebuild_filevault import xts_encrypt               # noqa: E402
from test_fs_fat import BytesImage                         # noqa: E402

SIZE = b.BLOCK_SIZE
FSTREE = 0x0E
TEXT = b"what the deleted file held. ".ljust(6000, b".")


def inode(oid, parent, size=0, is_dir=False, name=None):
    return (struct.pack("<Q", b.TYPE_INODE << 60 | oid),
            b.inode_value(oid, parent, size, is_dir=is_dir, name=name))


def name(parent, text, oid, kind=8):
    raw = text.encode() + b"\0"
    return (struct.pack("<QI", b.TYPE_DIR_REC << 60 | parent, len(raw)) + raw,
            b.drec_value(oid, kind))


def extent(oid, logical, length, block):
    return (struct.pack("<QQ", b.TYPE_FILE_EXTENT << 60 | oid, logical),
            b.extent_value(length, block))


LIVE_NAME = name(2, "live.txt", 3, 1)


def container(leaves, data=(), image=None, next_xid=50):
    """`image` with old leaves put after its end: (object, transaction,
    records). `data` is what is put after those."""
    out = bytearray(image or b.build_apfs_no_snapshots())
    first = len(out) // SIZE
    for oid, xid, records in leaves:
        out += b.btree_leaf(oid, xid, FSTREE, sorted(records))
    for piece in data:
        out += piece.ljust(SIZE, b"\0")
    nx = bytearray(out[:SIZE])
    struct.pack_into("<Q", nx, 40, len(out) // SIZE)
    struct.pack_into("<Q", nx, 96, next_xid)
    out[:SIZE] = b.seal(bytes(8) + bytes(nx[8:]))
    return bytes(out), first


def volume(*args, **more):
    data, first = container(*args, **more)
    return open_fs(BytesImage(data)), first


def listed(fs):
    return {e["path"]: e for e in filesearch.collect(fs, fs.root_node)
            if e.get("deleted")}


# Where the text goes: after the one old block that most tests have.
AT = b.NEXT_FREE + 1
FILE = [inode(20, 2, len(TEXT)), name(2, "gone.txt", 20),
        extent(20, 0, 2 * SIZE, AT)]
DATA = (TEXT[:SIZE], TEXT[SIZE:])


class Gone(unittest.TestCase):

    def test_nothing_deleted(self):
        fs, _first = volume([])
        self.assertEqual(listed(fs), {})
        self.assertFalse(any(e.get("made") for e in fs.listdir()))

    def test_a_file(self):
        fs, first = volume([(b.CATALOG_OID, 9, FILE)], DATA)
        self.assertEqual(first, b.NEXT_FREE)
        got = listed(fs)
        self.assertEqual(list(got), ["/gone.txt"])
        e = got["/gone.txt"]
        self.assertEqual(fs.read_file(e), TEXT)
        self.assertEqual(fs.read_range(e, SIZE - 5, 10),
                         TEXT[SIZE - 5:SIZE + 5])
        self.assertEqual(e["created"], b.SNAP_TIME_ISO)
        text = fs.stat(e)["recovery"]
        self.assertIn("transaction 9", text)
        self.assertIn("None of its 2 blocks", text)
        self.assertEqual(fs.damage_texts(), [])
        live = [e for e in fs.listdir() if not e["deleted"]]
        self.assertEqual([e["name"] for e in live], ["live.txt"])
        self.assertNotIn("recovery", fs.stat(live[0]))

    def test_the_newest_copy_counts(self):
        old = [inode(20, 2, 5), name(2, "first name", 20),
               extent(20, 0, SIZE, 1)]
        for order in ((0, 1), (1, 0)):
            leaves = [(b.CATALOG_OID, 9, FILE), (b.CATALOG_OID, 5, old)]
            fs, _first = volume([leaves[i] for i in order],
                                (b"",) + DATA)
            got = listed(fs)
            self.assertEqual(list(got), ["/gone.txt"])
            self.assertEqual(got["/gone.txt"]["size"], len(TEXT))

    def test_folders(self):
        leaf = [inode(30, 2, is_dir=True), name(2, "Old", 30, 4),
                inode(31, 30, is_dir=True), name(30, "Under", 31, 4),
                inode(32, 31, 0), name(31, "deep", 32),
                inode(33, 999, 0), name(999, "stray", 33),
                # Two folders that are in each other.
                inode(40, 41, is_dir=True), name(41, "a", 40, 4),
                inode(41, 40, is_dir=True), name(40, "b", 41, 4)]
        fs, _first = volume([(b.CATALOG_OID, 9, leaf)])
        got = listed(fs)
        self.assertLessEqual({"/Old", "/Old/Under", "/Old/Under/deep",
                              "/$OrphanFiles/stray"}, set(got))
        top = next(e for e in fs.listdir() if e.get("made"))
        self.assertIn("not on the volume", fs.stat(top)["note"])

    def test_a_name_alone(self):
        fs, _first = volume([(b.CATALOG_OID, 9, [name(2, "only", 20)])])
        e = listed(fs)["/only"]
        self.assertIn("Only its name", fs.stat(e)["recovery"])
        with self.assertRaises(ValueError):
            fs.read_file(e)
        self.assertEqual(fs.damage_texts(), [])

    def test_a_record_alone(self):
        fs, _first = volume([(b.CATALOG_OID, 9, [inode(20, 2, 0)])])
        self.assertEqual(list(listed(fs)), ["/object 20"])

    def test_content_that_is_not_all_known(self):
        first = [inode(20, 2, len(TEXT)), name(2, "gone.txt", 20)]
        fs, _first = volume([(b.CATALOG_OID, 9, first)])
        with self.assertRaisesRegex(ValueError, "where its content was"):
            fs.read_file(listed(fs)["/gone.txt"])
        fs, _first = volume([(b.CATALOG_OID, 9, first + [
            extent(20, 0, SIZE, AT)])], DATA)
        e = listed(fs)["/gone.txt"]
        with self.assertRaisesRegex(ValueError, "Only the first 4096"):
            fs.read_file(e)
        self.assertEqual(fs.read_range(e, 0, 100), TEXT[:100])
        with self.assertRaises(ValueError):
            fs.read_range(e, SIZE - 1, 10)
        # The first piece is what is not known.
        fs, _first = volume([(b.CATALOG_OID, 9, first + [
            extent(20, SIZE, SIZE, AT + 1)])], DATA)
        e = listed(fs)["/gone.txt"]
        with self.assertRaises(ValueError):
            fs.read_file(e)
        self.assertEqual(fs.read_range(e, SIZE, 100), TEXT[SIZE:SIZE + 100])
        self.assertEqual(fs.damage_texts(), [])

    def test_blocks_in_use_are_told(self):
        leaf = FILE[:2] + [extent(20, 0, 2 * SIZE, b.BLK_LIVE_FILE)]
        fs, _first = volume([(b.CATALOG_OID, 9, leaf)])
        self.assertIn("1 of its 2 blocks are in use", fs.stat(
            listed(fs)["/gone.txt"])["recovery"])

    def test_what_is_there_stays_as_it_is(self):
        # The old block has an earlier size and place for a file that is
        # still there.
        leaf = FILE + [inode(3, 2, 9000), name(2, "earlier name", 3),
                       extent(3, 0, SIZE, 1)]
        fs, _first = volume([(b.CATALOG_OID, 9, leaf)], DATA)
        self.assertEqual(list(listed(fs)), ["/gone.txt"])
        e = next(e for e in fs.listdir() if e["name"] == "live.txt")
        self.assertEqual(fs.read_file(e), b.LIVE_TXT)

    def test_a_block_that_is_not_whole_or_not_from_here(self):
        data, first = container([(b.CATALOG_OID, 9, FILE)], DATA)
        harmed = bytearray(data)
        harmed[first * SIZE + 3000] ^= 1
        self.assertEqual(listed(open_fs(BytesImage(bytes(harmed)))), {})
        # From a container that was there before, further on in its life.
        fs, _first = volume([(b.CATALOG_OID, 90, FILE)], DATA)
        self.assertEqual(listed(fs), {})

    def test_a_damaged_catalog_is_said(self):
        fs, _first = volume([(b.CATALOG_OID, 9, FILE)], DATA)
        e = listed(fs)["/gone.txt"]
        fs.damage.add(apfs.BAD_CATALOG, "block 1")
        self.assertIn("may not have been deleted", fs.stat(e)["recovery"])


class Volumes(unittest.TestCase):
    """A block does not say which of the container's volumes it is from."""

    def open(self, leaves):
        data, _first = container(leaves, image=b.build_two_volumes())
        c = apfs.ApfsContainer(BytesImage(data))
        return c.volumes()

    def test_by_what_else_it_holds(self):
        file = [inode(20, 2), name(2, "gone.txt", 20)]
        one, two = self.open([
            (0x777, 9, file + [LIVE_NAME]),
            (0x778, 9, [inode(21, 2), name(2, "whose.txt", 21)])])
        self.assertEqual(list(listed(one)), ["/gone.txt"])
        self.assertEqual(listed(two), {})
        for fs in (one, two):
            top = next(e for e in fs.listdir() if e.get("made"))
            self.assertIn("not known", fs.stat(top)["note"])

    def test_by_the_blocks_that_lead_to_it(self):
        folder = inode(30, 2, is_dir=True, name="Old")
        one, two = self.open([
            # The folder's name is beside something that is still there; the
            # folder is in one more block, and its files are in others.
            (0x777, 9, [name(2, "Old", 30, 4), LIVE_NAME]),
            (0x778, 9, [folder, name(30, "in it", 31)]),
            (0x779, 9, [inode(31, 30, 0)]),
            (0x779, 7, [inode(32, 30, 0)]),
            # The same numbers and names, made at another time.
            (0x780, 9, [name(30, "whose", 34)])])
        # A record without a name in it is only led to by its block's number.
        self.assertEqual(set(listed(one)), {"/Old", "/Old/in it"})
        self.assertEqual(listed(two), {})
        self.assertGreater(one._unplaced, 0)

    def test_the_container_is_gone_through_once(self):
        data, _first = container([
            (0x777, 9, [inode(20, 2), name(2, "gone.txt", 20), LIVE_NAME])],
            image=b.build_two_volumes())
        image = BytesImage(data)
        layout = volume_mod.scan(image)
        parts = [p for p in layout["partitions"] if p["detected"] == "APFS"]
        self.assertEqual(len(parts), 2)
        got = []
        for p in parts + parts:
            steps = []
            fs = open_fs(volume_mod.region(image, layout, p))
            fs.find_lost(steps.append)
            got.append((sorted(listed(fs)), bool(steps)))
        self.assertEqual(got, [(["/gone.txt"], True), ([], False),
                               (["/gone.txt"], False), ([], False)])

    def test_what_was_found_is_kept(self):
        leaves = [(0x777, 9, [inode(20, 2), name(2, "gone.txt", 20),
                              LIVE_NAME]),
                  (0x778, 9, [inode(21, 2), name(2, "whose.txt", 21)])]
        kept = []
        fs = self.open(leaves)[0]
        fs.lost_store = (lambda: None, kept.extend)
        first = listed(fs)
        self.assertEqual([use for _b, use in kept], [1, 0])
        again = self.open(leaves)[0]
        again.lost_store = (lambda: kept, None)
        self.assertEqual(listed(again), first)
        self.assertEqual(again._unplaced, 1)


class Encrypted(unittest.TestCase):
    KEYS = bytes(range(16)), bytes(range(16, 32))

    def image(self, leaves, data):
        """A container whose one volume is encrypted, and so are `leaves` and
        `data` after it."""
        out, first = container(leaves, data)
        out = bytearray(out)
        fs = open_fs(BytesImage(bytes(out)))
        used = {hit[0] for hit in fs.omap.values()}
        blocks = sorted(used) + list(range(first, len(out) // SIZE))
        for n in blocks:
            block = bytearray(out[n * SIZE:(n + 1) * SIZE])
            if block[24] in (2, 3) and block[28] == FSTREE:
                block[27] = 0x10            # the type says so, as macOS does
                out[n * SIZE:(n + 1) * SIZE] = b.seal(
                    bytes(8) + bytes(block[8:]))
            for at in range(n * SIZE, (n + 1) * SIZE, 512):
                out[at:at + 512] = xts_encrypt(
                    self.KEYS[0], self.KEYS[1], at // 512,
                    bytes(out[at:at + 512]))
        return bytes(out), first

    def test_once_unlocked(self):
        data, _first = self.image([(b.CATALOG_OID, 9, FILE)], DATA)
        fs = open_fs(BytesImage(data))
        for v in fs.omap:
            hit = list(fs.omap[v])
            hit[3] |= fs.OMAP_VAL_ENCRYPTED
            fs.omap[v] = tuple(hit)
        fs.encrypted = True
        fs._keys_lost()
        self.assertEqual(fs.find_lost(), {})
        fs.set_keys(*self.KEYS)
        kept = []
        fs.lost_store = (lambda: None, kept.extend)
        got = listed(fs)
        self.assertEqual(list(got), ["/gone.txt"])
        e = got["/gone.txt"]
        self.assertIn("older copy of a catalog", fs.stat(e)["recovery"])
        # The place that a block of content was encrypted for is in its
        # extent.
        for x in fs._more["extent"][20]:
            x["crypto_id"] = x["phys"]
        self.assertEqual(fs.read_file(e), TEXT)
        fs.lost_store = (lambda: kept, None)
        fs.set_keys(*self.KEYS)
        self.assertEqual(list(listed(fs)), ["/gone.txt"])
        fs.set_keys(bytes(16), bytes(16))
        self.assertEqual(listed(fs), {})


class Elsewhere(unittest.TestCase):

    def test_a_snapshot_does_not_list_them(self):
        data, _first = container([(b.CATALOG_OID, 9, FILE)],
                                 image=b.build_apfs())
        fs = open_fs(BytesImage(data)).snapshot_volume(b.SNAP_NAME)
        self.assertEqual(fs.find_lost(), {})
        self.assertEqual(listed(fs), {})


if __name__ == "__main__":
    unittest.main()
