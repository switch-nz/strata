"""A volume that is damaged must say so (engine/fs/damage.py).

Each file system's test image is listed whole and unharmed, which must give
no notes, and then again with one 4 KB page after the other of what that
reads lost: as zeros, and as bytes that mean nothing. Whenever fewer files
are listed than before, or others, the reader has to say why."""

import os
import random
import shutil
import struct
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "tests")]

from engine import filesearch, hashing, server, volume                # noqa: E402
from engine.fs import ntfs                                     # noqa: E402
from engine.fs.damage import FIRST, Damage                     # noqa: E402

import imagebuild_apfs                                         # noqa: E402
import imagebuild_btrfs                                        # noqa: E402
import imagebuild_ext4                                         # noqa: E402
import imagebuild_fat                                          # noqa: E402
import imagebuild_hfs                                          # noqa: E402
import imagebuild_hfsplus                                      # noqa: E402
import imagebuild_ntfs                                         # noqa: E402
import imagebuild_xfs                                          # noqa: E402

PAGE = 4096


class Harmed(object):
    """An image in memory, with pages of it replaced and those read kept."""

    bytes_per_sector = 512

    def __init__(self, data):
        self.data, self.size = bytes(data), len(data)
        self.bad, self.seen, self.findings = {}, set(), []

    def read_at(self, offset, length):
        if offset < 0 or length <= 0 or offset >= self.size:
            return b""
        out = bytearray(self.data[offset:offset + length])
        end = offset + len(out)
        self.seen.update(range(offset // PAGE, (end - 1) // PAGE + 1))
        for page, raw in self.bad.items():
            lo, hi = max(page * PAGE, offset), min((page + 1) * PAGE, end)
            if lo < hi:
                out[lo - offset:hi - offset] = \
                    raw[lo - page * PAGE:hi - page * PAGE]
        return bytes(out)


def listing(source):
    """({path: what is shown of it}, what is said to be damaged), or None
    for the first if there is no volume to be found any more, which says
    enough."""
    layout = volume.scan(source)
    part = next((p for p in layout["partitions"] if p.get("detected")), None)
    if part is None:
        return None, []
    try:
        fs = ntfs.open_fs(volume.region(source, layout, part))
    except ValueError as exc:
        return None, [str(exc)]
    state, refused = {}, []
    root = getattr(fs, "root_node", 0)
    found = {}
    for e in filesearch.collect(fs, root, state=state):
        if e.get("deleted"):
            continue
        shown = [e.get(k) for k in ("is_dir", "size", "created", "modified")]
        try:
            if not e.get("is_dir"):
                shown.append(len(fs.read_file(e)))
            fs.stat(e)
        except Exception as exc:
            shown.append(type(exc).__name__)
            refused.append("%s: %s" % (e["path"], exc))
        found[e["path"]] = shown
    said = list(fs.info()["damage"]) + refused
    said += ["folder unreadable"] * state.get("unreadable", 0)
    return found, said


class Pages(unittest.TestCase):
    """Every page a listing reads, lost one at a time."""

    def check(self, data, most=60, known=(), mine=()):
        """`known` is what is wrong with the test image to begin with, and
        `mine` the files whose own size is what the page has."""
        source = Harmed(data)
        whole, before = listing(source)
        self.assertTrue(whole)
        self.assertEqual(len(before), len(known), before)
        for text, part in zip(before, known):
            self.assertIn(part, text)
        source.seen.clear()
        listing(source)
        pages = [p for p in sorted(source.seen)
                 if any(source.data[p * PAGE:(p + 1) * PAGE])]
        rng = random.Random(7)
        if len(pages) > most:
            pages = sorted(rng.sample(pages, most))
        lost = 0
        for page in pages:
            for raw in (bytes(PAGE), bytes(rng.getrandbits(8)
                                           for _ in range(PAGE))):
                source.bad = {page: raw}
                found, said = listing(source)
                if found is None or found == whole:
                    continue
                lost += 1
                # A file that had content is refused, never empty.
                empty = [k for k, v in whole.items() if v[-1] and
                         not v[0] and found.get(k, v)[-1] == 0 and
                         not found[k][0]]
                self.assertEqual([k for k in empty if k not in mine], [],
                                 "page %d" % page)
                self.assertTrue(set(said) - set(before), "page %d %s: %s" % (
                    page, "zeros" if not any(raw) else "noise",
                    sorted(k for k in set(whole) | set(found)
                           if whole.get(k) != found.get(k))[:4]))
        self.assertGreater(lost, 0)

    def test_ntfs(self):
        self.check(imagebuild_ntfs.build_ntfs(),
                   known=["record 26"])

    def test_fat16(self):
        self.check(imagebuild_fat.build_fat(16), known=["/CYCLE.BIN"])

    def test_fat32(self):
        self.check(imagebuild_fat.build_fat(32), known=["/CYCLE.BIN"])

    def test_exfat(self):
        self.check(imagebuild_fat.build_exfat())

    def test_ext4(self):
        self.check(imagebuild_ext4.build_ext4())

    def test_ext2(self):
        self.check(imagebuild_ext4.build_ext2_legacy())

    def test_xfs(self):
        self.check(imagebuild_xfs.summed(imagebuild_xfs.build()))

    def test_xfs_without_checksums(self):
        self.check(imagebuild_xfs.build(v5=False))

    def test_btrfs(self):
        self.check(imagebuild_btrfs.build())

    def test_apfs(self):
        self.check(imagebuild_apfs.build_apfs_no_snapshots())

    def test_hfsplus(self):
        b = imagebuild_hfsplus
        self.check(b.build([b.Dir("d%02d" % i, [
            b.File("file %d of %d" % (k, i), b"x" * 5000) for k in range(12)])
            for i in range(12)]))

    def test_hfs(self):
        b = imagebuild_hfs
        self.check(b.build([b.Dir("d%02d" % i, [
            b.File("file %d of %d" % (k, i), b"x" * 5000) for k in range(12)])
            for i in range(6)]))


def table_in_pieces():
    """The NTFS test volume with the runs of its file table in two records,
    as those of a table in many pieces are."""
    b = imagebuild_ntfs
    data, at = bytearray(b.build_ntfs()), b.MFT_LCN * b.CLUSTER
    size = b.MFT_RECORDS * b.RECORD
    first = b.nonresident_attr(0x80, [(b.MFT_LCN, 16)], size)
    rest = bytearray(b.nonresident_attr(0x80, [(b.MFT_LCN + 16, 16)], 0))
    struct.pack_into("<QQ", rest, 16, 16, 31)

    def piece(kind, vcn, record):
        return struct.pack("<IHBBQQH6x", kind, 32, 0, 26, vcn,
                           1 << 48 | record, 0)
    table = b.mft_record(0, [
        b.resident_attr(0x10, b.std_info()),
        b.resident_attr(0x20, piece(0x10, 0, 0) + piece(0x80, 0, 0)
                        + piece(0x80, 16, 12)),
        first, b.resident_attr(0xB0, b"\xff\x1f\xf7\x0f")])
    data[at:at + b.RECORD] = table
    data[at + 12 * b.RECORD:at + 13 * b.RECORD] = b.mft_record(
        12, [bytes(rest)], base_reference=1 << 48)
    copy = b.MFTMIRR_LCN * b.CLUSTER
    data[copy:copy + b.RECORD] = table
    return data


class FileTable(unittest.TestCase):

    def setUp(self):
        self.whole = listing(Harmed(imagebuild_ntfs.build_ntfs()))[0]

    def test_its_runs_can_be_in_several_records(self):
        found, said = listing(Harmed(table_in_pieces()))
        self.assertEqual(set(self.whole) - set(found), {"/<12>"}
                         & set(self.whole))
        self.assertEqual(len(said), 1)          # the torn record

    def test_the_copy_of_its_first_record_is_used(self):
        b = imagebuild_ntfs
        data = table_in_pieces()
        at = b.MFT_LCN * b.CLUSTER
        data[at:at + b.RECORD] = bytes(b.RECORD)
        found, said = listing(Harmed(data))
        self.assertTrue(set(found) >= set(self.whole) - {"/<12>"})
        self.assertIn("The copy the volume keeps", " ".join(said))


class Exts(unittest.TestCase):

    def test_a_name_whose_inode_is_gone_is_listed(self):
        b = imagebuild_ext4
        data = b.build_ext4()
        source = Harmed(data)
        layout = volume.scan(source)
        fs = ntfs.open_fs(volume.region(source, layout,
                                        layout["partitions"][0]))
        e = next(e for e in fs.listdir(2, "/")
                 if not e["is_dir"] and not e["deleted"])
        at = fs.inode(e["inode"]).table_offset
        harmed = bytearray(data)
        harmed[at:at + fs.inode_size] = bytes(fs.inode_size)
        source = Harmed(harmed)
        fs = ntfs.open_fs(volume.region(source, layout,
                                        layout["partitions"][0]))
        got = next(x for x in fs.listdir(2, "/") if x["name"] == e["name"])
        self.assertTrue(got["damaged"])
        self.assertFalse(got["deleted"])
        self.assertIsNone(got["modified"])
        self.assertTrue(fs.damage.of(got["id"]))
        for read in (fs.read_file, lambda x: fs.read_range(x, 0, 10)):
            with self.assertRaisesRegex(ValueError, "record of the file"):
                read(got)
        # Also when it is asked for by its number alone.
        fs = ntfs.open_fs(volume.region(source, layout,
                                        layout["partitions"][0]))
        with self.assertRaisesRegex(ValueError, "record of the file"):
            fs.read_file({"inode": e["inode"]})
        with self.assertRaises(ValueError):
            hashing.hash_entry(fs, got)


class InACase(unittest.TestCase):
    """What is found stays with the case."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="strata-damage-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        data = bytearray(imagebuild_ntfs.build_ntfs())
        b = imagebuild_ntfs
        at = b.MFT_LCN * b.CLUSTER + b.REC["big"] * b.RECORD
        data[at:at + b.RECORD] = bytes(b.RECORD)
        self.path = os.path.join(self.dir, "harmed.raw")
        with open(self.path, "wb") as out:
            out.write(data)
        self.case = os.path.join(self.dir, "case.strata")

    def open(self):
        s = server.Session()
        self.addCleanup(s.close_case)
        s.open(self.path, self.case)
        return s

    def test_kept_logged_and_reported(self):
        s = self.open()
        self.assertEqual(s.damage_known(), [])
        s.fs(0).listdir(5, "/")
        row, = s.damage_known()
        self.assertEqual((row["evidence"], row["part"]), (s.active_id, 0))
        self.assertIn("record %d" % imagebuild_ntfs.REC["big"],
                      " ".join(row["texts"]))
        s.damage_known()
        self.assertEqual(sum(a["action"] == "volume.damage"
                             for a in s.case.audit()), 1)
        self.assertIn("Volumes that could not be read in full", server._render_report(s))
        texts = row["texts"]
        s.close_case()

        # In a later sitting: before anything is read, and after the listing
        # comes from the cache and not from the volume.
        s = self.open()
        self.assertEqual(s.damage_known()[0]["texts"], texts)
        fs = s.fs(0)
        fs.listdir(5, "/")
        self.assertEqual(fs.damage_texts(), texts)
        s.case.remove_evidence(s.active_id)
        self.assertEqual(s.case.starting(s.DAMAGE_KEY), [])


class Notes(unittest.TestCase):

    def test_places_are_counted_and_the_first_named(self):
        d = Damage()
        self.assertFalse(d)
        for n in range(FIRST + 2):
            d.add("Broken.", "block %d" % n, "id:%d" % n)
        d.add("Broken.", "block 0", "id:0")             # the same again
        d.add("Lost.")
        self.assertEqual(d.texts(), [
            "Broken. In 5 places, the first: block 0, block 1, block 2.",
            "Lost."])
        self.assertEqual(d.of("id:1"), ["Broken."])
        self.assertEqual(d.of("id:9"), [])

    def test_restored_as_it_was(self):
        d, again = Damage(), Damage()
        d.add("Broken.", "block 3", "id:3")
        again.restore(d.state())
        self.assertEqual(again.texts(), d.texts())
        self.assertEqual(again.of("id:3"), ["Broken."])


if __name__ == "__main__":
    unittest.main()
