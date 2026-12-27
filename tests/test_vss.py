"""Unit tests for Volume Shadow Copies (engine/vss.py) and the server's
snapshot_fs integration.

The records of a real volume that Windows made (tests/vss_vectors.py), with
what libvshadow reads through them, and volumes from tests/imagebuild_vss.py,
encoded from the format description. libvshadow itself is compared with
Strata in tests/crosscheck.py.
"""

import base64
import hashlib
import lzma
import os
import struct
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import imagebuild_vss as build                                    # noqa: E402
import vss_vectors as real                                        # noqa: E402
from test_fs_fat import BytesImage                                # noqa: E402
from engine import server                                         # noqa: E402
from engine import vss                                            # noqa: E402
from engine.fs import ntfs                                        # noqa: E402

BLOCK = build.BLOCK
SUB = build.CHUNK


def addressed(size):
    """A volume whose every sector holds its own offset, 64 times over."""
    return bytearray(b"".join(struct.pack("<Q", o) * 64
                              for o in range(0, size, SUB)))


class WindowsVolume(unittest.TestCase):
    """The records Windows wrote, read as libvshadow reads them."""

    @classmethod
    def setUpClass(cls):
        img = addressed(real.VOLUME_SIZE)
        packed = lzma.decompress(base64.b64decode(real.PACKED))
        at = 0
        for offset, size in real.RECORDS:
            img[offset:offset + size] = packed[at:at + size]
            at += size
        cls.image = BytesImage(bytes(img))
        cls.report = vss.snapshots(cls.image)

    @classmethod
    def tearDownClass(cls):
        del cls.image

    def test_both_snapshots_are_found_newest_first(self):
        self.assertTrue(self.report["present"])
        self.assertEqual(self.report["findings"], [])
        self.assertEqual(
            [(s["id"], s["created_at"]) for s in self.report["snapshots"]],
            [("de81cc2b-aa8b-11eb-9339-8cdcd4557abc",
              "2021-05-01T17:41:28.224986Z"),
             ("de81cc22-aa8b-11eb-9339-8cdcd4557abc",
              "2021-05-01T17:40:03.223030Z")])

    def test_what_the_record_says(self):
        snap = self.report["snapshots"][1]
        self.assertEqual(snap["copy_id"],
                         "2c6c6cc8-2b97-41da-a030-4add838ae8f6")
        self.assertEqual(snap["copy_set_id"],
                         "6c5c9cd2-ea46-4c70-a4a8-568fdabd27c1")
        self.assertEqual(snap["volume_size"], real.VOLUME_SIZE)
        self.assertEqual(snap["originating_machine"], "eternal")
        self.assertEqual(snap["service_machine"], "eternal")
        self.assertEqual(snap["context_name"], "application rollback")
        self.assertEqual(snap["attribute_flag_names"],
                         ["persistent", "no auto release", "differential",
                          "auto recovered"])

    def test_every_byte_as_libvshadow_reads_it(self):
        for index, want in enumerate(reversed(real.SNAPSHOTS)):
            reader = vss.open_snapshot(self.image, index)
            self.assertEqual(reader.size, real.VOLUME_SIZE)
            h = hashlib.sha256()
            for offset in range(0, reader.size, 1 << 20):
                h.update(reader.read_at(offset, 1 << 20))
            self.assertEqual(h.hexdigest(), want)
            self.assertEqual(reader.findings, [])


class Addressed(unittest.TestCase):
    """Every sector of the volume holds its own offset, so what is read says
    where it came from."""

    BLOCKS = 64

    def volume(self, *stores, **kw):
        img = addressed(self.BLOCKS * BLOCK)
        self.where, self.catalog = build.add_stores(img, stores, 32 * BLOCK,
                                                    **kw)
        self.img = img
        return BytesImage(bytes(img))

    def source(self, reader, block, chunk=0):
        """The block (and chunk) the content at block/chunk came from, or
        None for zeros."""
        data = reader.read_at(block * BLOCK + chunk * SUB, SUB)
        self.assertEqual(len(data), SUB)
        if data == bytes(SUB):
            return None
        offset = struct.unpack_from("<Q", data)[0]
        self.assertEqual(data, struct.pack("<Q", offset) * 64)
        return offset // BLOCK, offset % BLOCK // SUB

    @staticmethod
    def saved(block, data, relative=0):
        return (block * BLOCK, relative, data * BLOCK, 0, 0)

    @staticmethod
    def forward(block, to):
        return (block * BLOCK, to * BLOCK, 0, build.FORWARDER, 0)

    @staticmethod
    def overlay(block, data, bitmap, first=True):
        return (block * BLOCK, 0 if first else 1, data * BLOCK,
                build.OVERLAY, bitmap)


class Layered(Addressed):
    """How stores combine."""

    def test_an_older_snapshot_is_read_through_the_newer_ones(self):
        vol = self.volume(build.Store([self.saved(5, 20)]),
                          build.Store([self.saved(5, 21), self.saved(6, 22)]))
        new, old = (vss.open_snapshot(vol, i) for i in (0, 1))
        self.assertEqual(self.source(new, 5), (21, 0))
        self.assertEqual(self.source(new, 6), (22, 0))
        self.assertEqual(self.source(old, 5), (20, 0))
        self.assertEqual(self.source(old, 6), (22, 0))
        self.assertEqual(self.source(old, 7), (7, 0))

    def test_reads_at_any_offset_and_length_agree(self):
        vol = self.volume(
            build.Store([self.saved(5, 20), self.overlay(6, 23, 0xF0F0)]),
            build.Store([self.saved(6, 21), self.saved(7, 22)],
                        unused=[9, 10]))
        for index in (0, 1):
            reader = vss.open_snapshot(vol, index)
            whole = b"".join(reader.read_at(o, SUB)
                             for o in range(0, reader.size, SUB))
            for start, length in ((0, reader.size), (5 * BLOCK - 3, 7),
                                  (6 * BLOCK + 2000, 3 * BLOCK + 77),
                                  (9 * BLOCK - 100, 2 * BLOCK + 200),
                                  (reader.size - 5, 500)):
                self.assertEqual(reader.read_at(start, length),
                                 whole[start:start + length])
            self.assertEqual(reader.read_at(reader.size, 1), b"")
            self.assertEqual(reader.read_at(-1, 1), b"")

    def test_an_overlay_shows_in_its_own_snapshot_alone(self):
        vol = self.volume(
            build.Store([]),
            build.Store([self.saved(5, 20), self.overlay(5, 21, 0b0110),
                         self.overlay(5, 21, 0b1000, first=False),
                         self.overlay(6, 22, 1)]))
        new, old = (vss.open_snapshot(vol, i) for i in (0, 1))
        self.assertEqual([self.source(new, 5, c) for c in range(5)],
                         [(20, 0), (21, 1), (21, 2), (21, 3), (20, 4)])
        self.assertEqual([self.source(new, 6, c) for c in range(2)],
                         [(22, 0), (6, 1)])
        self.assertEqual([self.source(old, 5, c) for c in range(5)],
                         [(20, c) for c in range(5)])
        self.assertEqual(self.source(old, 6), (6, 0))

    def test_an_overlay_stays_when_the_block_is_saved_after_it(self):
        vol = self.volume(build.Store([self.overlay(5, 21, 1),
                                       self.saved(5, 20)]))
        reader = vss.open_snapshot(vol, 0)
        self.assertEqual(self.source(reader, 5), (21, 0))
        self.assertEqual(self.source(reader, 5, 1), (20, 1))

    def test_a_moved_block_is_followed(self):
        # 5 was moved to 8; in the newer store 8 was then saved.
        vol = self.volume(build.Store([self.forward(5, 8)]),
                          build.Store([self.saved(8, 20)]))
        self.assertEqual(self.source(vss.open_snapshot(vol, 1), 5), (20, 0))
        vol = self.volume(build.Store([self.forward(5, 8)]))
        self.assertEqual(self.source(vss.open_snapshot(vol, 0), 5), (8, 0))

    def test_a_moved_block_saved_later_belongs_to_where_it_came_from(self):
        vol = self.volume(build.Store([self.forward(5, 8),
                                       self.saved(8, 20)]))
        reader = vss.open_snapshot(vol, 0)
        self.assertEqual(self.source(reader, 5), (20, 0))
        self.assertEqual(self.source(reader, 8), (8, 0))

    def test_a_block_moved_there_and_back_did_not_change(self):
        vol = self.volume(build.Store([self.forward(5, 8),
                                       self.forward(8, 5)]))
        self.assertEqual(self.source(vss.open_snapshot(vol, 0), 5), (8, 0))

    def test_descriptors_marked_not_used_are_left_out(self):
        vol = self.volume(build.Store(
            [(5 * BLOCK, 0, 20 * BLOCK, build.NOT_USED, 0)]))
        self.assertEqual(self.source(vss.open_snapshot(vol, 0), 5), (5, 0))

    def test_space_unused_when_the_snapshot_was_made_is_zeros(self):
        # Only the newest snapshot says so, and only where the bitmap of the
        # one before it, if there is one, says the same.
        vol = self.volume(build.Store([], unused=[5]),
                          build.Store([self.saved(6, 20)], unused=[5, 6, 7],
                                      previous=[5, 6]))
        new, old = (vss.open_snapshot(vol, i) for i in (0, 1))
        self.assertIsNone(self.source(new, 5))
        self.assertEqual(self.source(new, 6), (20, 0))
        self.assertEqual(self.source(new, 7), (7, 0))
        self.assertEqual(self.source(old, 5), (5, 0))

    def test_what_was_not_kept_is_counted(self):
        bitmap = b"\x02"        # block 1 was not to be kept
        for index, kept, want in ((0, {}, 100), (0, {1: 0}, 0), (1, {}, 100)):
            store = mock.Mock(blocks=kept, reverse={})
            reader = vss.SnapshotReader(
                BytesImage(bytes(4 * vss.BLOCK_SIZE)), [store] * (index + 1),
                4 * vss.BLOCK_SIZE)
            self.assertEqual(reader.not_kept(0, 4 * vss.BLOCK_SIZE), 0)
            reader.skipped = (bitmap, None)
            self.assertEqual(reader.not_kept(vss.BLOCK_SIZE - 50, 150), want)

    def test_a_long_block_list_is_read_to_its_end(self):
        rows = [self.saved(5, 20)] * (2 * build.DESCRIPTORS)
        vol = self.volume(build.Store(rows + [self.saved(6, 21)]))
        self.assertEqual(len(self.where[0]["lists"]), 3)
        self.assertEqual(self.source(vss.open_snapshot(vol, 0), 6), (21, 0))

    def test_a_catalog_out_of_order_with_unused_entries(self):
        vol = self.volume(*[build.Store([self.saved(5, 20 + i)])
                            for i in range(4)], scattered=True)
        report = vss.snapshots(vol)
        self.assertEqual([s["id"] for s in report["snapshots"]],
                         [str(build.store_id(i)) for i in (3, 2, 1, 0)])
        self.assertEqual([self.source(vss.open_snapshot(vol, i), 5)
                          for i in range(4)],
                         [(23, 0), (22, 0), (21, 0), (20, 0)])


class Damaged(Addressed):
    """What cannot be read is said, and later data is never shown as old."""

    def two(self):
        self.volume(build.Store([self.saved(5, 20)]),
                    build.Store([self.saved(6, 21)] * 600))
        return self.img

    def test_a_damaged_newer_store_closes_the_older_snapshot_too(self):
        img = self.two()
        at = self.where[1]["lists"][0]
        img[at:at + 16] = bytes(16)
        report = vss.snapshots(BytesImage(bytes(img)))
        new, old = report["snapshots"]
        self.assertIn("no shadow copy identifier", new["unsupported"])
        self.assertIn("newer shadow copy", old["unsupported"])
        for index in (0, 1):
            with self.assertRaises(ValueError):
                vss.open_snapshot(BytesImage(bytes(img)), index)

    def test_a_block_list_cut_short_is_refused(self):
        img = self.two()
        at = self.where[1]["lists"][1]
        img[at + 20] = 9
        vol = BytesImage(bytes(img))
        self.assertNotIn("unsupported", vss.snapshots(vol)["snapshots"][0])
        for index in (0, 1):
            with self.assertRaises(vss.DamagedStore):
                vss.open_snapshot(vol, index)

    def test_a_block_list_that_loops_is_refused(self):
        img = self.two()
        first, second = self.where[1]["lists"]
        struct.pack_into("<Q", img, second + 40, first)
        with self.assertRaises(vss.DamagedStore):
            vss.open_snapshot(BytesImage(bytes(img)), 0)

    def test_a_damaged_catalog_is_reported(self):
        img = self.two()
        img[self.catalog:self.catalog + 16] = bytes(16)
        report = vss.snapshots(BytesImage(bytes(img)))
        self.assertTrue(report["present"])
        self.assertEqual(report["snapshots"], [])
        self.assertIn("damaged", report["findings"][0])
        self.assertNotIn("note", report)

    def test_a_snapshot_with_no_place_is_listed_with_the_reason(self):
        vol = self.volume(build.Store([self.saved(5, 20)]),
                          build.Store([], located=False))
        new, old = vss.snapshots(vol)["snapshots"]
        self.assertIn("does not say where", new["unsupported"])
        self.assertIn("newer shadow copy", old["unsupported"])

    def test_a_damaged_header_costs_only_what_it_says(self):
        img = self.two()
        at = self.where[1]["header"]
        img[at:at + 16] = bytes(16)
        vol = BytesImage(bytes(img))
        report = vss.snapshots(vol)
        self.assertEqual(len(report["findings"]), 1)
        self.assertNotIn("originating_machine", report["snapshots"][0])
        self.assertEqual(self.source(vss.open_snapshot(vol, 0), 6), (21, 0))

    def test_a_copy_outside_the_volume_is_zeros_and_said(self):
        vol = self.volume(build.Store([self.saved(5, 900)]))
        reader = vss.open_snapshot(vol, 0)
        self.assertIsNone(self.source(reader, 5))
        self.assertIn("could not be read", reader.findings[0])

    def test_an_impossible_volume_size_is_said(self):
        vol = self.volume(build.Store([], size=1 << 50))
        reader = vss.open_snapshot(vol, 0)
        self.assertEqual(reader.size, vol.size)
        self.assertIn("volume size", reader.findings[0])

    def test_no_catalog_means_no_shadow_copies(self):
        img = self.two()
        struct.pack_into("<Q", img, 0x1E00 + 48, 0)
        report = vss.snapshots(BytesImage(bytes(img)))
        self.assertTrue(report["present"])
        self.assertEqual(report["snapshots"], [])
        self.assertIn("holds none", report["note"])


class Strings(unittest.TestCase):

    def test_machine_names_are_sized_in_bytes(self):
        for machine, service in (("SNAPBOX", "SNAPSRV"), ("", "SNAPSRV"),
                                 ("a", "")):
            hdr = vss.read_store_header(
                BytesImage(build.store_header(0, 0, machine, service)), 0)
            self.assertEqual(hdr["originating_machine"], machine or None)
            self.assertEqual(hdr["service_machine"], service or None)


class SnapshotTree(unittest.TestCase):

    def test_files_read_through_a_snapshot(self):
        disk = BytesImage(build.build_vss_disk())
        for index in (0, 1):
            reader = vss.open_snapshot(disk, index)
            fs = ntfs.open_fs(reader)
            root = {e["name"]: e for e in fs.listdir()}
            self.assertEqual(fs.read_file(root["hello.txt"]),
                             b"Hello, NTFS!\n")
            self.assertEqual(fs.read_range(root["big.bin"], 0, 1024),
                             build.pattern(1024, build.NEW_SEED))
        self.assertEqual(reader.read_at(0x100, 16),
                         build.pattern(16, build.OLD_SEED))
        reader.seek(0x100)
        self.assertEqual(reader.read(4), build.pattern(16, build.OLD_SEED)[:4])
        self.assertEqual(reader.tell(), 0x104)


class SnapshotFsIntegration(unittest.TestCase):
    """Session.snapshot_fs(): caching, error paths and end-to-end reads."""

    def _session_with_image(self, data):
        import tempfile
        from engine.server import Session
        dirpath = tempfile.mkdtemp(prefix="strata-vss-test-")
        path = os.path.join(dirpath, "vss.img")
        with open(path, "wb") as fh:
            fh.write(data)
        try:
            sess = Session()
            sess.open(path)
            return sess, dirpath
        except Exception:
            import shutil
            shutil.rmtree(dirpath, ignore_errors=True)
            raise

    def test_snapshot_fs_reads_redirected_bytes(self):
        from engine.server import Session
        import shutil
        import tempfile
        dirpath = tempfile.mkdtemp(prefix="strata-vss-test-")
        path = os.path.join(dirpath, "vss.img")
        with open(path, "wb") as fh:
            fh.write(build.build_vss_disk())
        try:
            sess = Session()
            sess.open(path)
            fs = sess.snapshot_fs(0, 0)
            root = {e["name"]: e for e in fs.listdir()}
            data = fs.read_range(root["big.bin"], 0, 1024)
            self.assertEqual(data, build.pattern(1024, build.NEW_SEED))
            # Cached: a second call returns the same object.
            self.assertIs(sess.snapshot_fs(0, 0), fs)
            # The older snapshot gets it from the newer store.
            older = sess.snapshot_fs(0, 1)
            self.assertIsNot(older, fs)
            data = older.read_range(root["big.bin"], 0, 1024)
            self.assertEqual(data, build.pattern(1024, build.NEW_SEED))
            live = sess.fs(0).read_range(root["big.bin"], 0, 1024)
            self.assertNotEqual(live, data)
        finally:
            shutil.rmtree(dirpath, ignore_errors=True)

    def test_bad_index_raises(self):
        from engine.server import Session
        import shutil
        import tempfile
        dirpath = tempfile.mkdtemp(prefix="strata-vss-test-")
        path = os.path.join(dirpath, "vss.img")
        with open(path, "wb") as fh:
            fh.write(build.build_vss_disk())
        try:
            sess = Session()
            sess.open(path)
            with self.assertRaises(ValueError) as ctx:
                sess.snapshot_fs(0, 5)
            self.assertIn("No such shadow copy", str(ctx.exception))
        finally:
            shutil.rmtree(dirpath, ignore_errors=True)

    def test_volume_without_snapshots_raises(self):
        from engine.server import Session
        import shutil
        import tempfile
        dirpath = tempfile.mkdtemp(prefix="strata-vss-test-")
        path = os.path.join(dirpath, "plain.img")
        with open(path, "wb") as fh:
            fh.write(build.build_ntfs())
        try:
            sess = Session()
            sess.open(path)
            with self.assertRaises(ValueError) as ctx:
                sess.snapshot_fs(0, 0)
            self.assertIn("No shadow copies", str(ctx.exception))
        finally:
            shutil.rmtree(dirpath, ignore_errors=True)


class _ExportFakeHandler:
    """Just enough of engine.server.Handler to drive _api_post directly: a
    real Session (not a mock -- the whole point is exercising the real
    snapshot_fs() ValueError path) and a _send() that records what was
    sent instead of writing to a socket."""

    def __init__(self, session):
        self._sess = session
        self.sent = None

    def _session(self):
        return self._sess

    def _send(self, code, body, ctype="application/json"):
        self.sent = (code, body)
        return None


class ExportEndpointsSnapshotErrors(unittest.TestCase):
    """Regression: /api/export/file and /api/export/folder called
    snapshot_fs() unguarded, unlike every other snapshot-aware endpoint
    (/api/dir, /api/stat, /api/preview), so a bad snapshot index fell
    through to the generic top-level exception handler -- a 500 with a
    server-side traceback -- instead of the same clean 400 the rest of
    the feature gives."""

    def setUp(self):
        import shutil
        import tempfile
        from engine.server import Session
        self.dirpath = tempfile.mkdtemp(prefix="strata-vss-export-test-")
        self.addCleanup(shutil.rmtree, self.dirpath, ignore_errors=True)
        path = os.path.join(self.dirpath, "vss.img")
        with open(path, "wb") as fh:
            fh.write(build.build_vss_disk())
        self.sess = Session()
        self.sess.open(path)

    def test_export_file_with_a_bad_snapshot_index_is_a_clean_400(self):
        fh = _ExportFakeHandler(self.sess)
        server.Handler._api_post(fh, "/api/export/file",
                                 {"part": 0, "snap": 5, "entry": {}})
        self.assertEqual(fh.sent[0], 400)
        self.assertIn("No such shadow copy", fh.sent[1]["error"])

    def test_export_folder_with_a_bad_snapshot_index_is_a_clean_400(self):
        fh = _ExportFakeHandler(self.sess)
        server.Handler._api_post(
            fh, "/api/export/folder",
            {"part": 0, "snap": 5, "entry": {"is_dir": True, "path": "/x"}})
        self.assertEqual(fh.sent[0], 400)
        self.assertIn("No such shadow copy", fh.sent[1]["error"])


class FuzzLoop(unittest.TestCase):
    """Deterministic slice of tests/fuzz.py's vss target: mutated carrier
    disks must never escape the parser with anything but a clean error."""

    def test_mutated_disks_stay_clean(self):
        import random
        import fuzz
        clean = (ValueError, MemoryError)
        seed = build.build_vss_disk()
        for case in range(40):
            data = fuzz.mutate(seed, random.Random(case))
            try:
                fuzz.run_vss(data)
            except clean:
                pass


if __name__ == "__main__":
    unittest.main()