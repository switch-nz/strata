"""A deleted file whose space is an existing file's now: its name and dates
are kept, and what is there is not given as its content."""

import copy
import csv
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import imagebuild_ext4                                           # noqa: E402
import imagebuild_fat                                            # noqa: E402
import imagebuild_ntfs as ntfsbuild                              # noqa: E402
import test_index_api                                            # noqa: E402
from engine import filesearch, server                            # noqa: E402
from engine.fs import extgone, ntfs, reused                      # noqa: E402

C, R = ntfsbuild.CLUSTER, ntfsbuild.RECORD
OTHERS = "belongs to other files now"


class Bytes:
    bytes_per_sector = 512

    def __init__(self, data):
        self.data, self.size = bytes(data), len(data)

    def read_at(self, off, n):
        return self.data[off:off + n] if off >= 0 else b""


def files(fs):
    return {e["path"]: e for e in filesearch.collect(
        fs, server._root_node(fs)) if not e["is_dir"]}


class Owners(unittest.TestCase):

    def test_who_has_a_place(self):
        o = reused.Owners([(0, 100, "long"), (10, 20, "a"), (30, 40, "b"),
                           (120, 130, "c")])
        self.assertEqual(o.covering(35, 60), ["b", "long"])
        self.assertEqual(o.covering(0, 100), ["long"])
        self.assertIsNone(o.covering(90, 101))
        self.assertIsNone(o.covering(100, 121))
        self.assertEqual(o.covering(121, 130), ["c"])
        self.assertIsNone(reused.Owners([]).covering(0, 1))


class Volumes(unittest.TestCase):

    def refused(self, fs, e, owner=""):
        for read in (lambda: fs.read_file(e), lambda: fs.read_file(e, 5),
                     lambda: fs.read_range(e, 1, 5)):
            with self.assertRaisesRegex(reused.AnothersContent, OTHERS) as c:
                read()
            self.assertIn(owner, str(c.exception))
        info = fs.stat(e)
        self.assertIn(OTHERS, info["recovery"])
        self.assertIn("are the deleted file's own", info["recovery"])
        self.assertTrue(info["runs"])       # where it was is still said
        self.assertNotIn("slack", info)

    def ntfs(self, free=False):
        """deleted.txt gets the runs of big.bin, which still exists."""
        data = bytearray(ntfsbuild.build_ntfs())
        at = ntfsbuild.MFT_LCN * C
        big, gone = (at + ntfsbuild.REC[k] * R for k in ("big", "deleted"))
        data[gone:gone + R] = data[big:big + R]
        data[gone + 22] &= 0xFE
        fs = ntfs.NtfsFS(Bytes(data))
        if free:
            fs._all_used = lambda runs: False
        return fs, {"mft": ntfsbuild.REC["deleted"], "name": "big.bin",
                    "path": "/big.bin", "is_dir": False, "deleted": True,
                    "size": len(ntfsbuild.big_content())}

    def test_ntfs(self):
        fs, e = self.ntfs()
        with mock.patch.object(fs, "_all_used", return_value=True):
            self.refused(fs, e, "/big.bin")
            # A bare handle is enough, and the existing file is still read.
            self.assertRaises(ValueError, fs.read_file, {"mft": e["mft"]})
            self.assertEqual(fs.read_file({"mft": ntfsbuild.REC["big"]}),
                             ntfsbuild.big_content())

    def test_ntfs_that_has_the_clusters_as_free(self):
        fs, e = self.ntfs(free=True)
        self.assertEqual(fs.read_file(e), ntfsbuild.big_content())
        self.assertIn("may have been reallocated", fs.stat(e)["recovery"])

    def test_ntfs_partly(self):
        fs, e = self.ntfs()
        with mock.patch.object(fs, "_all_used", return_value=True):
            fs._owned = lambda: [(0, 4 * C, 0)]
            self.assertEqual(len(fs.read_file(e)), e["size"])

    def test_the_map_of_clusters_is_read(self):
        fs = ntfs.NtfsFS(Bytes(ntfsbuild.build_ntfs()))
        runs = lambda at, n: [{"cluster": at, "clusters": n}]  # noqa: E731
        bits = bytes([0b11110000, 0xFF, 0b00000001])
        rec = mock.Mock(data_attrs=lambda: [mock.Mock(**{"name": ""})])
        rec.data_attrs()[0].name = ""
        attr = mock.Mock()
        attr.name = ""
        rec.data_attrs = lambda: [attr]
        fs.record = lambda n: rec
        fs.read_attr_range = lambda a, off, n: bits[off:off + n]
        for at, n, want in ((4, 13, True), (3, 2, False), (4, 1, True),
                            (16, 1, True), (16, 2, False), (24, 1, False)):
            self.assertEqual(fs._all_used(runs(at, n)), want, (at, n))

    def test_fat_and_exfat(self):
        for data in (imagebuild_fat.build_fat(12), imagebuild_fat.build_fat(),
                     imagebuild_fat.build_fat(32),
                     imagebuild_fat.build_exfat()):
            fs = ntfs.open_fs(Bytes(data))
            with self.subTest(fs.name):
                self.assertFalse([p for p, e in files(fs).items()
                                  if reused.whole(fs, e)])
                live = max((e for e in files(fs).values()
                            if not e["deleted"] and sum(
                                r["length"] for r in fs.stat(e).get(
                                    "runs") or ()) >= e["size"]),
                           key=lambda e: e["size"])
                want = fs.read_file(live)
                gone = dict(live, deleted=True, path="/gone", id="x",
                            created="2001-01-01T00:00:00Z",
                            modified="2001-01-02T00:00:00Z")
                if fs.name != "exFAT":
                    # A deleted file is read as one piece on FAT.
                    n = fs._clusters(live)
                    if n != list(range(n[0], n[0] + len(n))):
                        gone["size"] = fs.cluster_size
                self.refused(fs, gone, live["path"])
                # Moved to another folder: the dates are the same.
                for same in ({"created": live["created"]},
                             {"modified": live["modified"]},
                             {"created": None, "modified": None,
                              "size": live["size"]}):
                    if not any(same.values()):
                        continue        # one without a date of creation
                    got = fs.read_file(dict(gone, path=str(same), **same))
                    self.assertEqual(got[:9], want[:9])
                # An existing file is not looked up at all.
                self.assertEqual(fs.read_file(live), want)

    def test_ext4(self):
        fs = ntfs.open_fs(Bytes(imagebuild_ext4.build_ext4()))
        live = max((e for e in files(fs).values() if not e["deleted"]
                    and fs.stat(e).get("runs")), key=lambda e: e["size"])
        want = fs.read_file(live)
        self.assertTrue(want)
        ino = copy.copy(fs.inode(live["inode"]))
        ino.origin = {"where": extgone.ON_DISK, "sequence": 1}
        spans = fs.allocated_extents()
        with mock.patch.object(fs, "inode", return_value=ino), \
                mock.patch.object(fs, "allocated_extents",
                                  return_value=spans), \
                mock.patch.object(fs.gone, "in_use", return_value=(4, 4)):
            self.refused(fs, dict(live, deleted=True))
        self.assertEqual(fs.read_file(live), want)


class Exported(test_index_api.Api):

    def test_name_and_dates_are_in_the_manifest(self):
        # The session of this test's own client.
        s = next(rec["session"]
                 for rec in list(server.REGISTRY._sessions.values())
                 if rec["session"].current is not None and
                 rec["session"].current.path.startswith(self.dir))
        s.pin()
        part = next(p["offset"] for p in s.current.volumes["partitions"]
                    if p.get("allocated"))
        fs = s.fs(part)
        live = max((e for e in files(fs).values() if not e["deleted"]),
                   key=lambda e: e["size"])
        gone = dict(live, deleted=True, path="/gone.txt", id="x",
                    size=fs.cluster_size, created="2001-01-01T00:00:00Z",
                    modified="2001-01-02T00:00:00Z")
        out = os.path.join(self.dir, "out")
        code, r = self.call("export/file",
                            {"part": part, "entry": gone, "dir": out})
        self.assertEqual((code, r["reused"]), (400, True))
        self.assertEqual(os.listdir(out), ["manifest.csv"])
        with open(os.path.join(out, "manifest.csv"), newline="",
                  encoding="utf-8") as f:
            row, = csv.DictReader(f)
        self.assertEqual((row["source"], row["deleted"], row["modified"],
                          row["sha256"], row["exported_to"]),
                         ("/gone.txt", "True", gone["modified"], "", ""))
        self.assertIn(OTHERS, row["note"])
        from engine import hashing
        failures = []
        self.assertEqual(hashing.hash_many(fs, [gone], failures=failures), [])
        self.assertIn(OTHERS, failures[0]["error"])


if __name__ == "__main__":
    unittest.main()
