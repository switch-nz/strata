"""ZFS, on small pools made in memory. Real ones, made by OpenZFS and compared
with what Linux says of them, are in crosscheck_knownzfs.py."""

import base64
import os
import struct
import sys
import threading
import unittest
import zlib
from unittest import mock

import imagebuild_zfs as build
from imagebuild_zfs import CONTENT
from engine import volume
from engine.fs import ntfs, zfs, zfsacl, zfsfree, zpool


class Bytes(object):
    bytes_per_sector = 512

    def __init__(self, data):
        self.data, self.size = data, len(data)

    def read_at(self, at, n):
        return self.data[at:at + n]


def mount(data):
    return ntfs.open_fs(Bytes(data))


def named(fs, node=None):
    return {e["name"]: e for e in fs.listdir(node)}


class Reading(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fs = mount(build.build())
        cls.root = named(cls.fs)

    def test_volume(self):
        info = self.fs.info()
        self.assertEqual((info["type"], info["label"], info["uuid"]),
                         ("ZFS", "tank", str(build.GUID)))
        self.assertEqual((info["layout"], info["hostname"],
                          info["device_path"]), ("mirror", "lab",
                                                 "/dev/sd11"))
        self.assertTrue(info["clean"])
        self.assertEqual(info["features_unknown"], [])
        self.assertEqual(info["last_written"], "2023-11-14T22:13:20Z")
        part = volume.scan(self.fs.source)["partitions"][0]
        self.assertEqual((part["detected"], part["label"],
                          part.get("note")), ("ZFS", "tank", None))

    def test_made_by_freebsd_makefs(self):
        # Its label starts with "txg" where ZFS's own starts with "version".
        # FreeBSD's published virtual machine disks are made with it.
        write = build.nvlist

        def other_order(values):
            if "txg" in values:
                values = dict([("txg", values["txg"])] + [
                    x for x in values.items() if x[0] != "txg"])
            return write(values)
        with mock.patch.object(build, "nvlist", other_order):
            source = Bytes(build.build())
        self.assertEqual(source.data[(16 << 10) + 24:][:3], b"txg")
        part = volume.scan(source)["partitions"][0]
        self.assertEqual((part["detected"], part["label"]), ("ZFS", "tank"))
        self.assertEqual(set(named(ntfs.open_fs(source))), set(self.root))

    def test_datasets(self):
        rows = {d["name"]: d for d in self.fs.info()["datasets"]}
        self.assertEqual(sorted(rows), ["tank", "tank/child", "tank/disk",
                                        "tank/secret"])
        self.assertEqual(rows["tank"]["mountpoint"], "/srv")
        self.assertEqual([s["name"] for s in rows["tank"]["snapshots"]],
                         ["monday"])
        self.assertEqual(rows["tank/disk"]["kind"], "volume")
        self.assertTrue(rows["tank/secret"]["encrypted"])

    def test_listing(self):
        self.assertEqual(set(self.root), {
            ".zfs", "child", "copies.bin", "disk", "far.bin", "folder",
            "holes.bin", "large.bin", "link", "lost.txt", "pieces.bin",
            "plain.txt", "secret", "tiny.txt"})
        e = self.root["plain.txt"]
        self.assertEqual((e["type"], e["number"], e["size"], e["mode"],
                          e["uid"], e["gid"], e["links"]), (
            "file", 40, len(CONTENT["plain"]), "-rw-r--r--", 1000, 100, 1))
        self.assertEqual((e["accessed"], e["modified"], e["changed"],
                          e["created"]), tuple(
            "2023-11-14T22:13:2%d.123456Z" % i for i in range(4)))
        self.assertEqual(set(named(self.fs, self.root["folder"]["inode"])),
                         {"inside.txt"})

    def test_content(self):
        for name, want in (
                ("plain.txt", CONTENT["plain"]),
                ("large.bin", CONTENT["large"]),
                ("tiny.txt", CONTENT["tiny"]),
                ("pieces.bin", CONTENT["plain"][:8192]),
                ("copies.bin", CONTENT["plain"][:4096]),
                ("link", b"to/" + b"x" * 57),
                ("disk", CONTENT["plain"][:16384].ljust(16384, b"\0")),
                ("holes.bin", (bytes(8192) + CONTENT["plain"][:4096]).ljust(
                    30000, b"\0"))):
            with self.subTest(name):
                e = self.root[name]
                self.assertEqual(self.fs.read_file(e), want)
                self.assertEqual(self.fs.read_range(e, 11, 5000),
                                 want[11:5011])
                self.assertEqual(self.fs.read_file(e, 7), want[:7])

    def test_places(self):
        def info(name):
            return self.fs.stat(self.root[name])
        got = info("plain.txt")
        self.assertIn("gzip", got["note"])
        self.assertTrue(got["runs_compressed"])
        r = got["runs"][0]
        self.assertEqual(self.fs.source.read_at(r["offset"], 1), b"x")
        self.assertEqual(info("tiny.txt")["mapping"], "inline")
        self.assertNotIn("runs", info("tiny.txt"))
        self.assertEqual([(r["sparse"], r["length"]) for r in
                          info("holes.bin")["runs"]],
                         [(True, 8192), (False, 4096), (True, 17920)])
        self.assertEqual(sum(r["length"] for r in
                             info("pieces.bin")["runs"]), 8192)
        for name in ("large.bin", "pieces.bin"):
            data = b"".join(self.fs.source.read_at(r["offset"], r["used"])
                            for r in info(name)["runs"])
            self.assertEqual(data, self.fs.read_file(self.root[name]))

    def test_attributes(self):
        def attrs(name):
            return {a["name"]: base64.b64decode(a["value"]) for a in
                    self.fs.stat(self.root[name])["xattrs"]}
        self.assertEqual(attrs("plain.txt"), {"user.dir": b"v" * 700})
        self.assertEqual(attrs("large.bin"), {"user.inline": b"small",
                                              "user.none": b""})

    def test_access_list(self):
        got = self.fs.stat(self.root["large.bin"])["access"]
        self.assertEqual([(a["type"], a["who"], a["rights"], a["applies"])
                          for a in got], [
            ("allow", "owner", "full control", ""),
            ("deny", "user 1001 of domain 1", "write", ""),
            ("allow", "group 545", "read, execute, read attributes, read "
             "named attributes, read access list, synchronise",
             "files inherit it, folders inherit it"),
            ("audit", "user 0", "delete", "when it fails")])
        self.assertNotIn("access", self.fs.stat(self.root["plain.txt"]))
        with self.assertRaises(ValueError):
            zfsacl.entries(build.ACL[:-1], 4)
        # With the two GUIDs that directory services add.
        more = struct.pack("<HHIQ32x", 5, 0, 1, 7) + build.ACL
        self.assertEqual([a["who"] for a in zfsacl.entries(more, 2)],
                         ["user 7", "owner"])

    def test_access_list_before_version_5(self):
        fs = mount(build.build(True))
        root = named(fs)
        for name in ("large.bin", "tiny.txt"):
            self.assertEqual(len(fs.stat(root[name])["access"]), 4, name)

    def test_child_and_snapshot(self):
        # The folder it is mounted on is empty, and is not shown as well.
        kids = named(self.fs, self.root["child"]["inode"])
        self.assertEqual(self.fs.read_file(kids["in-child.txt"]), b"child")
        self.assertEqual(kids["in-child.txt"]["dataset"], "tank/child")
        at = self.root[".zfs"]
        for name in ("snapshot", "monday"):
            at = named(self.fs, at["inode"])[name]
        self.assertEqual(at["dataset"], "tank@monday")
        self.assertEqual(self.fs.read_file(named(
            self.fs, at["inode"])["in-child.txt"]), b"child")
        # A node is enough, in a reader that has not listed anything.
        fresh = mount(self.fs.source.data)
        self.assertEqual(set(named(fresh, at["inode"])), {"in-child.txt"})

    def test_what_cannot_be_read(self):
        e = self.root["secret"]
        self.assertEqual(self.fs.listdir(e["inode"]), [])
        self.assertIn("encrypted", self.fs.stat(e)["note"])
        e = self.root["lost.txt"]
        self.assertLess(e["inode"], 0)
        self.assertRaisesRegex(ValueError, "record of the file itself",
                               self.fs.read_file, e)
        self.assertIn("cannot be read", self.fs.stat(e)["recovery"])
        e = self.root["far.bin"]
        self.assertRaisesRegex(ValueError, "another device",
                               self.fs.read_file, e)
        self.assertIn("not on this device", self.fs.stat(e)["note"])

    def test_space(self):
        base = build.START
        for shift in (9, 12):
            fs = mount(build.build(ashift=shift))
            self.assertEqual(fs.allocated_extents(), [(0, base)] + [
                (base + (a << shift), base + (b << shift)) for a, b in (
                    (100, 120), (130, 200), (504, 516), (700, 702))])


class Forms(unittest.TestCase):
    def test_file_systems_before_version_5(self):
        fs = mount(build.build(old=True))
        root = named(fs)
        e = root["plain.txt"]
        self.assertEqual((e["mode"], e["uid"], e["modified"]), (
            "-rw-r--r--", 1000, "2023-11-14T22:13:21.123456Z"))
        for name in ("plain", "large"):
            e = root[{"plain": "plain.txt", "large": "large.bin"}[name]]
            self.assertEqual(fs.read_file(e), CONTENT[name])
        self.assertEqual(fs.read_file(root["link"]), b"to/" + b"x" * 57)

    def test_files_in_the_log(self):
        fs = mount(build.build(state=0, log=True))
        # The one that is locked keeps what it has.
        self.assertEqual(fs.waiting(), ["tank/secret"])
        self.assertEqual(list(fs.replayed()), ["tank/child"])
        self.assertIs(fs.clean(), False)
        note = volume.scan(fs.source)["partitions"][0]["note"]
        self.assertIn("replayed the log in memory", note)
        self.assertIn("tank/secret", note)
        fs = mount(build.build(state=0))
        self.assertEqual((fs.waiting(), fs.replayed()), ([], {}))

    def test_one_of_several_devices(self):
        fs = mount(build.build(device=1, children=3))
        self.assertIn("3 devices", volume.scan(fs.source)["partitions"][0][
            "note"])
        self.assertEqual(fs.read_file(named(fs)["plain.txt"]),
                         CONTENT["plain"])

    def test_raidz(self):
        data = build.build(tree={"type": "raidz", "id": 0, "guid": 7,
                                 "ashift": 9, "children": [{}, {}, {}]})
        self.assertRaisesRegex(ValueError, "one of 3 devices.*RAID-Z", mount,
                               data)
        part = volume.scan(Bytes(data))["partitions"][0]
        self.assertEqual(part["detected"], "ZFS")
        self.assertIn("RAID-Z", part["note"])

    def test_an_older_state_when_the_newest_is_damaged(self):
        fs = mount(build.build(txgs=(build.TXG, build.TXG + 1)))
        self.assertEqual(fs.pool.txg, build.TXG)
        self.assertIn("a little earlier", volume.scan(fs.source)[
            "partitions"][0]["note"])

    def test_first_labels_gone(self):
        data = bytearray(build.build())
        data[:build.LABEL] = bytes(build.LABEL)
        self.assertEqual(mount(bytes(data)).info()["label"], "tank")


class Deleted(unittest.TestCase):
    NAMES = ("plain.txt", "large.bin", "folder")

    def check(self, old):
        data = build.build(old, drop=self.NAMES)
        fs = mount(data)
        root = {e["name"]: e for e in fs.listdir()}
        self.assertEqual({n for n, e in root.items() if e["deleted"]},
                         set(self.NAMES) | {"was"})
        for name in ("plain", "large"):
            e = root[{"plain": "plain.txt", "large": "large.bin"}[name]]
            self.assertEqual(fs.read_file(e), CONTENT[name])
            info = fs.stat(e)
            self.assertIn("exactly as it was", info["recovery"])
            self.assertIn("of 2023-11-14T22:13:19Z (transaction 49). It was "
                          "deleted after that and before 2023-11-14T22:13:20Z",
                          info["recovery"])
            self.assertEqual((e["number"], e["uid"]), (
                {"plain": 40, "large": 41}[name], 1000))
        inside = fs.listdir(root["folder"]["inode"], "/folder")
        self.assertEqual([(e["path"], e["deleted"]) for e in inside],
                         [("/folder/inside.txt", True)])
        self.assertEqual(fs.read_file(inside[0]), b"hello")
        self.assertEqual(fs.info()["earlier_states"], 1)
        self.assertEqual(fs.pool.damaged, 0)
        # A node is enough.
        self.assertEqual(mount(data).read_file(
            {"inode": inside[0]["inode"]}), b"hello")
        return data, fs, root

    def test_files_and_folders(self):
        data, fs, root = self.check(False)
        self.assertEqual({a["name"] for a in fs.stat(root["plain.txt"])[
            "xattrs"]}, {"user.dir"})

    def test_before_version_5(self):
        self.check(True)

    def test_space_used_again(self):
        data = bytearray(build.build(drop=self.NAMES))
        fs = mount(bytes(data))
        run = fs.stat(named(fs)["large.bin"])["runs"][0]
        data[run["offset"] + 20000] ^= 1
        fs = mount(bytes(data))
        e = named(fs)["large.bin"]
        info = fs.stat(e)
        self.assertNotIn("exactly", info["recovery"])
        self.assertIn("of its 30 blocks have been written over",
                      info["recovery"])
        self.assertEqual(info["blocks_reused"], 32)
        self.assertRaises(ValueError, fs.read_file, e)

    def test_datasets_and_snapshots(self):
        fs = mount(build.build(drop=("plain.txt",)))
        root = named(fs)
        at = root["was"]
        self.assertTrue(at["deleted"])
        self.assertIn("earlier state", fs.stat(at)["recovery"])
        e = named(fs, at["inode"])["in-child.txt"]
        self.assertTrue(e["deleted"])
        self.assertEqual(fs.read_file(e), b"child")
        snaps = named(fs, named(fs, root[".zfs"]["inode"])["snapshot"][
            "inode"])
        self.assertEqual({n: e["deleted"] for n, e in snaps.items()},
                         {"monday": False, "sunday": True})

    def test_from_free_space(self):
        for forget in (1, 2):
            fs = mount(build.build(drop=self.NAMES, forget=forget))
            self.assertEqual(fs.pool.states, [])
            root = named(fs)
            gone = {n: e for n, e in root.items() if e["deleted"]}
            self.assertEqual(set(gone), set(self.NAMES))
            for name, want in ("plain.txt", "plain"), ("large.bin", "large"):
                info = fs.stat(gone[name])
                self.assertIn("Found in free space", info["recovery"])
                self.assertIn("exactly as it was", info["recovery"])
                self.assertEqual(fs.read_file(gone[name]), CONTENT[want])
            inside = fs.listdir(gone["folder"]["inode"])
            self.assertEqual([e["name"] for e in inside], ["inside.txt"])
            self.assertEqual(fs.read_file(inside[0]), b"hello")

    def test_a_block_that_only_looks_right(self):
        """Files made in one tick of the clock look the same but for their
        content."""
        fs = mount(build.build())
        find = zfsfree.Finder(fs, zfs.Gone(), {})
        d = fs.top
        raw = fs.pool.read(d.objects.meta, 32 * 512, 32 * 512)
        one = bytearray(16384)
        one[8 * 512:9 * 512] = raw[8 * 512:9 * 512]     # object 40
        self.assertEqual(find._by_live(zlib.compress(one)), (d, 1))
        one[8 * 512 + 64 + 8] ^= 1                      # is elsewhere
        self.assertIsNone(find._by_live(zlib.compress(one)))
        # In another place in the block it is not this file either.
        one = bytearray(16384)
        one[9 * 512:10 * 512] = raw[8 * 512:9 * 512]
        self.assertIsNone(find._by_live(zlib.compress(one)))

    def test_newer_than_the_pool(self):
        """What was being written when the pool stopped was not deleted."""
        fs = mount(build.build(drop=self.NAMES, forget=1))
        fs.pool.txg = 4
        self.assertFalse(any(e["deleted"] for e in fs.listdir()))
        self.assertIn("records of 4 files that are newer", fs.stat(
            {"inode": fs.root_node})["note"])

    def test_not_all_was_searched(self):
        with mock.patch.object(zfsfree, "FREE_READ", 1):
            fs = mount(build.build())
            fs.listdir()
        self.assertIn("Not all of the pool", fs.stat(
            {"inode": fs.root_node})["note"])

    def test_the_rest_is_searched_when_asked(self):
        data = build.build(drop=self.NAMES, forget=2)
        with mock.patch.object(zfsfree, "FREE_READ", 1):
            fs = mount(data)
            self.assertFalse(any(e["deleted"] for e in fs.listdir()))
            left = fs.info()["free_search"]
            self.assertLess(left["searched"], left["free"])
            steps = []
            more = fs.search_free_space(steps.append)
        gone = {e["name"]: e for e in fs.listdir() if e["deleted"]}
        self.assertEqual(set(gone), set(self.NAMES))
        self.assertEqual(more, len(fs.gone.files))
        self.assertEqual(fs.read_file(gone["plain.txt"]), CONTENT["plain"])
        self.assertIsNone(fs.info()["free_search"])
        self.assertEqual(steps, sorted(steps))
        self.assertLessEqual(steps[-1], 1)

    def test_two_asking_at_once(self):
        """The app lists a folder and looks for more at the same time."""
        fs, got = mount(build.build(drop=self.NAMES)), []

        def ask():
            try:
                got.append(sorted((e["name"], e["size"], e["deleted"])
                                  for e in fs.listdir()))
            except Exception as exc:
                got.append(exc)
        was = sys.getswitchinterval()
        sys.setswitchinterval(1e-6)
        try:
            all_ = [threading.Thread(target=ask) for _ in range(6)]
            for t in all_:
                t.start()
            for t in all_:
                t.join()
        finally:
            sys.setswitchinterval(was)
        want = sorted((e["name"], e["size"], e["deleted"])
                      for e in mount(fs.source.data).listdir())
        self.assertEqual(got, [want] * 6)

    def test_what_was_listed_keeps_its_number(self):
        fs = mount(build.build(drop=self.NAMES, forget=2))
        fs.listdir()
        found = list(fs.gone.files)
        # As if the first search had only come upon one, the last.
        g = fs.gone
        last = len(found) - 1
        g.folders = {k: [0] for k, rows in g.folders.items() if last in rows}
        g.files, g.nameless, g.astray = [found[last]], set(), set()
        self.assertEqual(fs.search_free_space(), last)
        self.assertEqual([r[1:] for r in fs.gone.files][0], found[last][1:])
        self.assertEqual(sorted(r[1:] for r in fs.gone.files),
                         sorted(r[1:] for r in found))
        self.assertEqual({e["name"] for e in fs.listdir() if e["deleted"]},
                         set(self.NAMES))

    def test_stopping_leaves_what_was_there(self):
        fs = mount(build.build(drop=self.NAMES, forget=2))
        before = [e["name"] for e in fs.listdir()]

        def stop(_):
            raise RuntimeError("stop")
        self.assertRaises(RuntimeError, fs.search_free_space, stop)
        self.assertEqual([e["name"] for e in fs.listdir()], before)

    def test_nothing_deleted(self):
        fs = mount(build.build())
        self.assertFalse(any(e["deleted"] for e in fs.listdir()))


class Damaged(unittest.TestCase):
    def test_a_damaged_block_is_refused(self):
        data = bytearray(build.build())
        fs = mount(bytes(data))
        at = fs.stat(named(fs)["large.bin"])["runs"][0]["offset"]
        data[at + 100] ^= 1
        fs = mount(bytes(data))
        e = named(fs)["large.bin"]
        self.assertRaisesRegex(ValueError, "does not match its checksum",
                               fs.read_file, e)
        self.assertEqual(fs.read_range(e, 16384, 100),
                         CONTENT["large"][16384:16484])

    def test_the_other_copy_is_used(self):
        data = bytearray(build.build())
        fs = mount(bytes(data))
        at = fs.stat(named(fs)["copies.bin"])["runs"][0]["offset"]
        data[at] ^= 1
        fs = mount(bytes(data))
        self.assertEqual(fs.read_file(named(fs)["copies.bin"]),
                         CONTENT["plain"][:4096])

    def test_not_a_pool(self):
        self.assertRaises(ValueError, zfs.ZfsFS, Bytes(bytes(1 << 20)))
        data = bytearray(build.build())
        for at in (0, build.LABEL, build.SIZE - 2 * build.LABEL,
                   build.SIZE - build.LABEL):
            data[at + (128 << 10):at + build.LABEL] = bytes(128 << 10)
        self.assertRaisesRegex(ValueError, "uberblock", mount, bytes(data))


class Packing(unittest.TestCase):
    def test_lzjb(self):
        # Four literals, then a copy of 12 bytes from 4 back.
        self.assertEqual(zpool.lzjb(b"\x10abcd" + struct.pack(
            ">H", 9 << 10 | 4), 16), b"abcd" * 4)
        self.assertRaises(ValueError, zpool.lzjb, b"\x01\x00\x05", 16)
        self.assertRaises(ValueError, zpool.lzjb, b"\x00ab", 16)

    def test_zle(self):
        self.assertEqual(zpool.zle(b"\x01ab" + bytes([64 + 9]), 12),
                         b"ab" + bytes(10))

    def test_sizes_must_agree(self):
        self.assertRaises(ValueError, zpool.unpack, 14, b"\x01ab", 512)
        self.assertRaises(ValueError, zpool.unpack, 99, b"", 512)

    def test_checksums(self):
        data = os.urandom(4096)
        self.assertEqual(list(zpool.fletcher4(data)), build.fletcher4(data))
        a = b = c = d = 0
        for x, y in struct.iter_unpack("<QQ", data):
            a, b = a + x, b + y
            c, d = c + a, d + b
        self.assertEqual(zpool.fletcher2(data), tuple(
            v & (1 << 64) - 1 for v in (a, b, c, d)))

    def test_spans(self):
        import random
        rnd = random.Random(4)
        spans, want = zpool.Spans(), set()
        for _ in range(3000):
            at, n = rnd.randrange(300), rnd.randrange(1, 40)
            if rnd.random() < .5:
                spans.add(at, n)
                want |= set(range(at, at + n))
            else:
                spans.cut(at, n)
                want -= set(range(at, at + n))
            rows = spans.rows()
            self.assertEqual({x for a, b in rows for x in range(a, b)}, want)
            self.assertTrue(all(a < b for a, b in rows))


if __name__ == "__main__":
    unittest.main()
