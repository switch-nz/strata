"""ZFS pools of several devices, put together from their labels: RAID-Z with
devices missing or damaged, mirrors, and what is refused."""

import itertools
import os
import random
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_zfs as build                                    # noqa: E402
from engine import raid, volume                                   # noqa: E402
from engine.fs import ntfs, zfsdisks                              # noqa: E402
from imagebuild_zfs import CONTENT                                # noqa: E402


class Bytes(object):
    bytes_per_sector = 512

    def __init__(self, data):
        self.data, self.size = data, len(data)

    def read_at(self, offset, length):
        return self.data[offset:offset + length]


def pool(devices):
    """The set of {name: content}, in that order."""
    return raid.RaidImage({"name": "Pool", "level": "zfs", "members": [
        {"path": os.path.join(tempfile.gettempdir(), n), "offset": None}
        for n in devices]}, opener=lambda p: Bytes(devices[
            os.path.basename(p)]))


def named(data, order=None):
    order = range(len(data)) if order is None else order
    return {"disk%d.img" % i: data[i] for i in order}


class Whole(unittest.TestCase):
    def check(self, devices):
        image = pool(devices)
        got = volume.scan(image)
        self.assertEqual(got["partitions"][0]["detected"], "ZFS")
        fs = ntfs.open_fs(image)
        root = {e["name"]: e for e in fs.listdir()}
        for name, want in (("plain.txt", "plain"), ("large.bin", "large"),
                           ("tiny.txt", "tiny")):
            self.assertEqual(fs.read_file(root[name]), CONTENT[want])
        self.assertEqual(fs.read_file(root["pieces.bin"]),
                         CONTENT["plain"][:8192])
        return image, fs, root

    def test_raidz(self):
        for count, parity, ashift in ((3, 1, 9), (5, 1, 12), (5, 2, 9),
                                      (6, 3, 9)):
            data = build.build(rows=(count, parity), ashift=ashift)
            self.assertEqual(len(data), count)
            image, fs, root = self.check(named(data))
            self.assertEqual(image.findings, [])
            self.assertEqual(image.info()["format"],
                             "ZFS pool %s (RAID-Z%d, %d of %d devices)" % (
                                 build.NAME, parity, count, count))
            # The places given for a file are where its bytes are.
            info = fs.stat(root["large.bin"])
            got = b"".join(image.read_at(r["offset"], r["length"])
                           for r in info["runs"])
            self.assertEqual(got[:len(CONTENT["large"])], CONTENT["large"])

    def test_missing(self):
        for count, parity in ((3, 1), (5, 2), (6, 3)):
            data = build.build(rows=(count, parity))
            for gone in itertools.combinations(range(count), parity):
                left = [i for i in reversed(range(count)) if i not in gone]
                image, _, _ = self.check(named(data, left))
                self.assertIn("%d of the %d devices" % (parity, count),
                              image.findings[0])
                self.assertIn("worked out from the parity",
                              image.findings[0])
            image = pool(named(data, range(parity + 1, count)))
            self.assertIn("Nothing on it can be read", image.findings[0])
            self.assertRaises(ValueError, ntfs.open_fs, image)

    def test_damaged(self):
        data = build.build(rows=(5, 2))
        for bad, gone in (((0, 3), ()), ((2,), (4,))):
            devices = named(data, [i for i in range(5) if i not in gone])
            for i in bad:
                raw = bytearray(data[i])
                for at in range(build.START, len(raw) - (512 << 10), 512):
                    raw[at + 100] ^= 0x55
                devices["disk%d.img" % i] = bytes(raw)
            self.check(devices)

    def test_deleted(self):
        names = ("plain.txt", "large.bin", "folder")
        for forget in (0, 1):
            data = build.build(rows=(4, 1), drop=names, forget=forget)
            fs = ntfs.open_fs(pool(named(data)))
            root = {e["name"]: e for e in fs.listdir() if e["deleted"]}
            self.assertLessEqual(set(names), set(root), "forget %d" % forget)
            self.assertEqual(fs.read_file(root["large.bin"]),
                             CONTENT["large"])

    def test_one_side_of_a_mirror_is_damaged(self):
        one = build.build()
        raw = bytearray(one)
        for at in range(build.START, len(raw) - (512 << 10), 512):
            raw[at + 100] ^= 0x55
        # The two have the same number here, as they are one build.
        other = zfsdisks.Device(Bytes(bytes(raw)))
        other.guid, other.txg = 8, other.txg + 1        # and is read first
        disks = zfsdisks.Disks([("a", other),
                                ("b", zfsdisks.Device(Bytes(one)))])
        disks.zfs_disks, disks.bytes_per_sector = disks, 512
        fs = ntfs.open_fs(disks)
        root = {e["name"]: e for e in fs.listdir()}
        self.assertEqual(fs.read_file(root["large.bin"]), CONTENT["large"])


class Refused(unittest.TestCase):
    def test_what_is_not_one_pool(self):
        data = build.build(rows=(3, 1))
        with self.assertRaisesRegex(raid.RaidError, "no ZFS label"):
            pool({"a.img": data[0], "b.img": bytes(1 << 20)})
        with self.assertRaisesRegex(raid.RaidError, "same device"):
            pool({"a.img": data[0], "b.img": data[0]})
        other = data[1].replace(build.GUID.to_bytes(8, "big"),
                                (build.GUID + 1).to_bytes(8, "big"))
        with self.assertRaisesRegex(raid.RaidError, "different ZFS pools"):
            pool({"a.img": data[0], "b.img": other})

    def test_definition(self):
        good = {"name": "Pool", "level": "zfs", "members": [
            {"path": "/x/a.img"}, {"path": None},
            {"path": "/x/b.img", "offset": 1048576}]}
        clean = raid.clean_definition(good)
        self.assertEqual([m["offset"] for m in clean["members"]],
                         [None, 1048576])
        self.assertEqual(clean, raid.clean_definition(clean))
        self.assertRaises(ValueError, raid.clean_definition,
                          dict(good, members=[{"path": None}]))


class Rebuild(unittest.TestCase):
    def test_any_columns(self):
        rng = random.Random(1)
        rows = build.Rows
        for count in (1, 2, 5, 17):
            data = [bytes(rng.randrange(256) for _ in range(32))
                    for _ in range(count)]
            parity = {}
            for which in range(3):
                out = [0] * 32
                for d in data:
                    out = [rows.times(a, 1 << which) ^ b
                           for a, b in zip(out, d)]
                parity[which] = bytes(out)
            for lost in range(1, min(count, 3) + 1):
                for gone in itertools.combinations(range(count), lost):
                    for use in itertools.combinations(range(3), lost):
                        got = zfsdisks.rebuild(
                            [None if i in gone else d
                             for i, d in enumerate(data)],
                            {w: parity[w] for w in use}, count)
                        self.assertEqual(got, data)


if __name__ == "__main__":
    unittest.main()
