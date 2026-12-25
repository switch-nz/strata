"""Volumes outside the partition table (engine/leftover.py)."""

import os
import random
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import imagebuild_apfs                                    # noqa: E402
import imagebuild_btrfs                                   # noqa: E402
import imagebuild_ext4                                    # noqa: E402
import imagebuild_fat                                     # noqa: E402
import imagebuild_hfsplus                                 # noqa: E402
import imagebuild_ntfs                                    # noqa: E402
import imagebuild_xfs                                     # noqa: E402
from test_fs_fat import BytesImage                        # noqa: E402
from engine import filesearch, leftover, volume           # noqa: E402
from engine.fs import ntfs                                # noqa: E402

MIB = 1 << 20


def disk(size, volumes, entries=()):
    """A disk with `volumes` [(where, bytes)], of which the table lists
    `entries` [(where, size, type)]."""
    out = bytearray(size)
    for at, data in volumes:
        out[at:at + len(data)] = data
    for n, (at, length, kind) in enumerate(entries):
        struct.pack_into("<B3xB3xII", out, 446 + 16 * n, 0, kind,
                         at // 512, length // 512)
    if entries:
        out[510:512] = b"\x55\xAA"
    return BytesImage(bytes(out))


def lost(layout):
    return [(p["offset"], p["detected"]) for p in layout["partitions"]
            if p.get("lost")]


def files(source, layout, at):
    part = next(p for p in layout["partitions"] if p["offset"] == at)
    fs = ntfs.open_fs(volume.region(source, layout, part))
    return {e["path"]: None if e["is_dir"] else fs.read_file(e)
            for e in filesearch.collect(fs, getattr(fs, "root_node", None))}




def xfs():
    out = bytearray(imagebuild_xfs.build())
    out[512:524] = b"XAGF" + struct.pack(">II", 1, 0)
    return bytes(out)


def btrfs():
    out = bytearray(imagebuild_btrfs.build())
    struct.pack_into("<Q", out, 65536 + 209, len(out))
    return bytes(out)


def apfs():
    out = bytearray(imagebuild_apfs.build_apfs())
    struct.pack_into("<QQI", out, 8, 1, 7, 0x80000001)
    struct.pack_into("<Q", out, 0, imagebuild_apfs.fletcher64(
        bytes(out[:4096])))
    return bytes(out)


FAT = bytes(imagebuild_fat.build_fat())
NTFS = bytes(imagebuild_ntfs.build_ntfs())


class Leftover(unittest.TestCase):

    def test_every_kind_without_a_table(self):
        for data in (FAT, NTFS, imagebuild_ext4.build_ext4(),
                     imagebuild_hfsplus.build([]), xfs(),
                     btrfs(), apfs(),
                     imagebuild_fat.build_exfat()):
            alone = BytesImage(data)
            whole = volume.scan(alone)
            want = files(alone, whole, 0)
            for at in (63 * 512, MIB, 5 * MIB):
                source = disk(at + len(data) + MIB, [(at, data)])
                layout = volume.scan(source)
                kind = whole["partitions"][0]["detected"]
                with self.subTest(kind=kind, at=at):
                    self.assertEqual(lost(layout), [(at, kind)])
                    self.assertEqual(files(source, layout, at), want)

    def test_deleted_partition(self):
        end = 2 * MIB + len(FAT)
        next_at = -(-end // MIB) * MIB
        source = disk(next_at + len(NTFS) + 4 * MIB,
                      [(2 * MIB, FAT), (next_at, NTFS)],
                      [(2 * MIB, len(FAT), 6)])
        layout = volume.scan(source)
        self.assertEqual(lost(layout), [(next_at, "NTFS")])
        self.assertIn("1 volume found that no partition table entry covers",
                      " ".join(layout["findings"]))
        # Every byte after the table is in one entry.
        at = 512
        for p in layout["partitions"]:
            self.assertEqual(p["offset"], at)
            at += p["size"]
        self.assertEqual(at, source.size)

    def test_one_after_another(self):
        a, b = MIB, MIB + len(FAT)
        c = b + len(FAT) + 63 * 512
        source = disk(c + len(FAT) + MIB, [(a, FAT), (b, FAT), (c, FAT)])
        self.assertEqual([at for at, _k in lost(volume.scan(source))],
                         [a, b, c])

    def test_bigger_than_the_space(self):
        """The first record of an earlier volume, now under another one."""
        source = disk(MIB + len(FAT) + MIB, [(MIB, FAT), (63 * 512, NTFS[:512])],
                      [(MIB, len(FAT), 6)])
        layout = volume.scan(source)
        self.assertEqual(lost(layout), [])

        big = bytearray(FAT[:4096])
        struct.pack_into("<H", big, 19, 0)
        struct.pack_into("<I", big, 32, 40000)
        source = disk(MIB + len(FAT) + MIB,
                      [(MIB, FAT), (63 * 512, bytes(big))],
                      [(MIB, len(FAT), 6)])
        layout = volume.scan(source)
        self.assertEqual(lost(layout), [])
        self.assertIn("At sector 63, outside the partitions, is the first "
                      "record of a volume (FAT16) of 20480000 bytes",
                      " ".join(layout["findings"]))

    def test_an_earlier_volume_over_a_later_one(self):
        first = bytearray(FAT)
        at = 63 * 512
        total = (2 * MIB + len(FAT)) // 512
        struct.pack_into("<H", first, 19, 0)
        struct.pack_into("<I", first, 32, total)
        source = disk(4 * MIB + len(FAT),
                      [(at, bytes(first[:MIB - at])), (MIB, FAT)])
        media = first[21:22] + b"\xff"
        self.assertEqual(first[struct.unpack_from("<H", first, 14)[0]
                               * 512:][:2], media)
        layout = volume.scan(source)
        self.assertEqual([p for p, _k in lost(layout)], [at, MIB])
        self.assertIn("starts inside the volume listed before it",
                      [p for p in layout["partitions"] if p.get("lost")][1][
                          "note"])

    def test_encrypted(self):
        rng = random.Random(3)
        noise = bytes(rng.getrandbits(8) for _ in range(MIB))
        luks = b"LUKS\xba\xbe\x00\x01" + noise[8:]
        source = disk(6 * MIB, [(MIB, luks), (4 * MIB, luks)])
        layout = volume.scan(source)
        self.assertEqual(lost(layout), [(MIB, "LUKS"), (4 * MIB, "LUKS")])
        got = [p for p in layout["partitions"] if p.get("lost")]
        self.assertEqual([p["size"] for p in got], [3 * MIB, 2 * MIB])
        self.assertIn("does not say how long", got[0]["note"])

    def test_nothing_there(self):
        rng = random.Random(4)
        noise = bytes(rng.getrandbits(8) for _ in range(2 * MIB))
        for data in (noise, bytes(2 * MIB), bytes(512) + noise[512:]):
            source = BytesImage(data)
            layout = volume.scan(source)
            self.assertEqual(lost(layout), [])
            self.assertEqual([p["slot"] for p in layout["partitions"]],
                             ["Whole image"])

    def test_a_disk_of_any_size(self):
        """The AFF4 reference image of 9 EB took all memory."""
        class Huge(BytesImage):
            def __init__(self):
                BytesImage.__init__(self, bytes(MIB) + FAT)
                self.real, self.size = self.size, 9 << 60

            def read_at(self, offset, length):
                if offset >= self.real:
                    return bytes(length)
                return BytesImage.read_at(self, offset, length)

        rows, _over = leftover.find(Huge(), 0, 9 << 60)
        self.assertEqual(rows, [(MIB, len(FAT), False)])

    def test_copies_are_not_volumes(self):
        """The boot sector that NTFS keeps at its end, and the superblocks
        of ext's other block groups."""
        source = disk(4 * MIB, [(MIB, NTFS[:512])])
        self.assertEqual(lost(volume.scan(source)), [])
        ext = bytearray(imagebuild_ext4.build_ext4()[:4096])
        struct.pack_into("<H", ext, 1024 + 90, 1)
        self.assertIsNone(leftover.measure(BytesImage(bytes(ext))))


if __name__ == "__main__":
    unittest.main()
