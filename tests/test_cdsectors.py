import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import imagebuild_iso as b  # noqa: E402
from engine import cdsectors, volume  # noqa: E402
from engine.fs import ntfs  # noqa: E402
from test_fs_iso9660 import Img, tree  # noqa: E402


def raw(data, mode=1, sub=0, sound=0):
    out = []
    for n in range(len(data) // 2048):
        lba = n + 150
        head = bytes(int(str(v), 16) for v in (
            lba // 4500, lba // 75 % 60, lba % 75)) + bytes([mode])
        body = (b"\0\0\x08\0" * 2 if mode == 2 else b"") + \
            data[n * 2048:n * 2048 + 2048]
        out.append((cdsectors.SYNC + head + body).ljust(2352, b"\xEE") +
                   b"\x55" * sub)
    return b"".join(out) + b"\x11" * (sound * (2352 + sub))


class WholeSectors(unittest.TestCase):

    def test_each_kind(self):
        text = bytes(range(256)) * 20
        disc = b.simple([b.record(b"A.BIN;1", 30, len(text))], {30: text})
        for mode, sub, sound in ((1, 0, 0), (2, 0, 9), (1, 96, 3)):
            img = Img(raw(disc, mode, sub, sound))
            layout = volume.scan(img)
            part = layout["partitions"][0]
            self.assertEqual((part["detected"], part["label"], part["size"]),
                             ("ISO 9660", "DISC", len(disc)))
            self.assertEqual(len(layout["partitions"]), 2 if sound else 1)
            fs = ntfs.open_fs(volume.region(img, layout, part))
            e, = tree(fs).values()
            self.assertEqual(fs.read_file(e), text)
            got = b"".join(img.read_at(r["absolute"], min(
                r["length"], len(text) - r["offset"] + 30 * 2048))
                for r in volume.place_runs(layout, 0, fs.runs(e)))
            self.assertEqual(got, text)

    def test_reading_across_sectors(self):
        data = os.urandom(2048 * 40)
        t = cdsectors.track(Img(raw(data)))
        for at, n in ((0, 1), (2047, 2), (5000, 30000), (81000, 9999)):
            self.assertEqual(t.read_at(at, n), data[at:at + n])
        self.assertIsNone(t.place(len(data)))

    def test_other_files_are_not(self):
        self.assertIsNone(cdsectors.track(Img(cdsectors.SYNC + bytes(99999))))
        self.assertIsNone(cdsectors.track(Img(bytes(99999))))


if __name__ == "__main__":
    unittest.main()
