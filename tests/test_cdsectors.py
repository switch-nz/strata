import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import imagebuild_iso as b  # noqa: E402
from engine import cdsectors, volume  # noqa: E402
from engine.fs import ntfs  # noqa: E402
from test_fs_iso9660 import Img, tree  # noqa: E402


def raw(data, mode=1, sub=0, sound=0, first=0):
    out = []
    for n in range(len(data) // 2048):
        lba = n + 150 + first
        head = bytes(int(str(v), 16) for v in (
            lba // 4500, lba // 75 % 60, lba % 75)) + bytes([mode])
        body = (b"\0\0\x08\0" * 2 if mode == 2 else b"") + \
            data[n * 2048:n * 2048 + 2048]
        out.append((cdsectors.SYNC + head + body).ljust(2352, b"\xEE") +
                   b"\x55" * sub)
    return b"".join(out) + b"\x11" * (sound * (2352 + sub))


def moved(data, by):
    """A volume whose numbers count from `by` sectors before its start."""
    data = bytearray(data)
    where = [16 * 2048 + 156]
    root = struct.unpack_from("<I", data, 16 * 2048 + 158)[0] * 2048
    at = root
    while data[at]:
        where.append(at)
        at += data[at]
    for at in where:
        n = struct.unpack_from("<I", data, at + 2)[0] + by & 0xFFFFFFFF
        struct.pack_into("<I", data, at + 2, n)
        struct.pack_into(">I", data, at + 6, n)
    return bytes(data)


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
        t = cdsectors.disc(Img(raw(data)))
        for at, n in ((0, 1), (2047, 2), (5000, 30000), (81000, 9999)):
            self.assertEqual(t.read_at(at, n), data[at:at + n])
        self.assertIsNone(t.place(len(data)))

    def test_a_data_track_after_sound(self):
        # An enhanced CD: the volume counts from the start of the disc.
        text = bytes(range(256)) * 20
        lead = 1000
        disc = moved(b.simple([b.record(b"A.BIN;1", 30, len(text))],
                              {30: text}), lead)
        sound = b"\x11" * (lead * 2352)
        for data, at, slots in (
                (sound + raw(disc, first=lead), lead * 2352,
                 ["Rest", "Data"]),
                # The same track in a file of its own.
                (raw(disc, first=lead), 0, ["Data"]),
                # The sound before it was left out in part.
                (sound[:2352 * 400] + raw(disc, first=lead), 400 * 2352,
                 ["Rest", "Data"])):
            img = Img(data)
            layout = volume.scan(img)
            self.assertEqual([p["slot"] for p in layout["partitions"]], slots)
            part = layout["partitions"][-1]
            self.assertEqual((part["offset"], part["detected"]),
                             (at, "ISO 9660"))
            fs = ntfs.open_fs(volume.region(img, layout, part))
            e, = tree(fs).values()
            self.assertEqual(fs.read_file(e), text)
            got = b"".join(
                img.read_at(r["absolute"], r["length"])
                for r in volume.place_runs(layout, at, fs.runs(e)))
            self.assertEqual(got[:len(text)], text)
            self.assertIsNone(volume.place(layout, at, 5 * 2048))

    def test_a_file_of_a_session_that_is_not_there(self):
        lead = 1000
        disc = moved(b.simple([b.record(b"A.BIN;1", 30, 5),
                               b.record(b"OLD.BIN;1", (1 << 32) - 900, 5)],
                              {30: b"later"}), lead)
        img = Img(raw(disc, first=lead))
        layout = volume.scan(img)
        fs = ntfs.open_fs(volume.region(img, layout, layout["partitions"][0]))
        got = tree(fs)
        self.assertEqual(fs.read_file(got["/A.BIN"]), b"later")
        with self.assertRaisesRegex(ValueError, "does not hold"):
            fs.read_file(got["/OLD.BIN"])
        self.assertIn("does not hold", str(fs.stat(got["/OLD.BIN"])))

    def test_a_track_alone_that_counts_from_its_own_start(self):
        text = b"abc" * 999
        disc = b.simple([b.record(b"A.BIN;1", 30, len(text))], {30: text})
        img = Img(raw(disc, first=5000))
        layout = volume.scan(img)
        part, = layout["partitions"]
        self.assertIn("starts at sector 5000", part["note"])
        fs = ntfs.open_fs(volume.region(img, layout, part))
        self.assertEqual(fs.read_file(*tree(fs).values()), text)

    def test_two_sessions(self):
        one = b.simple([b.record(b"A.BIN;1", 30, 3)], {30: b"one"})
        lead = len(one) // 2048 + 11400
        two = moved(b.simple([b.record(b"B.BIN;1", 30, 3)], {30: b"two"}),
                    lead)
        for between in (b"", b"\0" * 2352 * 11400):
            img = Img(raw(one) + between + raw(two, first=lead))
            layout = volume.scan(img)
            part = layout["partitions"][0]
            self.assertIn("2 data tracks", part["note"])
            fs = ntfs.open_fs(volume.region(img, layout, part))
            self.assertEqual(fs.info()["sessions"], 2)
            self.assertEqual({p: fs.read_file(e) for p, e in tree(fs).items()
                              if not e["is_dir"]}["/B.BIN"], b"two")

    def test_unreadable_sectors_do_not_end_a_track(self):
        data = os.urandom(2048 * 900)
        img = bytearray(raw(data))
        img[300 * 2352:450 * 2352] = b"\x55" * (150 * 2352)
        t = cdsectors.disc(Img(bytes(img)))
        self.assertEqual(t.tracks, [(0, 900, 0, 1)])
        self.assertEqual(t.read_at(500 * 2048, 4096),
                         data[500 * 2048:502 * 2048])

    def test_other_files_are_not(self):
        self.assertIsNone(cdsectors.disc(Img(cdsectors.SYNC + bytes(99999))))
        self.assertIsNone(cdsectors.disc(Img(bytes(99999))))


if __name__ == "__main__":
    unittest.main()
