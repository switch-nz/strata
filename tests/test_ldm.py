"""Windows dynamic disks (engine/ldm.py): every kind of volume, with all its
disks and without, and databases that are damaged or do not add up."""

import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_ldm as b                                         # noqa: E402
from engine import mdraid, raid, volume                            # noqa: E402

S = 512


class Img:
    bytes_per_sector = 512

    def __init__(self, data):
        self.data, self.size = data, len(data)

    def read_at(self, at, n):
        return self.data[at:at + n]

    def close(self):
        pass


def content(sectors, seed=1):
    rng = random.Random(seed)
    return bytes(rng.getrandbits(8) for _ in range(sectors * S))


def xor(*rows):
    return bytes(x ^ y if len(rows) == 2 else x ^ y ^ rows[2][i]
                 for i, (x, y) in enumerate(zip(rows[0], rows[1])))


# Three disks; the volumes, and what each disk holds of them.
SPAN, STRIPE, MIRROR, FIVE = (content(48, 1), content(64, 2), content(24, 3),
                              content(64, 4))
RECORDS = [
    b.disk(1, "Disk1", 1), b.disk(2, "Disk2", 2, revision=4),
    b.disk(3, "Disk3", 3),
    b.volume(10, "Volume1", 1, 48, hint="E:"),
    b.component(11, 10, b.SPANNED, 3),
    b.partition(12, 11, 2, 0, 16, within=0),
    b.partition(13, 11, 1, 0, 24, within=16),
    b.partition(14, 11, 1, 40, 8, within=40),
    b.volume(20, "Stripe1", 1, 64),
    b.component(21, 20, b.STRIPED, 2, chunk=8),
    b.partition(22, 21, 1, 64, 32, column=0),
    b.partition(23, 21, 2, 64, 32, column=1),
    b.volume(30, "Volume2", 2, 24),
    b.component(31, 30, b.SPANNED, 1), b.component(32, 30, b.SPANNED, 1),
    b.partition(33, 31, 1, 100, 24), b.partition(34, 32, 3, 100, 24),
    b.volume(40, "Raid1", 1, 64, raid5=True),
    b.component(41, 40, b.RAID5, 3, chunk=8),
    b.partition(42, 41, 1, 128, 32, column=0),
    b.partition(43, 41, 2, 128, 32, column=1),
    b.partition(44, 41, 3, 128, 32, column=2),
]


def chunks(data):
    return [data[i:i + 8 * S] for i in range(0, len(data), 8 * S)]


def spread():
    """What the three disks hold, by sector."""
    s, f = chunks(STRIPE), chunks(FIVE)
    one, two, three = {0: SPAN[16 * S:40 * S], 40: SPAN[40 * S:],
                       100: MIRROR}, {0: SPAN[:16 * S]}, {100: MIRROR}
    one[64], two[64] = b"".join(s[::2]), b"".join(s[1::2])
    # Parity on the last disk first; the data starts after it.
    for row, places in enumerate(((one, two, three), (three, one, two),
                                  (two, three, one), (one, two, three))):
        x, y = f[2 * row], f[2 * row + 1]
        for d, got in zip(places, (x, y, xor(x, y))):
            d[128 + 8 * row] = got
    return one, two, three


def disks(records=RECORDS, **kw):
    config = b.database(records, **kw)
    return [b.make(n, data, config) for n, data in enumerate(spread(), 1)]


def together(images):
    """The set the images make, assembled as the RAID dialog does it."""
    paths = ["/%d.img" % i for i in range(len(images))]

    def opener(path):
        # Windows puts a drive before it.
        return Img(images[int(os.path.basename(path)[:-4])])
    got = mdraid.look(paths, opener)
    return got, [raid.RaidImage(s["definition"], opener)
                 for s in got["sets"] if s["definition"]]


def volumes(img):
    layout = volume.scan(img)
    out = {}
    for p in layout["partitions"]:
        if p["offset"] in layout.regions:
            r = volume.region(img, layout, p)
            out[p["name"]] = (p, r.read_at(0, r.size))
    return layout, out


class Together(unittest.TestCase):

    def test_every_kind_of_volume(self):
        got, (img,) = together(disks())
        self.assertEqual(got["notes"], [])
        layout, held = volumes(img)
        self.assertEqual({k: v[0]["type"] for k, v in held.items()}, {
            "Volume1 (E:)": "Spanned volume", "Stripe1": "Striped volume",
            "Volume2": "Mirrored volume", "Raid1": "RAID 5 volume"})
        for name, want in (("Volume1 (E:)", SPAN), ("Stripe1", STRIPE),
                           ("Volume2", MIRROR), ("Raid1", FIVE)):
            self.assertEqual(held[name][1], want, name)
        self.assertIn("drive letter E:", held["Volume1 (E:)"][0]["note"])
        self.assertIn("Disk1, Disk2, Disk3", " ".join(layout["findings"]))
        self.assertIn("Windows dynamic", img.info()["format"])

    def test_where_a_byte_is(self):
        _, (img,) = together(disks())
        layout, held = volumes(img)
        for name, (p, data) in held.items():
            for at in range(0, len(data), 700):
                where = volume.place(layout, p["offset"], at)
                self.assertEqual(img.read_at(where, 1), data[at:at + 1],
                                 (name, at))
            self.assertIsNone(
                volume.region(img, layout, p).place(len(data)))

    def test_nothing_is_listed_twice_or_left_out(self):
        for img in (Img(disks()[0]), Img(disks()[2])):
            layout, _ = volumes(img)
            at = S
            for p in layout["partitions"]:
                if p["offset"] in layout.regions and p.get("pieces"):
                    continue
                self.assertLessEqual(p["offset"] - at, S)
                self.assertGreaterEqual(p["offset"], at)
                at = p["offset"] + p["size"]
            self.assertEqual(at, img.size)

    def test_a_missing_disk(self):
        for gone, left in ((0, {"Volume2", "Raid1"}),
                           (1, {"Volume2", "Raid1"}),
                           (2, {"Volume1 (E:)", "Stripe1", "Volume2",
                                "Raid1"})):
            some = disks()
            del some[gone]
            got, (img,) = together(some)
            self.assertIn("1 of the group's 3 disks is not among these",
                          got["sets"][0]["notes"][0])
            layout, held = volumes(img)
            self.assertEqual(set(held), left)
            self.assertEqual(held["Volume2"][1], MIRROR)
            self.assertEqual(held["Raid1"][1], FIVE)
            self.assertIn("worked out from the other disks",
                          held["Raid1"][0]["note"])
            if gone == 1:
                part = next(p for p in layout["partitions"]
                            if p["type"] == "Part of a striped volume")
                self.assertIn("also on Disk2, which is not here",
                              part["note"])

    def test_one_disk_by_itself(self):
        layout, held = volumes(Img(disks()[0]))
        self.assertEqual(set(held), {"Volume2"})
        text = " ".join(layout["findings"])
        self.assertIn("2 of the group's 3 disks are not in this image: "
                      "Disk2, Disk3", text)
        self.assertIn("RAID dialog", text)

    def test_a_copy_on_a_disk_left_behind_is_not_the_one_read(self):
        some = disks()
        some[0] = b.make(1, dict(spread()[0], **{}), b.database(
            RECORDS, sequence=3))
        old = bytearray(some[0])
        at = (b.START + 100) * S
        old[at:at + 5] = b"stale"
        some[0] = bytes(old)
        _, (img,) = together(some)
        layout, held = volumes(img)
        self.assertEqual(held["Volume2"][1], MIRROR)
        self.assertIn("can be out of date", held["Volume2"][0]["note"])
        self.assertIn("older description of its group (change 3)",
                      " ".join(layout["findings"]))

    def test_two_copies_of_one_disk(self):
        some = disks()
        got, (img,) = together(some + [some[1]])
        self.assertIn("copies of the dynamic disk Disk2",
                      " ".join(got["sets"][0]["notes"]))
        self.assertEqual(len(img.definition["members"]), 3)


class Damaged(unittest.TestCase):

    def one(self, records=RECORDS, change=None, **kw):
        data = bytearray(disks(records, **kw)[0])
        if change:
            change(data)
        layout, held = volumes(Img(bytes(data)))
        notes = " ".join(layout["findings"] + [
            p.get("note") or "" for p in layout["partitions"]])
        return layout, held, notes

    def test_the_header_is_read_from_its_copy(self):
        def change(d):
            d[6 * S:7 * S] = bytes(S)
        self.assertEqual(set(self.one(change=change)[1]), {"Volume2"})

        def both(d):
            change(d)
            d[-S:] = bytes(S)
        layout, held, notes = self.one(change=both)
        self.assertEqual(held, {})
        self.assertIn("its private header is missing", notes)
        self.assertEqual(layout["partitions"][-2]["type"],
                         "Windows dynamic disk")

    def test_a_disk_without_its_database_is_spoken_for_by_another(self):
        some = disks()
        broken = bytearray(some[1])
        broken[(b.START + 256) * S:-S] = bytes((b.CONFIG - 1) * S)
        self.assertIn("no table of contents", " ".join(
            volumes(Img(bytes(broken)))[0]["findings"]))
        _, (img,) = together([some[0], bytes(broken), some[2]])
        layout, held = volumes(img)
        self.assertEqual(held["Volume1 (E:)"][1], SPAN)
        self.assertIn("own database cannot be read",
                      " ".join(layout["findings"]))

    def test_changes_not_settled(self):
        extra = b.volume(50, "New", 1, 8, status=2)
        _, held, notes = self.one(RECORDS + [extra], pending=6)
        self.assertEqual(set(held), {"Volume2"})
        self.assertIn("was being changed", notes)
        self.assertNotIn("New", notes)

    def test_what_is_not_known_is_said(self):
        odd = [b.record(1, 9, 0, b"\1\1"), b.record(3, 3, 0, b"\xff")]
        _, held, notes = self.one(RECORDS + odd)
        self.assertIn("type 1, revision 9", notes)
        self.assertIn("damaged and was not read", notes)
        self.assertIn("says it has 5 volumes, and 4 can be read", notes)
        self.assertEqual(set(held), {"Volume2"})

    def test_a_description_that_does_not_add_up(self):
        for old, new in (
                (33, b.partition(33, 31, 1, 100, 200)),     # past its disk
                (33, b.partition(33, 31, 1, 100, 8)),       # too short
                (31, b.component(31, 30, b.SPANNED, 2)),
                (31, b.component(31, 30, 7, 1)),
                (31, b.component(31, 30, b.STRIPED, 1, chunk=8))):
            records = [new if r[8:10] == b.num(old) else r for r in RECORDS]
            self.assertNotEqual(records, RECORDS)
            _, held, notes = self.one(records)
            self.assertEqual(held, {}, new)
            self.assertIn("Volume2", notes)

    def test_an_ordinary_disk_with_an_old_header_is_not_dynamic(self):
        def change(d):
            d[450] = 7
        layout, held, _ = self.one(change=change)
        self.assertEqual(held, {})
        self.assertFalse(any(p.get("ldm") for p in layout["partitions"]))


if __name__ == "__main__":
    unittest.main()
