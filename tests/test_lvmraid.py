"""LVM2's own RAID and cached volumes: which bytes are read, from where, and
what is said when a part of one is missing or out of date."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_lvm as b                                         # noqa: E402
from engine import lvm, raid, volume                               # noqa: E402
from test_lvm import Mem                                           # noqa: E402

CHUNK = 1024
EXTENTS = 12


def disks(vols, count, puts):
    """`count` physical volumes of one group, with `puts` {(disk, extent):
    data} on them."""
    text = b.describe(vols, range(count), EXTENTS)
    out = [b.physical(n, text, EXTENTS) for n in range(count)]
    for (n, first), data in puts.items():
        b.put(out[n], first, data)
    return [bytes(d) for d in out]


def opened(images):
    source = Mem(b"".join(images))
    size = len(images[0])
    (g,), _ = lvm.groups(source, [(i * size, size)
                                  for i in range(len(images))])
    return source, g


def content(extents):
    return b"".join(b"%07d " % i for i in range(extents * b.EXTENT // 8))


def xor(*chunks):
    total = 0
    for c in chunks:
        total ^= int.from_bytes(c, "big")
    return total.to_bytes(len(chunks[0]), "big")


def times(v, data):
    """`data` multiplied by `v` in the field RAID 6 uses, the long way."""
    out = bytearray()
    for d in data:
        a, m, total = v, d, 0
        while m:
            total ^= a if m & 1 else 0
            a = a << 1 ^ (0x11D if a & 0x80 else 0)
            m >>= 1
        out.append(total)
    return bytes(out)


def five(data, n=3):
    """The parts of a RAID 5: parity on the last first, data after it."""
    legs = [b""] * n
    chunks = [data[i:i + CHUNK] for i in range(0, len(data), CHUNK)]
    for row in range(len(chunks) // (n - 1)):
        mine = chunks[row * (n - 1):(row + 1) * (n - 1)]
        p = n - 1 - row % n
        legs[p] += xor(*mine)
        for k, c in enumerate(mine):
            legs[(p + 1 + k) % n] += c
    return legs


class Raid(unittest.TestCase):

    def set_of_five(self, extra="", kind="raid5_ls", **records):
        data = content(4)
        puts = {}
        for i, leg in enumerate(five(data)):
            puts[i, 0] = b.raid_record(i, 3, **records.get("r%d" % i, {}))
            puts[i, 1] = leg
        return data, disks(b.raid_volumes("v", kind, 4, 3, extra=extra), 3,
                           puts)

    def read(self, images):
        source, g = opened(images)
        r = lvm.PieceReader(source, g.pieces("v"))
        return r, r.read_at(0, r.size), " ".join(g.notes.get("v", []))

    def why(self, images):
        with self.assertRaises(lvm.Refused) as caught:
            opened(images)[1].pieces("v")
        return str(caught.exception)

    def test_raid_5(self):
        data, images = self.set_of_five()
        r, got, said = self.read(images)
        self.assertEqual(got, data)
        self.assertEqual(said, "")
        for at, n in ((0, 1), (1000, 100), (4090, 5000), (r.size - 3, 9)):
            self.assertEqual(r.read_at(at, n), data[at:at + n])
        # The third chunk starts the second row, whose parity is on disk 1.
        where = r.place(2 * CHUNK + 5)
        self.assertEqual(where[1], CHUNK - 5)
        self.assertEqual(r.source.read_at(where[0], 100),
                         data[2 * CHUNK + 5:][:100])

    def test_raid_5_with_a_disk_missing(self):
        data, images = self.set_of_five()
        for gone in range(3):
            r, got, said = self.read(images[:gone] + images[gone + 1:])
            self.assertEqual(got, data)
            self.assertIn("v_rimage_%d is not in this image" % gone, said)
            self.assertIn("parity", said)
            places = [r.place(i * CHUNK)[0] for i in range(16)]
            self.assertIn(None, places)
            for i, at in enumerate(places):
                if at is not None:
                    self.assertEqual(r.source.read_at(at, 64),
                                     data[i * CHUNK:][:64])
        self.assertIn("not in this image", self.why(images[:1]))

    def test_a_part_that_linux_had_given_up_on_is_not_read(self):
        failed = {"r1": {"failed": 1, "events": 9},
                  "r2": {"failed": 1, "events": 9}}
        data, images = self.set_of_five(**failed)
        old = bytearray(images[0])
        at = b.PE_START * 512 + b.EXTENT
        old[at:at + b.EXTENT] = b"old!" * (b.EXTENT // 4)
        _, got, said = self.read([bytes(old)] + images[1:])
        self.assertEqual(got, data)
        self.assertIn("v_rimage_0 was out of date", said)
        self.assertIn("out of date", self.why([bytes(old)] + images[1:2]))

    def test_a_part_that_was_not_brought_up_to_date_yet(self):
        data, images = self.set_of_five(r2={"recovered": 4})
        _, got, said = self.read(images)
        self.assertEqual(got, data)
        self.assertIn("v_rimage_2 was out of date", said)

    def test_a_layout_that_was_being_changed(self):
        _, images = self.set_of_five(r1={"flags": 1, "events": 6})
        self.assertIn("changing its layout", self.why(images))

    def test_room_left_from_a_change_of_layout(self):
        """An extent of each part that is not of the volume, at its start."""
        data = content(4)
        puts = {}
        for i, leg in enumerate(five(data)):
            puts[i, 0] = b.raid_record(i, 3, start=8)
            puts[i, 2] = leg
        _, got, _ = self.read(disks(b.raid_volumes(
            "v", "raid5+RESHAPE", 6, 3, extra="reshape_count = 1\n"), 3,
            puts))
        self.assertEqual(got, data)

    def test_records_that_are_gone_are_told(self):
        data, images = self.set_of_five()
        images = [i.replace(b"DmRd", b"0000") for i in images]
        self.assertFalse(any(b"DmRd" in i for i in images))
        _, got, said = self.read(images)
        self.assertEqual(got, data)
        self.assertIn("record of this RAID volume cannot be read", said)

    def mirror(self, *records):
        new, old = content(2), b"old!" * (b.EXTENT // 2)
        puts = {(0, 1): old, (1, 1): new}
        for i, r in enumerate(records):
            puts[i, 0] = b.raid_record(i, 2, **r)
        return new, old, disks(b.raid_volumes("v", "raid1", 2, 2), 2, puts)

    def test_a_mirror_is_read_from_a_copy_that_is_current(self):
        new, old, images = self.mirror({}, {"failed": 1, "events": 8})
        _, got, said = self.read(images)
        self.assertEqual(got, new)
        self.assertIn("v_rimage_0 was out of date", said)
        # The old copy on its own cannot know that it is one.
        _, got, said = self.read(images[:1])
        self.assertEqual(got, old)
        self.assertIn("only what is missing would say so", said)
        _, old, images = self.mirror({}, {})
        self.assertEqual(self.read(images)[1], old)

    def test_raid_10_with_disks_missing(self):
        data = content(4)
        chunks = [data[i:i + CHUNK] for i in range(0, len(data), CHUNK)]
        halves = b"".join(chunks[::2]), b"".join(chunks[1::2])
        puts = {}
        for i in range(4):
            puts[i, 0] = b.raid_record(i, 4)
            puts[i, 1] = halves[i // 2]
        images = disks(b.raid_volumes("v", "raid10", 4, 4), 4, puts)
        self.assertEqual(self.read(images)[1], data)
        self.assertEqual(self.read([images[1], images[2]])[1], data)
        self.assertIn("not in this image", self.why(images[:2]))

    def test_raid_6_with_its_second_parity_on_a_disk_of_its_own(self):
        """Any two parts of the layouts named after those of RAID 5."""
        n, rows = 5, 8
        for layout in raid.SIX_AS_FIVE:
            data = content(6)[:rows * 3 * CHUNK]
            legs = [bytearray(rows * CHUNK) for _ in range(n)]
            for row in range(rows):
                p, q = raid.six_parity(layout, row, n)
                self.assertEqual(q, n - 1)
                mine = {}
                for k in range(3):
                    at = (row * 3 + k) * CHUNK
                    mine[raid.six_data(layout, row, k, n)] = \
                        data[at:at + CHUNK]
                self.assertEqual(sorted(list(mine) + [p, q]), list(range(n)))
                mine[p] = xor(*mine.values())
                mine[q] = xor(*(times(1 << j, mine[i]) for j, i in enumerate(
                    i for i in range(n) if i not in (p, q))))
                for i, c in mine.items():
                    legs[i][row * CHUNK:(row + 1) * CHUNK] = c
            for gone in ((), (0,), (4,), (0, 1), (1, 3), (2, 4)):
                r = raid.RaidImage(
                    {"name": "x", "level": 6, "chunk": CHUNK,
                     "layout": layout, "members": [
                         {"path": None if i in gone else str(i)}
                         for i in range(n)]},
                    lambda path: Mem(legs[int(os.path.basename(path))]))
                self.assertEqual(r.read_at(0, r.size), data, (layout, gone))
                if not gone:
                    self.assertEqual(
                        r.check_consistency()["rows_inconsistent"], 0)

    def test_in_the_list_of_volumes(self):
        data, images = self.set_of_five()
        source = Mem(images[0])
        layout = volume.scan(source)
        text = layout["partitions"][0]["note"]
        self.assertIn("vg/v (", text)
        self.assertIn("not in this image", text)

        joined = raid.RaidImage(
            {"name": "vg", "level": "lvm", "members": [
                {"path": str(i)} for i in range(3)]},
            lambda path: Mem(images[int(os.path.basename(path))]))
        layout = volume.scan(joined)
        shown = {p["slot"]: p for p in layout["partitions"]}
        r = volume.region(joined, layout, shown["vg/v"])
        self.assertEqual(r.read_at(0, r.size), data)
        self.assertNotIn("vg/v_rimage_0", shown)
        self.assertIn("vg/v_rmeta_0", shown)
        runs = volume.place_runs(layout, shown["vg/v"]["offset"],
                                 [{"offset": 1000, "length": 3000}])
        self.assertEqual(b"".join(joined.read_at(x["absolute"], x["length"])
                                  for x in runs), data[1000:4000])


class Cached(unittest.TestCase):

    def cached(self, mode="writeback", held=None, metadata=None, blocks=3,
               also=""):
        vols = [
            b.volume("v", [b.segment(4, "cache", 'cache_pool = "p"\n'
                                     'origin = "v_corig"')]),
            b.volume("v_corig", [b.linear(0, 4, "pv0", 0)], False),
            b.volume("p", [b.segment(
                blocks, "cache-pool+METADATA_FORMAT", 'data = "p_cdata"\n'
                'metadata = "p_cmeta"\nmetadata_format = 2\nchunk_size = 8\n'
                'cache_mode = "%s"' % mode)], False),
            b.volume("p_cdata", [b.linear(0, blocks, "pv1", 5)], False),
            b.volume("p_cmeta", [b.linear(0, 3, "pv1", 1)], False)]
        if metadata is None:
            metadata = b.cache_metadata(
                {0: 2, 2: 1} if held is None else held, blocks)
        return disks(vols, 2, {(1, 1): metadata})

    def says(self, images):
        source, g = opened(images)
        r = lvm.PieceReader(source, g.pieces("v"))
        data = r.read_at(0, r.size)
        return [data[i:i + 6].decode() for i in range(0, len(data),
                                                      b.EXTENT)], g

    def test_what_is_in_the_cache_is_read_from_there(self):
        got, g = self.says(self.cached())
        self.assertEqual(got, ["0:0000", "1:0007", "1:0005", "0:0003"])
        self.assertIn("2 blocks of 4 KB", " ".join(g.notes["v"]))
        got, _ = self.says(self.cached(held={}))
        self.assertEqual(got, ["0:0000", "0:0001", "0:0002", "0:0003"])

    def test_without_the_cache(self):
        got, g = self.says(self.cached("writethrough")[:1])
        self.assertEqual(got, ["0:0000", "0:0001", "0:0002", "0:0003"])
        self.assertIn("also written to the volume", " ".join(g.notes["v"]))
        with self.assertRaises(lvm.Refused) as caught:
            self.says(self.cached()[:1])
        self.assertIn("data that the volume behind it does not have",
                      str(caught.exception))

    def test_records_that_are_damaged(self):
        good = b.cache_metadata({0: 2}, 3)
        bad = [b"", b.cache_metadata({0: 2, 1: 2}, 3),
               b.cache_metadata({0: 4}, 3), b.cache_metadata({0: 2}, 4),
               b.cache_metadata({0: 2}, 3, version=9)]
        for at in (100, 4096 + 40, 8192 + 30):
            one = bytearray(good)
            one[at] ^= 1
            bad.append(bytes(one))
        for metadata in bad:
            with self.assertRaises(lvm.Refused):
                self.says(self.cached(metadata=metadata))

    def test_in_the_list_of_volumes(self):
        images = self.cached()
        joined = raid.RaidImage(
            {"name": "vg", "level": "lvm", "members": [
                {"path": "0"}, {"path": "1"}]},
            lambda path: Mem(images[int(os.path.basename(path))]))
        layout = volume.scan(joined)
        shown = {p["slot"]: p for p in layout["partitions"]}
        self.assertIn("listed by name", shown["vg/p_cdata"]["note"])
        self.assertEqual(shown["vg/v"]["offset"], b.PE_START * 512)
        self.assertIn("cache", shown["vg/v"]["note"])

    def written(self, entries, now=9, cut=False):
        vols = [
            b.volume("v", [b.segment(4, "writecache", 'origin = "v_wcorig"\n'
                                     'writecache = "f_cvol"\n'
                                     'writecache_block_size = 4096')]),
            b.volume("v_wcorig", [b.linear(0, 4, "pv0", 0)], False),
            b.volume("f_cvol", [b.linear(0, 5, "pv1", 2)], False)]
        return disks(vols, 2, {(1, 2): b.writecache(entries, now, 4)})

    def test_a_cache_for_writes(self):
        got, _ = self.says(self.written([
            (8, 3, b"older."), (8, 5, b"newer."), (None, 0, b"unused"),
            (24, 9, b"undone")]))
        self.assertEqual(got, ["0:0000", "newer.", "0:0002", "0:0003"])
        for entries in ([(3, 1, b"")], [(32, 1, b"")]):
            with self.assertRaises(lvm.Refused):
                self.says(self.written(entries))
        with self.assertRaises(lvm.Refused) as caught:
            self.says(self.written([])[:1])
        self.assertIn("last written", str(caught.exception))


class OverAnother(unittest.TestCase):

    def test_a_thin_volume_over_one_outside_its_pool(self):
        vols = [
            b.volume("base", [b.linear(0, 3, "pv0", 0)]),
            b.volume("pool", [b.segment(
                2, "thin-pool", 'metadata = "m"\npool = "d"\n'
                'transaction_id = 1\nchunk_size = 8')]),
            b.volume("m", [b.linear(0, 4, "pv0", 4)], False),
            b.volume("d", [b.linear(0, 2, "pv0", 8)], False),
            b.volume("v", [b.segment(5, "thin", 'thin_pool = "pool"\n'
                                     'transaction_id = 0\ndevice_id = 1\n'
                                     'external_origin = "base"')])]
        source, g = opened(disks(vols, 1, {
            (0, 4): b.thin_metadata({1: [[(1, 1), (4, 0)]]})}))
        r = lvm.PieceReader(source, g.pieces("v"))
        data = r.read_at(0, r.size)
        self.assertEqual(
            [data[i:i + 6].rstrip(b"\0").decode()
             for i in range(0, len(data), b.EXTENT)],
            ["0:0000", "0:0009", "0:0002", "", "0:0008"])
        self.assertIn("vg/base", " ".join(g.notes["v"]))


class AllOnOneDisk(unittest.TestCase):

    def test_each_is_listed(self):
        layout = volume.scan(Mem(b.build_layered()))
        self.assertEqual(
            sorted(p["slot"] for p in layout["partitions"]
                   if p["type"] == "Logical volume"),
            ["vg/five", "vg/late", "vg/slow", "vg/thin"])


if __name__ == "__main__":
    unittest.main()
