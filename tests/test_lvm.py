"""Linux LVM2: which bytes of a disk make up a logical volume, and what is
said of those that are not read."""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_ext4                                             # noqa: E402
import imagebuild_luks                                             # noqa: E402
import imagebuild_lvm as b                                         # noqa: E402
from engine import lvm, volume                                     # noqa: E402
from engine.fs import ntfs                                         # noqa: E402


class Mem(object):
    bytes_per_sector = 512

    def __init__(self, data):
        self.data = bytes(data)
        self.size = len(data)

    def read_at(self, offset, length):
        return self.data[offset:offset + length]


def extents(reader):
    """Which extents a volume is made of, by what each sector says it is."""
    data = reader.read_at(0, reader.size)
    return [data[i:i + 6].decode() for i in range(0, len(data), b.EXTENT)]


def group(volumes, pvs=1, here=None, count=16, **kw):
    text = b.describe(volumes, range(pvs), count)
    disks = [b.physical(n, text, count, **kw)
             for n in (range(pvs) if here is None else here)]
    source = Mem(b"".join(disks))
    size = len(disks[0])
    groups, alone = lvm.groups(source, [(i * size, size)
                                        for i in range(len(disks))])
    return source, groups, alone


def read(source, g, name):
    return lvm.PieceReader(source, g.pieces(name))


class Mapping(unittest.TestCase):

    def test_a_volume_in_two_places_reads_as_one(self):
        src, (g,), _ = group([b.volume("v", [b.linear(0, 2, "pv0", 5),
                                             b.linear(2, 3, "pv0", 1)])])
        r = read(src, g, "v")
        self.assertEqual(extents(r), ["0:0005", "0:0006", "0:0001", "0:0002",
                                      "0:0003"])
        # Across the join, and past the end.
        whole = r.read_at(0, r.size)
        at = 2 * b.EXTENT - 700
        self.assertEqual(r.read_at(at, 1400), whole[at:at + 1400])
        self.assertEqual(r.read_at(r.size - 5, 100), whole[-5:])
        self.assertEqual(r.read_at(r.size, 1), b"")
        self.assertEqual(r.read_at(-1, 1), b"")
        base = b.PE_START * 512
        self.assertEqual(r.place(2 * b.EXTENT + 9),
                         (base + b.EXTENT + 9, 3 * b.EXTENT - 9))

    def test_stripes(self):
        src, (g,), _ = group(
            [b.volume("v", [b.striped(4, [("pv0", 3), ("pv1", 8)], 2)])], 2)
        r = read(src, g, "v")
        data = r.read_at(0, r.size)
        got = [data[i:i + 9].split(b"|")[0].decode()
               for i in range(0, len(data), 1024)]
        want = []
        for row in range(8):
            e, s = divmod(row * 2, 8)
            want += ["0:%04d:%d" % (3 + e, s), "1:%04d:%d" % (8 + e, s)]
        self.assertEqual(got, want)

    def test_a_mirror_is_read_from_the_first_copy_that_is_here(self):
        vols = [b.volume("v", [b.segment(2, "mirror", 'mirror_count = 2\n'
                                         'mirrors = [\n"pv0", 4,\n"pv1", 6\n]')])]
        src, (g,), _ = group(vols, 2)
        self.assertEqual(extents(read(src, g, "v")), ["0:0004", "0:0005"])
        src, (g,), _ = group(vols, 2, here=[1])
        self.assertEqual(extents(read(src, g, "v")), ["1:0006", "1:0007"])

    def test_metadata_that_wraps_in_its_ring(self):
        src, (g,), _ = group([b.volume("v", [b.linear(0, 1, "pv0", 7)])],
                             wrap=True)
        self.assertEqual(extents(read(src, g, "v")), ["0:0007"])


class Refusals(unittest.TestCase):

    def refused(self, vols, name="v", **kw):
        src, (g,), _ = group(vols, **kw)
        with self.assertRaises(lvm.Refused) as caught:
            g.pieces(name)
        return str(caught.exception)

    def test_a_volume_partly_on_a_missing_disk(self):
        why = self.refused([b.volume("v", [b.linear(0, 1, "pv0", 0),
                                           b.linear(1, 1, "pv1", 0)])],
                           pvs=2, here=[0])
        self.assertIn("not in this image", why)
        self.assertIn("/dev/sdb1", why)

    def test_kinds_that_are_not_read(self):
        for kind in ("thin", "cache", "raid5", "vdo"):
            self.refused([b.volume("v", [b.segment(2, kind, "")])])

    def test_descriptions_that_do_not_add_up(self):
        for segs in ([b.linear(1, 2, "pv0", 0)],            # starts late
                     [b.linear(0, 2, "pv0", 0), b.linear(1, 2, "pv0", 4)],
                     [b.linear(0, 2, "pv0", 15)],           # past the end
                     [b.linear(0, 2, "nowhere", 0)],
                     [b.striped(3, [("pv0", 0), ("pv0", 4)], 2)],
                     [b.striped(4, [("pv0", 0), ("pv0", 4)], 0)],
                     []):
            self.refused([b.volume("v", segs)])

    def test_a_volume_made_of_itself(self):
        self.refused([b.volume("v", [b.linear(0, 2, "w", 0)]),
                      b.volume("w", [b.linear(0, 2, "v", 0)])])

    def test_a_changed_description_is_not_believed(self):
        text = b.describe([], [0], 4)
        pv = b.physical(0, text, 4)
        pv[b.AREA + 520] ^= 1
        groups, alone = lvm.groups(Mem(pv), [(0, len(pv))])
        self.assertEqual(groups, [])
        self.assertIn("checksum", alone[0][2])

    def test_text_that_is_not_lvm(self):
        for text in ("a {", "}", "a = [", "a = }", "= 1", "a b", '"x"',
                     "a = [1 {", "a { b = 1", "," , "a = [1]]", '"'):
            with self.assertRaises(lvm.LvmError):
                lvm.parse_text(text)


class InTheLayout(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.ext4 = imagebuild_ext4.build_ext4()
        cls.source = Mem(b.build(cls.ext4))
        cls.layout = volume.scan(cls.source)

    def test_volumes_follow_the_disk_they_are_on(self):
        rows = [(p["slot"], p["detected"]) for p in self.layout["partitions"]
                if p["allocated"]]
        self.assertEqual(rows, [
            ("Whole image", "LVM2"), ("vg/twice_rmeta_0", None),
            ("vg/twice", None), ("vg/twice_rmeta_1", None),
            ("vg/twice_rimage_1", None), ("vg/before", None),
            ("vg/data", "ext4")])
        self.assertEqual(self.layout["findings"], [])
        note = self.layout["partitions"][0]["note"]
        self.assertIn("vg/before (its store does not start as", note)

    def test_every_byte_is_listed_once(self):
        """All that is on the disk is under some entry to look at, search and
        carve, and nothing is under two."""
        spans = []
        for p in self.layout["partitions"]:
            if p.get("container"):
                continue
            r = self.layout.regions.get(p["offset"])
            spans += [(at, at + n) for _, at, n in r.pieces] if r else \
                [(p["offset"], p["offset"] + p["size"])]
        spans.sort()
        self.assertEqual(spans[0][0], 512)
        self.assertEqual(spans[-1][1], self.source.size)
        for (_, end), (start, _) in zip(spans, spans[1:]):
            self.assertEqual(end, start)

    def test_a_filesystem_in_two_places_opens(self):
        p = next(p for p in self.layout["partitions"]
                 if p["slot"] == "vg/data")
        self.assertEqual(p["pieces"], 2)
        r = volume.region(self.source, self.layout, p)
        self.assertEqual(r.read_at(0, len(self.ext4)), self.ext4)
        fs = ntfs.open_fs(r)
        self.assertTrue(fs.listdir(fs.root_node))
        self.assertIn("ext4:", str(volume.identities(self.source,
                                                     self.layout)))

    def test_runs_are_placed_where_they_are_on_the_disk(self):
        p = next(p for p in self.layout["partitions"]
                 if p["slot"] == "vg/data")
        r = self.layout.regions[p["offset"]]
        cut = r.pieces[0][2]
        got = volume.place_runs(self.layout, p["offset"], [
            {"offset": cut - 512, "length": 1024, "sparse": False},
            {"offset": None, "length": 512, "sparse": True}])
        self.assertEqual([(x["offset"], x["length"], x.get("absolute"))
                          for x in got], [
            (cut - 512, 512, r.pieces[0][1] + cut - 512),
            (cut, 512, r.pieces[1][1]), (None, 512, None)])

    def test_the_disk_itself_is_not_opened_as_a_filesystem(self):
        with self.assertRaises(ValueError) as caught:
            ntfs.open_fs(self.source)
        self.assertIn("LVM2", str(caught.exception))


class KeptInRecords(unittest.TestCase):
    """Snapshots and thin volumes, whose bytes the kernel places by records of
    its own."""

    def volumes(self, *a, **kw):
        source = Mem(b.build_kept(*a, **kw))
        layout = volume.scan(source)
        return source, layout, {p["slot"]: p for p in layout["partitions"]}

    def says(self, r):
        data = r.read_at(0, r.size)
        return [data[i:i + 10].rstrip(b"\0").split(b":0|")[0].decode()
                for i in range(0, len(data), b.EXTENT)]

    def test_a_snapshot_reads_as_the_volume_was(self):
        source, layout, shown = self.volumes()
        r = volume.region(source, layout, shown["vg/now"])
        self.assertEqual(self.says(r), ["0:0000", "0:0001", "0:0002",
                                        "0:0003"])
        p = shown["vg/then"]
        r = volume.region(source, layout, p)
        self.assertEqual(self.says(r), ["was nought", "0:0001", "was two",
                                        "0:0003"])
        self.assertIn("A snapshot of vg/now", p["note"])

    def test_a_thin_volume_reads_from_its_pool(self):
        source, layout, shown = self.volumes()
        r = volume.region(source, layout, shown["vg/one"])
        self.assertEqual(self.says(r), ["0:0021", "0:0022", "", "", "",
                                        "0:0018", "", ""])
        self.assertIn("%d of its %d bytes were never written" % (
            5 * b.EXTENT, 8 * b.EXTENT), shown["vg/one"]["note"])
        r = volume.region(source, layout, shown["vg/two"])
        self.assertEqual(self.says(r), ["0:0021", "0:0019", ""])
        self.assertIn("snapshot of vg/one", shown["vg/two"]["note"])

    def test_a_pool_of_a_kind_that_is_not_read(self):
        """As the makers of some NAS devices have."""
        plain = b.segment
        with mock.patch.object(b, "segment", lambda n, kind, body: plain(
                n, "tier-" + kind if kind == "thin-pool" else kind, body)):
            _source, layout, shown = self.volumes()
        self.assertNotIn("vg/one", shown)
        note = layout["partitions"][0]["note"]
        self.assertIn("its thin pool is of type tier-thin-pool", note)
        self.assertNotIn("does not have", note)

    def test_each_has_a_place_of_its_own_in_the_list(self):
        source, layout, shown = self.volumes()
        at = [p["offset"] for p in layout["partitions"]
              if not p.get("container")]
        self.assertEqual(len(at), len(set(at)))
        self.assertEqual(layout["findings"], [])
        for slot in ("vg/then (store)", "vg/pool_tdata", "vg/pool_tmeta"):
            self.assertIn("listed by name", shown[slot]["note"])

    def test_positions_on_the_disk(self):
        source, layout, shown = self.volumes()
        part = shown["vg/one"]["offset"]
        base = b.PE_START * 512
        self.assertEqual(volume.place(layout, part, b.EXTENT + 7),
                         base + 22 * b.EXTENT + 7)
        self.assertIsNone(volume.place(layout, part, 2 * b.EXTENT))
        got = volume.place_runs(layout, part, [
            {"offset": b.EXTENT, "length": 2 * b.EXTENT}])
        self.assertEqual(
            [(x["absolute"], x["length"], x.get("unplaced")) for x in got],
            [(base + 22 * b.EXTENT, b.EXTENT, None),
             (None, b.EXTENT, True)])

    def refused(self, name, why, **kw):
        source, layout, shown = self.volumes(**kw)
        self.assertNotIn(name, [s for s in shown
                                if shown[s]["type"] == "Logical volume"])
        note = shown["Whole image"]["note"]
        self.assertIn(name + " (", note)
        self.assertIn(why, note)
        self.assertIn("vg/now", shown)

    def test_a_snapshot_that_filled_up_is_not_read(self):
        self.refused("vg/then", "no longer valid", valid=0)

    def test_records_that_do_not_add_up(self):
        twice = b.snapshot_store([(2, b"a"), (2, b"b")], 6)
        self.refused("vg/then", "do not add up", store=twice)
        past = b.snapshot_store([(9, b"a")], 6)
        self.refused("vg/then", "do not add up", store=past)

    def test_thin_metadata_that_is_damaged(self):
        good = b.thin_metadata({1: [[(0, 3)]], 2: [[(0, 3)]]})
        for at in (100, 4096 + 40, 2 * 4096 + 40):
            bad = bytearray(good)
            bad[at] ^= 1
            self.refused("vg/one", "checksum", metadata=bytes(bad))
        self.refused("vg/one", "past the end of its pool",
                     metadata=b.thin_metadata({1: [[(0, 5)]]}))
        self.refused("vg/two", "no record of it",
                     metadata=b.thin_metadata({1: [[(0, 3)]]}))

    def test_a_tree_that_refers_to_itself(self):
        good = b.thin_metadata({1: [[(0, 3)]]})
        self.refused("vg/one", "refers to itself", metadata=(
            good[:8192] + b.thin_node(2, [(0, 2)], leaf=False)))


class InsideLuks(unittest.TestCase):
    """The usual encrypted Linux system: LVM inside a LUKS partition."""

    def test_the_volumes_are_listed_once_it_is_unlocked(self):
        import test_whole_volume_unlock as whole
        ext4 = imagebuild_ext4.build_ext4()
        t = whole.WholeVolume("task")
        t.data = imagebuild_luks.build_luks1("secret", b.build(ext4))[0]
        t.open()
        self.addCleanup(t.doCleanups)
        before = t.layout()
        self.assertEqual(len(before), 1)
        got = t.task("/api/unlock", {"part": 0, "secret": "secret"})
        self.assertTrue(got["unlocked"], got)
        after = t.layout()
        self.assertEqual(got["volumes"]["partitions"], after)
        p = next(p for p in after if p["slot"] == "vg/data")
        self.assertEqual(p["detected"], "ext4")
        self.assertGreater(p["offset"], 4096)
        status, r = t.c.call("GET", "/api/dir?part=%d" % p["offset"])
        self.assertEqual(status, 200, r)
        self.assertTrue(r["entries"])
        done = t.task("/api/search/index", {"full": True})
        self.assertNotIn(0, [f["offset"] for f in done["filesystems"]])
        t.c.call("POST", "/api/lock", {"part": 0})
        self.assertEqual(t.layout(), before)


if __name__ == "__main__":
    unittest.main()
