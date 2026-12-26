"""What hardware RAID controllers write on their disks: DDF and Intel's
records, built here from the published layouts, and other makers' marks."""

import os
import random
import struct
import sys
import unittest
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import imagebuild_ext4                                             # noqa: E402
import imagebuild_raid                                             # noqa: E402
from engine import ctrlraid, mdraid, raid, volume                  # noqa: E402
from test_lvm import Mem                                           # noqa: E402

C = 4096
FS = imagebuild_ext4.build_ext4()
FS += bytes(-len(FS) % (6 * C))
PAD = 1 << 20


def sound(d, usual=False):
    d = bytearray(d)
    d[4:8] = b"\xFF" * 4
    crc = zlib.crc32(d) if usual else zlib.crc32(d, 0xFFFFFFFF) ^ 0xFFFFFFFF
    d[4:8] = struct.pack(">I", crc)
    return bytes(d)


def ddf_disk(data, me, refs, kind, how, seq=5, spans=1, span=0, above=0xFF,
             failed=(), guid=b"set".ljust(24), usual=False, open_=0):
    """A disk of a set of the disks `refs`, with one configuration record."""
    body = data + bytes(-len(data) % 512)
    base = len(body) // 512 + 8
    parts = [(1, 1), (2, 2), (4, 2), (6, 2), (8, 1)]    # controller..own

    def header(where):
        h = bytearray(b"\xFF" * 512)
        struct.pack_into(">2I", h, 0, 0xDE11DE11, 0)
        h[8:32] = b"disk".ljust(24)
        h[32:40] = b"01.02.00"
        struct.pack_into(">2I", h, 40, seq, 0)
        h[48] = open_
        struct.pack_into(">2Q", h, 96, base, (1 << 64) - 1)
        h[112] = where
        struct.pack_into(">5H", h, 128, 15, 15, 1, 2, 16)
        for i, row in enumerate(parts):
            struct.pack_into(">2I", h, 192 + 8 * i, *row)
        return sound(h, usual)

    disks = bytearray(1024)
    disks[:4] = b"\x22" * 4
    for i, r in enumerate(refs):
        at = 64 + 64 * i
        disks[at:at + 24] = (b"d%d" % i).ljust(24)
        struct.pack_into(">I2H", disks, at + 24, r, 2, 3 if r in failed
                         else 1)
    names = bytearray(b"\xFF" * 1024)
    names[:4] = b"\xDD" * 4
    names[64:88] = guid
    names[112:128] = b"volume".ljust(16)
    conf = bytearray(b"\xFF" * 1024)
    conf[:4] = b"\xEE" * 4
    conf[8:32] = guid
    struct.pack_into(">H6B", conf, 64, len(refs), 3, kind, how, spans, span,
                     above)
    struct.pack_into(">2Q", conf, 72, len(body) // 512, 1 << 40)
    # A place that is not used stands before the others.
    for i, r in enumerate(refs, 1):
        struct.pack_into(">I", conf, 512 + 4 * i, r)
        struct.pack_into(">Q", conf, 512 + 64 + 8 * i, 0)
    own = bytearray(512)
    own[:4] = b"\x33" * 4
    struct.pack_into(">I", own, 32, me)
    out = body + bytes(8 * 512) + header(1) + sound(bytes(512), usual)
    for d in (disks, names, conf, own):
        out += sound(d, usual)
    return out + header(0)


def intel_disk(data, volumes, disks, total=0, generation=7, size=None):
    """`volumes`: [(name, level, order, start, sectors, strip)]; `disks`:
    [(serial, sectors, status)]."""
    d = bytearray(216)
    d[:24] = ctrlraid.INTEL
    d[24:30] = b"1.3.00"
    struct.pack_into("<2I", d, 40, 0x1234, generation)
    d[56], d[57] = len(disks), len(volumes)
    struct.pack_into("<I", d, 64, 0x1234)
    for serial, sectors, status in disks:
        d += serial.ljust(16, b"\0") + struct.pack(
            "<5I12x", sectors, 0, status, 0, 0)
    for name, level, order, start, sectors, strip in volumes:
        v = bytearray(80 + 32 + 48)
        v[:16] = name.ljust(16, b"\0")
        struct.pack_into("<2I", v, 16, sectors, 0)
        struct.pack_into("<3IH4B", v, 112, start, 0, 0, strip, 0, level,
                         len(order), 1)
        d += v + struct.pack("<%dI" % len(order), *order)
    d += bytes(4)
    struct.pack_into("<I", d, 36, len(d))
    struct.pack_into("<I", d, 32, sum(struct.unpack(
        "<%dI" % (len(d) // 4), d)) & 0xFFFFFFFF)
    more = -(-len(d) // 512) - 1
    d = d.ljust((more + 1) * 512, b"\0")
    size = size or len(data) + 65536
    out = bytearray(data.ljust(size, b"\0"))
    out[size - 1024:size - 512] = d[:512]
    if more:
        out[size - 1024 - 512 * more:size - 1024] = d[512:]
    return bytes(out)


def look(blobs):
    return mdraid.look(sorted(blobs), lambda p: Mem(
        blobs[os.path.basename(p)]))


def opened(blobs, definition):
    return raid.RaidImage(definition, lambda p: Mem(
        blobs[os.path.basename(p)]))


class Ddf(unittest.TestCase):

    def test_each_level(self):
        data = os.urandom(24 * C)
        for kind, how, level, layout in (
                (0, 0, 0, None), (5, 0, 5, "right-asymmetric"),
                (5, 2, 5, "left-asymmetric"), (5, 3, 5, "left-symmetric"),
                (4, 1, 4, "parity-last"), (4, 0, 5, "parity-first"),
                (0x11, 0, 10, "near=2"), (0x11, 1, 10, "offset=2")):
            parts = imagebuild_raid.split(
                data, 5 if level == 4 else level, 4, C, layout)
            blobs = {"cadb"[i]: ddf_disk(p, 40 + i, [40, 41, 42, 43], kind,
                                         how, usual=bool(kind % 2))
                     for i, p in enumerate(parts)}
            got = look(blobs)
            self.assertEqual(got["notes"], [])
            s, = got["sets"]
            self.assertEqual(s["notes"], [], (kind, how))
            self.assertIn("DDF RAID %d set volume of 4" % level, s["title"])
            r = opened(blobs, s["definition"])
            self.assertEqual(r.read_at(0, len(data)), data, (kind, how))
            if level not in (0,):
                del blobs["a"]
                r = opened(blobs, look(blobs)["sets"][0]["definition"])
                self.assertEqual(r.read_at(0, len(data)), data, (kind, how))

    def test_mirrors_with_the_data_striped_over_them(self):
        data = os.urandom(24 * C)
        parts = imagebuild_raid.split(data, 10, 4, C, "near=2")
        blobs = {}
        for i, p in enumerate(parts):
            refs = [10, 11] if i < 2 else [12, 13]
            blobs["abcd"[i]] = ddf_disk(p, 10 + i, refs, 1, 0, spans=2,
                                        span=i // 2, above=3)
        s, = look(blobs)["sets"]
        r = opened(blobs, s["definition"])
        self.assertEqual((r.level, r.read_at(0, len(data))), (10, data))

    def test_a_disk_the_set_says_has_failed(self):
        old, new = b"old!" * C, b"new!" * C
        blobs = {"a": ddf_disk(old, 1, [1, 2], 1, 0, seq=5),
                 "b": ddf_disk(new, 2, [1, 2], 1, 0, seq=6, failed=[1])}
        s, = look(blobs)["sets"]
        self.assertIn("a (at 0x0) is a faulty disk", " ".join(s["notes"]))
        r = opened(blobs, s["definition"])
        self.assertEqual(r.read_at(0, len(new)), new)

    def test_what_is_not_read_is_said(self):
        for kind, spans in ((3, 1), (0x15, 1), (5, 2), (0x99, 1)):
            blobs = {n: ddf_disk(bytes(C), i, [0, 1, 2], kind, 0, spans=spans,
                                 above=3) for i, n in enumerate("abc")}
            s, = look(blobs)["sets"]
            self.assertIsNone(s["definition"])
            self.assertIn("does not read this kind", s["notes"][0])

    def test_damaged_records_are_not_believed(self):
        good = ddf_disk(bytes(8 * C), 1, [1, 2], 1, 0)
        for back in (1, 512 + 40, 1024 + 600):
            bad = bytearray(good)
            bad[-back] ^= 1
            self.assertFalse(ctrlraid.ddf(Mem(bytes(bad))), back)
        rng = random.Random(3)
        for _ in range(200):
            bad = bytearray(good)
            at = rng.randrange(len(good) - 5120, len(good))
            bad[at] = rng.randrange(256)
            ctrlraid.note(Mem(bytes(bad)))


class Intel(unittest.TestCase):

    def disks(self, sizes=(0, 0, 0), generation=7):
        """Three disks of a RAID 5 with a filesystem, then a stripe."""
        five = imagebuild_raid.split(FS, 5, 3, C, "left-asymmetric")
        rest = imagebuild_raid.split(FS, 0, 3, C)
        length = len(five[0]) // 512
        said = [(b"SERIAL%d" % i, (len(five[0]) + len(rest[0]) + 65536
                                   + size) // 512, 2)
                for i, size in enumerate(sizes)]
        volumes = [(b"System", 5, [0, 1, 2], 0, 2 * length, C // 512),
                   (b"Scratch", 0, [0, 1, 2], length,
                    3 * len(rest[0]) // 512, C // 512)]
        return {"bca"[i]: intel_disk(
            five[i] + rest[i], volumes, said, generation=generation,
            size=said[i][1] * 512) for i in range(3)}

    def test_the_order_is_found_from_what_the_volumes_hold(self):
        blobs = self.disks()
        got = look(blobs)
        self.assertEqual(got["notes"], [])
        self.assertEqual(
            [s["title"].split(" of ")[0] for s in got["sets"]],
            ["Intel RAID 5 set System", "Intel RAID 0 set Scratch"])
        for s in got["sets"]:
            self.assertEqual([m["path"] for m in s["definition"]["members"]],
                             ["b", "c", "a"])
            self.assertIn("do not say which disk", s["notes"][-1])
            r = opened(blobs, s["definition"])
            self.assertEqual(r.read_at(0, len(FS)), FS)

    def test_the_order_is_told_by_the_size_of_the_disks(self):
        blobs = self.disks((0, 4096, 8192))
        for s in look(blobs)["sets"]:
            self.assertEqual(s["notes"], [])
            self.assertEqual([m["path"] for m in s["definition"]["members"]],
                             ["b", "c", "a"])

    def test_when_the_order_cannot_be_told_that_is_said(self):
        parts = imagebuild_raid.split(os.urandom(12 * C), 0, 2, C)
        said = [(b"A", 999, 2), (b"B", 999, 2)]
        volumes = [(b"V", 0, [0, 1], 0, 24 * C // 512, C // 512)]
        blobs = {n: intel_disk(p, volumes, said)
                 for n, p in zip("ab", parts)}
        s, = look(blobs)["sets"]
        self.assertIsNone(s["definition"])
        self.assertIn("by hand", s["notes"][-1])

    def test_orders_that_read_alike_in_most_places_are_told_apart(self):
        data = bytearray(200 * C)
        data[105 * C + C // 2 + 200:106 * C] = b"x" * (C // 2 - 200)
        parts = imagebuild_raid.split(bytes(data), 0, 2, C)
        said = [(b"A", 99999, 2), (b"B", 99999, 2)]
        volumes = [(b"V", 0, [0, 1], 0, len(data) // 512, C // 512)]
        s, = look({n: intel_disk(p, volumes, said)
                   for n, p in zip("ba", parts)})["sets"]
        self.assertIsNone(s["definition"])
        self.assertIn("by hand", s["notes"][-1])

    def test_a_disk_being_rebuilt_is_not_used(self):
        data = os.urandom(8 * C)
        said = [(b"A", (len(data) + 65536) // 512, 2),
                (b"B", (len(data) + 131072) // 512, 2)]
        volumes = [(b"M", 1, [0, 1 | 1 << 24], 0, len(data) // 512, 128)]
        blobs = {"a": intel_disk(data, volumes, said),
                 "b": intel_disk(bytes(len(data)), volumes, said,
                                 size=len(data) + 131072)}
        s, = look(blobs)["sets"]
        self.assertIn("still being rebuilt", " ".join(s["notes"]))
        self.assertEqual(opened(blobs, s["definition"]).read_at(
            0, len(data)), data)

    def test_damaged_records_are_not_believed(self):
        good = self.disks()["a"]
        self.assertIsNotNone(ctrlraid.intel(Mem(good)))
        for back in (1024 - 30, 1024 - 300, 1024 + 500):
            bad = bytearray(good)
            bad[-back] ^= 1
            self.assertIsNone(ctrlraid.intel(Mem(bytes(bad))))

    def test_one_disk_by_itself(self):
        blob = self.disks()["b"]
        said = " ".join(volume.scan(Mem(blob))["findings"])
        self.assertIn("Intel RAID controller", said)
        self.assertIn("not to be relied on", said)


class Others(unittest.TestCase):

    def test_their_marks(self):
        blank = bytes(PAD)
        self.assertIsNone(ctrlraid.other(Mem(blank)))
        nv = bytearray(120)
        nv[:8] = b"NVIDIA  "
        struct.pack_into("<I", nv, 8, 30)
        struct.pack_into("<I", nv, 12, -sum(struct.unpack(
            "<30I", nv)) % (1 << 32))
        nvidia = bytearray(blank)
        nvidia[-1024:-1024 + 120] = nv
        promise = bytearray(blank)
        promise[-63 * 512:-63 * 512 + 24] = b"Promise Technology, Inc."
        lsi = bytearray(blank)
        lsi[-512:-506] = b"$XIDE$"
        for blob, name in ((nvidia, "nvidia"), (promise, "promise"), (lsi, "lsi")):
            self.assertEqual(ctrlraid.other(Mem(bytes(blob))), name)
        s, = look({"a": bytes(lsi)})["sets"]
        self.assertIsNone(s["definition"])
        self.assertIn("assembled by hand", s["notes"][0])
        self.assertIn("LSI", ctrlraid.note(Mem(bytes(lsi))))


class SixByTheStandard(unittest.TestCase):

    def test_ddf_layouts(self):
        # Rows of five disks as the kernel's raid5.c places them.
        for layout, want in (
                ("ddf-zero-restart", ["PQ012", "0PQ12", "01PQ2", "012PQ",
                                      "Q012P"]),
                ("ddf-N-restart", ["012PQ", "01PQ2", "0PQ12", "PQ012",
                                   "Q012P"]),
                ("ddf-N-continue", ["012QP", "12QP0", "2QP01", "QP012",
                                    "P012Q"])):
            for row, text in enumerate(want):
                p, q = raid.six_parity(layout, row, 5)
                got = ["?"] * 5
                got[p], got[q] = "P", "Q"
                for k in range(3):
                    got[raid.six_data(layout, row, k, 5)] = str(k)
                self.assertEqual("".join(got), text, (layout, row))


if __name__ == "__main__":
    unittest.main()
