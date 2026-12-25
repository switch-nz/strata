"""The NTFS file listing built with the native sidecar (native/src/ntfs.rs)
vs engine.fs.ntfs's Python one: every node, their order, the findings and
any exception must be the same, on whole and damaged file records.

Skips when the sidecar is absent (CI's pure-Python job); the sidecar job
runs it against the built library. Standard library only."""

import datetime
import os
import random
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import imagebuild_ntfs as build                           # noqa: E402
from test_fs_fat import BytesImage                        # noqa: E402
from engine import native                                 # noqa: E402
from engine.fs import ntfs                                # noqa: E402

NATIVE = native.available()
REC = build.RECORD
NAMES = ("a.txt", "with \"quotes\" \\ and \x01.txt", "na\u00efve \u6f22\u5b57",
         "\U0001F4BE.img", "n" * 120, "tab\there", "")


class Records(object):
    """`data`, whole MFT records, as an NTFS volume's file table."""

    def __new__(cls, data, runs=None, clusters=None, sector=512, source=None):
        fs = ntfs.NtfsFS(BytesImage(build.build_ntfs()))
        fs.source = source or BytesImage(data)
        fs._mft_runs = runs or [(0, len(data) // fs.cluster_size)]
        fs.record_count = sum(n for _, n in fs._mft_runs)
        fs.bytes_per_sector = sector
        if clusters is not None:
            fs.cluster_count = clusters
        return fs


def outcome(make, way):
    """(nodes in order, children in order, findings) or the exception, of
    the volume make() gives, listed with fs._tree_native or fs._tree_py."""
    fs = make()
    try:
        nodes, children = getattr(fs, way)(fs.record_count)
        got = [[list(n.items()) for n in nodes.values()], list(nodes),
               [(k, v) for k, v in children.items()]]
    except Exception as exc:
        got = [type(exc).__name__, str(exc)]
    return got, fs.findings


def both(make):
    return outcome(make, "_tree_native"), outcome(make, "_tree_py")


def _times(rng):
    def one():
        if rng.random() < 0.3:
            return build.SI_TIMES["created"]
        return build.SI_TIMES["created"] + datetime.timedelta(
            microseconds=rng.randrange(1 << 48))
    return {k: one() for k in ("created", "modified", "mft_modified",
                               "accessed")}


def _data(rng):
    name = rng.choice(("", "", "", "Zone.Identifier", "s\u00e9cret"))
    if rng.random() < 0.5:
        return build.resident_attr(0x80, bytes(rng.randrange(60)), name=name)
    runs = [(rng.choice((None, rng.randrange(100))), rng.randint(1, 20))
            for _ in range(rng.randint(1, 4))]
    if rng.random() < 0.05:
        runs.append((rng.randrange(1 << 20), 1))       # outside the volume
    return build.nonresident_attr(0x80, runs, rng.randrange(1 << 40),
                                  name=name)


def gen_record(rng, number):
    kind = rng.random()
    if kind < 0.05:
        return bytes(REC)
    attrs = []
    if rng.random() < 0.95:
        attrs.append(build.resident_attr(0x10, build.std_info(_times(rng))))
    if rng.random() < 0.05:
        entry = struct.pack("<IHBBQQH", 0x80, 32, 0, 26, 0,
                            rng.randrange(64), 0) + bytes(6)
        attrs.append(build.resident_attr(0x20, entry))
    for _ in range(rng.choice((0, 1, 1, 1, 2, 2))):
        attrs.append(build.resident_attr(0x30, build.file_name_body(
            rng.choice(NAMES), rng.randrange(64), size=rng.randrange(9999),
            parent_seq=rng.choice((None, None, 0, rng.randrange(66))),
            times=_times(rng), namespace=rng.choice((0, 1, 2, 3, 3, 7)))))
    attrs += [_data(rng) for _ in range(rng.choice((0, 1, 1, 2, 3)))]
    while sum(map(len, attrs)) > REC - 100:
        attrs.pop()
    return build.mft_record(
        number, attrs, in_use=rng.random() < 0.8, is_dir=rng.random() < 0.2,
        tear=rng.random() < 0.05,
        base_reference=rng.randrange(64) if rng.random() < 0.1 else 0)


def gen_records(rng, count):
    return b"".join(gen_record(rng, n) for n in range(count))


def damage(rng, data):
    """`data` with a few fields of some records changed; most hits land in
    the used part of a record, where the structures are."""
    out = bytearray(data)
    for _ in range(rng.randint(1, len(data) // REC)):
        at = rng.randrange(len(data) // REC) * REC + rng.randrange(
            rng.choice((64, 160, 500, REC)))
        width = rng.choice((1, 1, 2, 4, 8))
        value = rng.choice((0, 1, 0x20, 0x30, 0x80, 0xFF, 0xFFFF,
                            0x7FFFFFFF, rng.getrandbits(64)))
        out[at:at + width] = (value & ((1 << 8 * width) - 1)).to_bytes(
            width, "little")
    return bytes(out[:len(data)])


@unittest.skipUnless(NATIVE, "native sidecar not available")
class Listing(unittest.TestCase):

    def same(self, make):
        got, want = both(make)
        self.assertEqual(got, want)
        return want

    def test_the_synthetic_volume(self):
        volume = build.build_ntfs()
        (nodes, _, _), _ = self.same(
            lambda: ntfs.NtfsFS(BytesImage(volume)))
        self.assertGreater(len(nodes), 20)

    def test_build_tree_uses_the_sidecar(self):
        fs = Records(gen_records(random.Random(1), 64))
        want = fs._tree_py(64)
        calls = []
        real = native.ntfs_tree_rows
        native.ntfs_tree_rows = lambda *a: calls.append(a) or real(*a)
        try:
            self.assertEqual(fs.build_tree(), want)
        finally:
            native.ntfs_tree_rows = real
        self.assertEqual(len(calls), 1)

    def test_generated_records(self):
        rng = random.Random(0x4E54)
        for _ in range(60):
            data = gen_records(rng, 64)
            self.same(lambda: Records(data, clusters=128))

    def test_damaged_records(self):
        rng = random.Random(0xDA3)
        for _ in range(400):
            data = damage(rng, gen_records(rng, 16))
            clusters = rng.choice((0, 1, 128, 1 << 40))
            sector = rng.choice((512, 512, 512, 4096, 256, 2, 1, 0))
            self.same(lambda: Records(data, clusters=clusters, sector=sector))

    def test_an_attribute_cut_off_by_the_end_of_the_record(self):
        good = build.mft_record(20, [build.resident_attr(
            0x30, build.file_name_body("a.txt", 5))])
        for at in range(REC - 72, REC - 8, 8):
            for non_resident in (0, 1):
                rec = bytearray(good)
                struct.pack_into("<H", rec, 20, at)       # first attribute
                struct.pack_into("<IIBB", rec, at, 0x80, 16, non_resident, 0)
                data = good + bytes(rec) + good
                (_, numbers, _), findings = self.same(lambda: Records(data))
                self.assertEqual(numbers, [0, 1, 2])
                cut = at + (56 if non_resident else 22) > REC
                self.assertEqual(findings, [ntfs.ATTR_CUT_OFF] if cut else [])

    def test_file_times(self):
        rng = random.Random(7)
        edge = [0, 1, 9, 10, 10 ** 7, 116444736000000000,
                2650467743999999999, 2650467744000000000, (1 << 63) - 1,
                1 << 63, (1 << 64) - 1]
        for _ in range(20):
            body = struct.pack("<4Q", *[rng.choice(
                edge + [rng.getrandbits(62)]) for _ in range(4)]) + bytes(40)
            data = build.mft_record(0, [build.resident_attr(0x10, body)])
            self.same(lambda: Records(data))

    def test_names_that_are_not_valid_text(self):
        rng = random.Random(8)
        units = (0x41, 0xD83D, 0xDCBE, 0xDC00, 0xDBFF, 0xFFFF, 0, 0x22, 0x7F)
        for _ in range(60):
            raw = struct.pack("<8H", *[rng.choice(units) for _ in range(8)])
            body = build.file_name_body("x" * 8, 5)[:66] + raw
            data = build.mft_record(
                20, [build.resident_attr(0x30, body)])
            self.same(lambda: Records(data))

    def test_file_table_in_pieces(self):
        rng = random.Random(9)
        data = gen_records(rng, 64)
        # out of order, with a hole and a piece past the end of the volume
        runs = [(40, 10), (None, 7), (0, 20), (60, 9), (30, 1)]
        self.same(lambda: Records(data, runs=runs))

    def test_records_larger_and_smaller_than_a_cluster(self):
        rng = random.Random(10)
        data = gen_records(rng, 64)
        for cluster in (512, 1536, 4096):
            def make():
                fs = Records(data)
                fs.cluster_size = cluster
                fs._mft_runs = [(6, 5), (None, 3), (0, 4), (11, 2)]
                fs.record_count = 14 * cluster // REC
                return fs
            self.same(make)
            fs = make()
            spans = {n + k: at + k * REC
                     for n, count, at in fs._record_spans(fs.record_count)
                     for k in range(count)}
            self.assertEqual(
                spans, {n: fs._record_offset(n)
                        for n in range(fs.record_count)
                        if fs._record_offset(n) is not None})

    def test_batches(self):
        data = gen_records(random.Random(11), 64)
        whole = ntfs.TREE_BATCH
        try:
            for ntfs.TREE_BATCH in (1, 3, 63, 64, 65):
                self.same(lambda: Records(data))
        finally:
            ntfs.TREE_BATCH = whole

    def test_an_unreadable_record_costs_only_itself(self):
        data = gen_records(random.Random(12), 64)

        class Bad(BytesImage):
            def read_at(self, offset, length):
                if offset <= 30 * REC < offset + length:
                    return b""
                return BytesImage.read_at(self, offset, length)

        (nodes, numbers, _), _ = self.same(
            lambda: Records(data, source=Bad(data)))
        self.assertNotIn(30, numbers)
        self.assertGreater(len(nodes), 30)

    def test_a_read_error_is_the_same_error(self):
        data = gen_records(random.Random(13), 64)

        class Bad(BytesImage):
            def read_at(self, offset, length):
                if offset <= 30 * REC < offset + length:
                    raise OSError("bad sector")
                return BytesImage.read_at(self, offset, length)

        got, _ = self.same(lambda: Records(data, source=Bad(data)))
        self.assertEqual(got, ["OSError", "bad sector"])


if __name__ == "__main__":
    unittest.main()
